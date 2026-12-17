// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The toy language injected beside Java and Python.

use std::path::{Path, PathBuf};

use super::*;
use crate::ecosystem::lookup_library;
use crate::export::export_bom;
use crate::lang::engine::scan_code;
use crate::lang::java::Java;
use crate::lang::python::Python;
use crate::lang::{DynLanguage, REGISTRY, language_for_name, language_for_path};
use crate::options::ScanOptions;
use crate::pipeline::{collect_findings_with, collect_with};

const KEYS_JAVA: &str = r#"package com.example;

import javax.crypto.Cipher;
import java.security.MessageDigest;

public class Keys {
    static final String ALGO = "DES";

    byte[] run(byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return digest.digest(data);
    }
}
"#;

const HASHING_PY: &str = "import hashlib\n\ndigest = hashlib.sha256(b\"x\").hexdigest()\n";

const MAIN_TOYJ: &str = r#"package org.example;

import org.toy.crypto.ToyCrypto;
import java.util.List;

class Main {
    void run() {
        new ToySha256();
        ToyCrypto.getInstance("AES");
        ToyCrypto.getInstance(ALGO);
        ToyCrypto.getInstance(MISSING);
    }
}
"#;

const NAMES_TOYJ: &str = "class Names {\n    static final String ALGO = \"RSA\";\n}\n";

const BROKEN_TOYJ: &str = "class Broken {\n    void run( {\n        new ToySha256();\n    }\n";

/// A scan tree in the temporary folder, removed on drop.
struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str, files: &[(&str, &str)]) -> Self {
        let root =
            std::env::temp_dir().join(format!("gerion-cbom-toy-{name}-{}", std::process::id()));
        if root.exists() {
            std::fs::remove_dir_all(&root).unwrap();
        }
        for (path, text) in files {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, text).unwrap();
        }
        Fixture(root)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn json(findings: &[Finding]) -> serde_json::Value {
    serde_json::to_value(findings).unwrap()
}

/// (kind, name, path, line, snippet) of each finding, in order.
fn summary(findings: &[&Finding]) -> Vec<(FindingKind, String, String, usize, String)> {
    findings
        .iter()
        .map(|f| {
            (
                f.kind,
                f.name.clone(),
                f.location.path.clone(),
                f.location.line,
                f.location.snippet.clone().unwrap_or_default(),
            )
        })
        .collect()
}

fn is_toy(finding: &Finding) -> bool {
    Path::new(&finding.location.path)
        .extension()
        .is_some_and(|ext| ext == "toyj")
}

fn row(
    kind: FindingKind,
    name: &str,
    path: &str,
    line: usize,
    snippet: &str,
) -> (FindingKind, String, String, usize, String) {
    (kind, name.into(), path.into(), line, snippet.into())
}

#[test]
fn toy_queries_compile_and_an_empty_file_scans() {
    let scan = DynLanguage::scan_file(&Toy, "empty.toyj", "").unwrap();
    assert!(scan.findings.is_empty());
    assert!(!scan.syntax_errors);
    assert_eq!(scan.context.unwrap().language(), "Toy");
}

#[test]
fn the_toy_never_enters_the_production_registry() {
    assert!(REGISTRY.iter().all(|language| language.name() != "Toy"));
    assert!(language_for_path(Path::new("toy/Main.toyj")).is_none());
    assert!(language_for_name("Toy").is_none());
    assert_eq!(lookup_library("org.toy.crypto.ToyCrypto"), None);
    assert_eq!(
        lookup_library_in(
            [&ToyEcosystem as &dyn Ecosystem],
            "org.toy.crypto.ToyCrypto"
        ),
        Some(("Toy Crypto", TOY_CRYPTO))
    );
    assert_eq!(
        lookup_library_in([&ToyEcosystem as &dyn Ecosystem], "org.toy.cryptography"),
        None
    );
}

#[test]
fn mixed_scan_adds_the_toy_and_keeps_java_and_python_identical() {
    let fixture = Fixture::new(
        "mixed",
        &[
            ("src/main/java/com/example/Keys.java", KEYS_JAVA),
            ("app/hashing.py", HASHING_PY),
            ("toy/Main.toyj", MAIN_TOYJ),
            ("toy/Names.toyj", NAMES_TOYJ),
            ("toy/Broken.toyj", BROKEN_TOYJ),
        ],
    );
    let production: [&dyn DynLanguage; 2] = [&Java, &Python];
    let with_toy: [&dyn DynLanguage; 3] = [&Java, &Python, &Toy];

    // The injected production languages are the production path.
    let (base, base_coverage) = collect_with(&production, fixture.path(), true);
    let (wrapped, wrapped_coverage) = collect_findings_with(fixture.path(), true);
    assert_eq!(json(&base), json(&wrapped));
    assert_eq!(base_coverage, wrapped_coverage);
    let base_names: Vec<&str> = base.iter().map(|f| f.name.as_str()).collect();
    assert!(base_names.contains(&"AES-GCM"), "{base_names:?}");
    assert!(base_names.contains(&"SHA-256"), "{base_names:?}");
    assert!(base.iter().all(|f| !is_toy(f)));
    assert_eq!(base_coverage.files_scanned, 2);
    assert!(base_coverage.failures.is_empty());

    let (mixed, coverage) = collect_with(&with_toy, fixture.path(), true);
    let (toy, others): (Vec<&Finding>, Vec<&Finding>) = mixed.iter().partition(|f| is_toy(f));

    // Java and Python findings are those of the scan without the toy, in the same order.
    let others: Vec<Finding> = others.into_iter().cloned().collect();
    assert_eq!(json(&others), json(&base));

    // Per-file findings in path order (Broken keeps its partial finding), then the project
    // pass, which resolves `ALGO` from Names.toyj and leaves `MISSING` alone.
    assert_eq!(
        summary(&toy),
        [
            row(
                FindingKind::Asset,
                "SHA-256",
                "toy/Broken.toyj",
                3,
                "ToySha256"
            ),
            row(
                FindingKind::Asset,
                "SHA-256",
                "toy/Main.toyj",
                8,
                "ToySha256"
            ),
            row(FindingKind::Asset, "AES", "toy/Main.toyj", 9, "\"AES\""),
            row(
                FindingKind::Library,
                "Toy Crypto",
                "toy/Main.toyj",
                3,
                "org.toy.crypto.ToyCrypto"
            ),
            row(FindingKind::Asset, "RSA", "toy/Main.toyj", 10, "ALGO"),
        ]
    );
    assert_eq!(toy[3].purl.as_deref(), Some(TOY_CRYPTO));

    // Coverage: the two valid toy files are scanned, the broken one is a failure.
    assert_eq!(coverage.files_scanned, base_coverage.files_scanned + 2);
    assert_eq!(
        coverage.failures,
        ["toy/Broken.toyj: syntax errors (partial findings retained)"]
    );
    assert_eq!(coverage.walk_errors, base_coverage.walk_errors);
    assert_eq!(coverage.manifest_versions, base_coverage.manifest_versions);

    // The BOM has the toy library component and the coverage counts.
    let bom = export_bom(mixed, coverage, ScanOptions::default());
    let library = bom
        .components
        .iter()
        .find(|c| c.type_ == "library" && c.purl.as_deref() == Some(TOY_CRYPTO))
        .expect("toy library component");
    assert_eq!(library.name, "Toy Crypto");
    assert!(
        bom.components
            .iter()
            .any(|c| c.type_ == "cryptographic-asset" && c.name == "RSA")
    );
    let properties = bom.metadata.unwrap().properties.unwrap();
    let property = |name: &str| {
        properties
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.value.clone())
    };
    assert_eq!(property("gerion:cbom:files-scanned").as_deref(), Some("4"));
    assert_eq!(property("gerion:cbom:files-failed").as_deref(), Some("1"));
}

#[test]
fn single_file_scan_works_through_the_adapter() {
    // `scan_code` is what `scan_code_str` runs: scan, this file's project pass, filter.
    let alone = scan_code(&Toy, "Main.toyj", MAIN_TOYJ).unwrap();
    let names: Vec<&str> = alone.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["SHA-256", "AES", "Toy Crypto"]);

    let with_constant = MAIN_TOYJ.replace(
        "class Main {",
        "class Main {\n    static final String ALGO = \"RSA\";",
    );
    let resolved = scan_code(&Toy, "Main.toyj", &with_constant).unwrap();
    let names: Vec<&str> = resolved.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["SHA-256", "AES", "Toy Crypto", "RSA"]);
    assert!(resolved.iter().all(|f| f.location.path == "Main.toyj"));
}
