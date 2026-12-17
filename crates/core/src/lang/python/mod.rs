// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Python plugin: runs the crypto query on a parsed file, then the semantic pass
//! (`semantic::enrich_python`) that tracks imports, bindings and handler-specific calls, then
//! the import query.
//!
//! `scan_file` returns the findings plus the file's `PythonContext` for the cross-file
//! passes. The project pass resolves module constants and settings across files under the
//! Python source roots; `finish` drops imports of packages the scanned tree defines itself.

mod config;
mod queries;
pub(crate) mod syntax;

use crate::ecosystem::{EcosystemId, pypi};
use crate::finding::{Finding, FindingKind, KeepSites};
use crate::model::{AlgorithmProperties, CryptoProperties, RelatedCryptoMaterialProperties};
use crate::utils::parse_jca_string;
use anyhow::Result;
use std::collections::{BTreeSet, HashSet};
use std::sync::OnceLock;
use tree_sitter::{Node, Query};

use super::engine::{
    CaptureRouter, asset_finding, cached_query, library_finding, parse_with, run_routers,
};
use super::semantic::{PythonContext, enrich_python};
use super::{FileOutput, LanguagePlugin, ProjectEnv};
use queries::python_crypto_query;

static SCAN_QUERY: OnceLock<Query> = OnceLock::new();
static SCAN_QUERY_TEXT: OnceLock<String> = OnceLock::new();

/// The crypto patterns and the import patterns (`imports.scm`) in one query, so that a
/// file's tree is traversed once; `run_routers` splits the captures.
fn scan_query() -> &'static Query {
    cached_query(
        &SCAN_QUERY,
        tree_sitter_python::LANGUAGE,
        || {
            SCAN_QUERY_TEXT.get_or_init(|| {
                format!("{}\n{}", python_crypto_query(), include_str!("imports.scm"))
            })
        },
        "python scan query",
    )
}

/// The Python language plugin.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Python;

fn lookup_algo(name: &str, file_path: &str, line: usize, col: usize) -> Option<Finding> {
    let (canonical, props) = parse_jca_string(name)?;
    props.oid.as_ref()?;
    Some(asset_finding(
        canonical,
        format!("Detected usage of algorithm: {name}"),
        props,
        name,
        file_path,
        line,
        col,
    ))
}

fn build_crypto_router() -> CaptureRouter {
    CaptureRouter::new()
        // hashes.SHA256(), algorithms.AES(), kdf.HKDF()
        .on("class", |text, line, col, file_path| {
            lookup_algo(&text.to_uppercase(), file_path, line, col)
        })
        // hashlib.sha256() — method name is the algo identifier
        .on("method", |text, line, col, file_path| {
            lookup_algo(&text.to_uppercase(), file_path, line, col)
        })
        .on_node("key_generation", key_generation)
        .on_node("randomness", randomness)
        // hashlib.new("sha256") — string argument
        .on("algo_name", |text, line, col, file_path| {
            let clean = text.trim_matches(|c| c == '\'' || c == '"');
            lookup_algo(&clean.to_uppercase(), file_path, line, col)
        })
}

pub(super) fn integer_literal(node: Node, code: &str) -> Option<u32> {
    if node.kind() != "integer" {
        return None;
    }
    let literal = code[node.byte_range()]
        .replace('_', "")
        .to_ascii_lowercase();
    let (radix, digits) = match literal.get(..2) {
        Some("0x") => (16, &literal[2..]),
        Some("0o") => (8, &literal[2..]),
        Some("0b") => (2, &literal[2..]),
        _ => (10, literal.as_str()),
    };
    u32::from_str_radix(digits, radix).ok().filter(|n| *n > 0)
}

fn key_generation(call: Node, code: &str, path: &str) -> Option<Finding> {
    let function = call.child_by_field_name("function")?;
    let module = function.child_by_field_name("object")?;
    let method = function.child_by_field_name("attribute")?;
    let symbol = format!(
        "{}.{}",
        &code[module.byte_range()],
        &code[method.byte_range()]
    );
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut positional = 0;
    let mut size = None;
    for arg in args.named_children(&mut cursor) {
        if arg.kind() == "keyword_argument" {
            let keyword = arg.child_by_field_name("name")?;
            if &code[keyword.byte_range()] == "key_size" {
                size = integer_literal(arg.child_by_field_name("value")?, code);
                break;
            }
        } else if arg.kind() != "comment" {
            if symbol == "rsa.generate_private_key" && positional == 1 {
                size = integer_literal(arg, code);
            }
            positional += 1;
        }
    }

    let pos = function.start_position();
    Some(asset_finding(
        "PrivateKey".into(),
        format!("Detected key generation: {symbol}"),
        CryptoProperties {
            asset_type: "related-crypto-material".into(),
            oid: None,
            algorithm_properties: None,
            related_crypto_material_properties: Some(RelatedCryptoMaterialProperties {
                type_: "private-key".into(),
                id: None,
                algorithm_ref: None,
                size,
                format: None,
                kind: None,
                related_cryptographic_assets: Vec::new(),
            }),
            protocol_properties: None,
            certificate_properties: None,
        },
        &symbol,
        path,
        pos.row + 1,
        pos.column,
    ))
}

fn randomness(call: Node, code: &str, path: &str) -> Option<Finding> {
    let function = call.child_by_field_name("function")?;
    let module = function.child_by_field_name("object")?;
    let method = function.child_by_field_name("attribute")?;
    let module = &code[module.byte_range()];
    let symbol = format!("{module}.{}", &code[method.byte_range()]);
    let (name, strength, primitive) = match module {
        "secrets" => ("secrets", "strong", "drbg"),
        "os" => ("os.urandom", "strong", "drbg"),
        _ => return None,
    };
    let pos = function.start_position();
    Some(asset_finding(
        name.into(),
        format!("Detected {strength} randomness source: {symbol}"),
        CryptoProperties {
            asset_type: "algorithm".into(),
            oid: None,
            algorithm_properties: Some(AlgorithmProperties {
                primitive: Some(primitive.into()),
                crypto_functions: vec!["generate".into()],
                ..Default::default()
            }),
            related_crypto_material_properties: None,
            protocol_properties: None,
            certificate_properties: None,
        },
        &symbol,
        path,
        pos.row + 1,
        pos.column,
    ))
}

fn build_import_router() -> CaptureRouter {
    CaptureRouter::new()
        .on("import_name", library_finding(&pypi::PyPi))
        .on("import_from", library_finding(&pypi::PyPi))
}

impl LanguagePlugin for Python {
    type Facts = PythonContext;

    const NAME: &'static str = "Python";
    const EXTENSIONS: &'static [&'static str] = &["py"];
    const ECOSYSTEM: EcosystemId = EcosystemId::PyPi;

    fn scan_file(&self, file_path: &str, code: &str) -> Result<FileOutput<PythonContext>> {
        let tree = parse_with(tree_sitter_python::LANGUAGE, code, Self::NAME)?;

        let [mut findings, imports] = run_routers(
            [&build_crypto_router(), &build_import_router()],
            &tree,
            code,
            scan_query(),
            file_path,
        );

        let context = enrich_python(tree.root_node(), code, file_path, &mut findings);
        findings.extend(imports);

        Ok(FileOutput {
            findings,
            facts: Some(context),
            syntax_errors: tree.root_node().has_error(),
        })
    }

    /// Resolves module constants, settings and class defaults across Python files, with
    /// module paths taken relative to the source roots (`source_roots`).
    fn resolve_project(
        &self,
        facts: Vec<PythonContext>,
        env: &ProjectEnv<'_>,
        findings: &mut Vec<Finding>,
    ) -> KeepSites {
        if !facts.is_empty() {
            PythonContext::resolve(&facts, &source_roots(env), findings);
        }
        KeepSites::default()
    }

    /// Drops library findings in `.py` files whose import names a top-level package that
    /// the scanned tree defines itself (`pkg/__init__.py` or `src/pkg/__init__.py`), so
    /// imports of local packages are not reported as external libraries.
    fn finish(&self, findings: &mut Vec<Finding>, env: &ProjectEnv<'_>) {
        let local_packages: HashSet<&str> = env
            .files
            .iter()
            .filter_map(|rel_path| local_package(rel_path))
            .collect();
        if local_packages.is_empty() {
            return;
        }
        #[expect(
            clippy::case_sensitive_file_extension_comparisons,
            reason = "D4 (intended): matches `lang::language_in`, which scans `.py` files only, as the interpreter imports them"
        )]
        findings.retain(|f| {
            if f.kind != FindingKind::Library || !f.location.path.ends_with(".py") {
                return true;
            }
            let first = f
                .location
                .snippet
                .as_deref()
                .and_then(|s| s.split('.').next())
                .unwrap_or("");
            !local_packages.contains(first)
        });
    }

    /// `test_*`, `*_test` and `conftest` (pytest conventions).
    fn is_test_file_name(&self, stem: &str) -> bool {
        stem.starts_with("test_") || stem.ends_with("_test") || stem == "conftest"
    }
}

/// The top-level package a file defines when it is `<pkg>/__init__.py` or
/// `src/<pkg>/__init__.py` relative to the scan root.
fn local_package(rel_path: &str) -> Option<&str> {
    let parts: Vec<&str> = rel_path.split('/').collect();
    match parts.as_slice() {
        [pkg, "__init__.py"] | ["src", pkg, "__init__.py"] if !pkg.is_empty() => Some(pkg),
        _ => None,
    }
}

/// Python source roots under which module paths are derived: the scan root and its `src`,
/// and every folder with a `pyproject.toml` and its `src` (sorted, unique). A single-file
/// scan has none.
fn source_roots(env: &ProjectEnv<'_>) -> Vec<String> {
    let Some(root) = env.root else {
        return Vec::new();
    };
    let mut roots: BTreeSet<String> = BTreeSet::new();
    roots.insert(String::new());
    if root.join("src").is_dir() {
        roots.insert("src".to_string());
    }
    for rel_path in env.files {
        let (dir, name) = rel_path.rsplit_once('/').unwrap_or(("", rel_path));
        if name != "pyproject.toml" {
            continue;
        }
        if root.join(dir).join("src").is_dir() {
            roots.insert(if dir.is_empty() {
                "src".to_string()
            } else {
                format!("{dir}/src")
            });
        }
        roots.insert(dir.to_string());
    }
    roots.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::engine::scan_code;

    #[test]
    fn local_packages_are_top_level_or_under_src() {
        assert_eq!(local_package("pkg/__init__.py"), Some("pkg"));
        assert_eq!(local_package("src/pkg/__init__.py"), Some("pkg"));
        assert_eq!(local_package("pkg/sub/__init__.py"), None);
        assert_eq!(local_package("lib/pkg/__init__.py"), None);
        assert_eq!(local_package("__init__.py"), None);
    }

    #[test]
    fn source_roots_follow_pyproject_folders_and_src() {
        let root = std::env::temp_dir().join(format!("gerion-cbom-roots-{}", std::process::id()));
        for dir in ["src", "tools/cli/src", "docs"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let files = [
            "docs/pyproject.toml".to_string(),
            "pyproject.toml".to_string(),
            "setup/pyproject.toml.bak".to_string(),
            "tools/cli/pyproject.toml".to_string(),
        ];
        let env = ProjectEnv {
            root: Some(&root),
            files: &files,
            build_files: &[],
        };
        let roots = source_roots(&env);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(roots, ["", "docs", "src", "tools/cli", "tools/cli/src"]);
        assert!(source_roots(&ProjectEnv::DETACHED).is_empty());
    }

    #[test]
    fn test_python_scanner_crypto() {
        let code = r"
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers import algorithms

        digest = hashes.SHA256()
        digest2 = hashes.MD5()
        c = algorithms.AES(key)
        ";

        let results = scan_code(&Python, "dummy.py", code).unwrap();

        let sha256 = results
            .iter()
            .find(|c| c.name.contains("SHA-256"))
            .expect("SHA256 not found");
        assert_eq!(
            sha256.properties.as_ref().unwrap().oid.as_deref(),
            Some("2.16.840.1.101.3.4.2.1")
        );

        let md5 = results
            .iter()
            .find(|c| c.name.contains("MD5"))
            .expect("MD5 not found");
        assert_eq!(
            md5.properties.as_ref().unwrap().oid.as_deref(),
            Some("1.2.840.113549.2.5")
        );

        let aes = results
            .iter()
            .find(|c| c.name.contains("AES"))
            .expect("AES not found");
        assert_eq!(
            aes.properties
                .as_ref()
                .unwrap()
                .algorithm_properties
                .as_ref()
                .unwrap()
                .primitive
                .as_deref(),
            Some("block-cipher")
        );
    }

    #[test]
    fn test_python_scanner_strict_mode_ignores_generics() {
        let code = r#"
        wrapper.encrypt("Kyber512")
        Cipher("AES")
        print("SHA256")
        "#;

        let results = scan_code(&Python, "generic.py", code).unwrap();

        assert!(
            results
                .iter()
                .find(|c| c.name.contains("KYBER512"))
                .is_none()
        );
        assert!(results.iter().find(|c| c.name.contains("AES")).is_none());
        assert!(
            results
                .iter()
                .find(|c| c.name.contains("SHA-256"))
                .is_none()
        );
    }

    #[test]
    fn test_python_scanner_sca_imports() {
        let code = r"
        import cryptography
        import boto3
        from Crypto.Cipher import AES
        import os
        ";

        let results = scan_code(&Python, "sca.py", code).unwrap();

        let pyca = results
            .iter()
            .find(|c| c.name.contains("pyca/cryptography"))
            .expect("pyca/cryptography lib not found");
        assert_eq!(pyca.kind, FindingKind::Library);
        assert_eq!(pyca.purl.as_deref(), Some("pkg:pypi/cryptography"));

        assert!(results.iter().any(|c| c.name.contains("AWS SDK")));
        assert!(results.iter().any(|c| c.name.contains("PyCryptodome")));
    }

    #[test]
    fn test_python_scanner_m2crypto_cryptodome_pyjwt_sca() {
        let code = r"
import M2Crypto
from M2Crypto import EVP
from Cryptodome.Cipher import AES
import jwt
        ";

        let results = scan_code(&Python, "sca_more.py", code).unwrap();
        let libs: Vec<_> = results
            .iter()
            .filter(|f| f.kind == FindingKind::Library)
            .collect();

        let m2crypto: Vec<_> = libs
            .iter()
            .filter(|f| f.name == "M2Crypto" && f.purl.as_deref() == Some("pkg:pypi/m2crypto"))
            .collect();
        assert_eq!(
            m2crypto.len(),
            2,
            "Expected both `import M2Crypto` and `from M2Crypto import EVP`"
        );

        assert!(libs.iter().any(|f| {
            f.name == "PyCryptodome" && f.purl.as_deref() == Some("pkg:pypi/pycryptodome")
        }));
        assert!(
            libs.iter()
                .any(|f| f.name == "PyJWT" && f.purl.as_deref() == Some("pkg:pypi/pyjwt"))
        );
    }

    #[test]
    fn test_python_scanner_randomness() {
        let code = r"
        import random
        import secrets
        import os

        r0 = random.random()
        token = random.random()
        r2 = secrets.token_hex(16)
        r3 = os.urandom(32)
        ";

        let results = scan_code(&Python, "random.py", code).unwrap();

        let weak: Vec<usize> = results
            .iter()
            .filter(|c| c.name == "random")
            .map(|c| c.location.line)
            .collect();
        assert_eq!(
            weak,
            vec![7],
            "Non-cryptographic random is reported only where it feeds a token"
        );

        let strong_secrets = results
            .iter()
            .find(|c| {
                c.name == "secrets" && c.location.snippet.as_ref().unwrap().contains("token_hex")
            })
            .expect("Secrets randomness not found");
        assert!(strong_secrets.description.contains("strong"));

        assert!(
            results.iter().any(|c| c.name == "os.urandom"
                && c.location.snippet.as_ref().unwrap().contains("urandom"))
        );
    }
}
