// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Provenance of the Kotlin grammar.
//!
//! The Kotlin plugin parses with the crates.io package `tree-sitter-kotlin-codanna` 0.4.0, a
//! repackaging of the canonical grammar, fwcd/tree-sitter-kotlin, which has not published a
//! release compatible with tree-sitter 0.27. This test proves that the package's grammar is
//! upstream's at commit `d6af96d`: the git blob hashes of its generated parser, its scanner
//! and its grammar definition equal those of the files in fwcd's tree at that commit (read
//! once with `gh api repos/fwcd/tree-sitter-kotlin/git/trees/d6af96d?recursive=1`).
//!
//! The package's sources are found with `cargo metadata`, which reports the manifest path of
//! every package of the locked build wherever Cargo keeps it (the registry cache under any
//! `CARGO_HOME`, or a vendored directory under source replacement), so the test does not
//! guess the registry layout. It runs offline and against `Cargo.lock`, for the host platform
//! only: a build fetches only the host's packages, so packages of other targets
//! (`android_system_properties`) may be missing from the cache.

use std::path::PathBuf;
use std::process::Command;

/// The grammar package and the files whose hashes are pinned, with fwcd's blob hash at
/// `d6af96d`.
const PACKAGE: &str = "tree-sitter-kotlin-codanna";
const UPSTREAM_BLOBS: &[(&str, &str)] = &[
    ("src/parser.c", "e8b39ef07db7681695e3a41ae080a64a9f381d70"),
    ("src/scanner.c", "ca79dcf1ec537a14ab6835b80e92bd20675c8db6"),
    ("grammar.js", "abd138c7f2c62eeae6993e8527acdbe2db67005b"),
];

/// The host target triple, from `rustc -vV`.
fn host_triple() -> String {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let output = Command::new(rustc)
        .arg("-vV")
        .output()
        .expect("rustc -vV runs");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("rustc -vV prints the host")
        .to_string()
}

/// The directory of the locked grammar package, from `cargo metadata` for the host platform.
fn package_dir() -> PathBuf {
    let host = host_triple();
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--offline",
            "--filter-platform",
            &host,
            "--manifest-path",
            concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
        ])
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata prints JSON");
    let packages = metadata["packages"].as_array().expect("a package list");
    let matching: Vec<&serde_json::Value> =
        packages.iter().filter(|p| p["name"] == PACKAGE).collect();
    assert_eq!(matching.len(), 1, "exactly one {PACKAGE} in the build");
    let manifest = matching[0]["manifest_path"]
        .as_str()
        .expect("a manifest path");
    PathBuf::from(manifest)
        .parent()
        .expect("the manifest sits in the package directory")
        .to_path_buf()
}

/// The git blob hash of `bytes`: SHA-1 over `blob <length>\0` and the content.
fn git_blob_hash(bytes: &[u8]) -> String {
    let mut sha = sha1_smol::Sha1::new();
    sha.update(format!("blob {}\0", bytes.len()).as_bytes());
    sha.update(bytes);
    sha.digest().to_string()
}

#[test]
fn git_blob_hash_matches_git() {
    // `printf 'hello\n' | git hash-object --stdin`
    assert_eq!(
        git_blob_hash(b"hello\n"),
        "ce013625030ba8dba906f756967f9e9ca394464a"
    );
}

#[test]
fn kotlin_grammar_is_fwcd_upstream_at_d6af96d() {
    let dir = package_dir();
    for (file, expected) in UPSTREAM_BLOBS {
        let bytes = std::fs::read(dir.join(file))
            .unwrap_or_else(|e| panic!("{file} in {}: {e}", dir.display()));
        assert_eq!(
            git_blob_hash(&bytes),
            *expected,
            "{file} differs from fwcd d6af96d"
        );
    }
}
