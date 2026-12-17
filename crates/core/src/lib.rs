// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cryptographic asset scanner for Java, Kotlin and Python source, exporting `CycloneDX` 1.6
//! and 1.7 BOMs.
//!
//! gerion-cbom statically analyses source files without running them, and also inventories
//! certificate, key and keystore files, TLS settings in configuration files and library
//! versions in dependency manifests. The behaviour and the output contract are specified in
//! `docs/reference/`, and how the code is organised in `docs/development/architecture.md`
//! (both in the repository).
//!
//! # Pipeline
//!
//! ```text
//! scan_with_options(path, options)
//!   pipeline   walk the tree (ignore files honoured), sort paths
//!              per source file, in parallel: lang::REGISTRY by extension
//!                -> LanguagePlugin::scan_file: parse once, crypto query,
//!                   shared semantic walk (Grammar + Frontend), import query
//!              resolve_project per project group (Java with Kotlin), registry order
//!              material, configuration and manifest files; `loads <path>` linking
//!              finish per language, in registry order
//!              -> (Vec<Finding>, ScanCoverage)
//!   export     resolve and link occurrences, merge into components,
//!              deterministic bom-refs, dependency graph, metadata
//!              -> model::Bom (serialised with serde_json)
//! ```
//!
//! The pipeline (private module `pipeline`) dispatches each file to a language plugin
//! (private module `lang`: one module per language plus one line in its registry). Library
//! rules and manifest readers live in the private `ecosystem` module, and the exporter in the
//! private `export` module. Each stage is deterministic: the same tree gives byte-identical
//! output, whatever the thread timing or hash order.
//!
//! # Public entry points
//!
//! - [`scan_with_options`] with [`ScanOptions`] ([`CycloneDxVersion`], [`VcsReference`])
//!   scans a file or directory and returns a [`model::Bom`]; [`execute_scan`] does so with
//!   the default options (`CycloneDX` 1.7).
//! - [`get_scanner_for_language`] and [`get_scanner_for_path`] return a [`Scanner`] for one
//!   file in memory; [`name_findings`] applies the BOM's naming to its findings (the Python
//!   `scan_code_str`).
//! - [`collect_findings_with`] (or [`collect_findings`], with material files) traverses a
//!   path and returns its [`finding::Finding`]s and [`ScanCoverage`]; [`export_bom`] turns
//!   them into a BOM.
//! - [`catalog::lookup_algorithm`] reads the algorithm catalog; [`model`] holds the serialised
//!   `CycloneDX` types.
//!
//! # Examples
//!
//! Scan a directory and export a `CycloneDX` 1.7 BOM:
//!
//! ```
//! use gerion_cbom_core::{CycloneDxVersion, ScanOptions, scan_with_options};
//!
//! let dir = std::env::temp_dir().join(format!("gerion-cbom-doctest-{}", std::process::id()));
//! std::fs::create_dir_all(&dir)?;
//! std::fs::write(
//!     dir.join("Keys.java"),
//!     "class Keys { void f() throws Exception { \
//!      javax.crypto.Cipher.getInstance(\"AES/GCM/NoPadding\"); } }",
//! )?;
//!
//! let options = ScanOptions {
//!     version: CycloneDxVersion::V1_7,
//!     ..ScanOptions::default()
//! };
//! let bom = scan_with_options(dir.to_str().unwrap(), options)?;
//! assert_eq!(bom.spec_version, "1.7");
//! assert!(bom.components.iter().any(|c| c.name.starts_with("AES")));
//!
//! std::fs::remove_dir_all(&dir)?;
//! # Ok::<(), anyhow::Error>(())
//! ```
//!
//! Scan one snippet in memory, as the Python `scan_code_str` does:
//!
//! ```
//! use gerion_cbom_core::{get_scanner_for_language, name_findings};
//!
//! let scanner = get_scanner_for_language("python").unwrap();
//! let findings = scanner.scan_code("example.py", "import hashlib\nhashlib.sha256(b'x')\n")?;
//! let findings = name_findings(findings);
//! assert!(findings.iter().any(|f| f.name == "SHA-256"));
//! # Ok::<(), anyhow::Error>(())
//! ```

pub mod catalog;
pub mod cipher_suites;
pub mod config_files;
mod ecosystem;
mod export;
mod family;
pub mod finding;
pub mod identifiers;
mod lang;
pub mod material;
pub mod model;
mod options;
mod pipeline;
pub mod scanner;
pub mod utils;

pub use export::{export_bom, name_findings};
pub use options::{CycloneDxVersion, ScanOptions, VcsReference};
pub use pipeline::{
    ScanCoverage, collect_findings, collect_findings_with, execute_scan, scan_with_options,
};
pub use scanner::{
    JavaScanner, PythonScanner, Scanner, get_scanner_for_language, get_scanner_for_path,
};
