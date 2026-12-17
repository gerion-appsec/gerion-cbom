// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Scan pipeline: tree traversal, per-file dispatch and project-level resolution.
//!
//! `collect_findings_with` walks the tree (honouring ignore files), scans source files in
//! parallel through the language plugins (`lang::REGISTRY`), runs their project passes, then
//! the material and configuration scanners, the library versions and the plugins' `finish`
//! hooks. The result is a flat list of findings plus coverage, which `export::export_bom`
//! turns into a BOM. Output must be deterministic: references and ordering never depend on
//! thread timing or hash order.
//!
//! Position: first stage. `walk` holds the coverage record and path helpers, `project` the
//! per-language grouping and hook order, `loaded_files` the `loads <path>` linking and
//! `application` the scanned application's name and version.

mod application;
pub(crate) mod loaded_files;
pub(crate) mod project;
mod walk;

use std::path::{Path, PathBuf};

use anyhow::Result;
use ignore::WalkBuilder;
use rayon::prelude::*;

use crate::config_files::{MAX_CONFIG_BYTES, is_config_file, scan_config_file};
use crate::ecosystem::{is_build_file, is_manifest_file, manifest_versions};
use crate::export::export_bom;
use crate::finding::Finding;
use crate::lang::{DynLanguage, ProjectEnv, REGISTRY, language_in};
use crate::material::{MAX_MATERIAL_BYTES, is_material_file, scan_material_file};
use crate::model::Bom;
use crate::options::ScanOptions;

use application::detect_application;
use loaded_files::link_loaded_files;
use project::{finish_projects, resolve_projects};
use walk::{read_small, relative_location};

pub use walk::ScanCoverage;

/// Scan a file or directory with the default options.
///
/// # Errors
///
/// Never fails today: unreadable inputs are recorded in the coverage report. The
/// `Result` keeps the public signature stable.
pub fn execute_scan(path: &str) -> Result<Bom> {
    scan_with_options(path, ScanOptions::default())
}

/// Scan a file or directory and export the BOM described by `options`.
///
/// # Errors
///
/// Never fails today: unreadable inputs are recorded in the coverage report. The
/// `Result` keeps the public signature stable.
pub fn scan_with_options(path: &str, options: ScanOptions) -> Result<Bom> {
    let (findings, coverage) = collect_findings_with(path, options.scan_material);
    Ok(export_bom(findings, coverage, options))
}

/// Traverse `path` and scan its source files, material, configuration and manifests
/// ([`collect_findings_with`] with `scan_material` on).
pub fn collect_findings(path: &str) -> (Vec<Finding>, ScanCoverage) {
    collect_findings_with(path, true)
}

/// Traverse `path` and scan its source files; with `scan_material`, also certificate,
/// key and keystore files, TLS configuration files and dependency manifests.
pub fn collect_findings_with(path: &str, scan_material: bool) -> (Vec<Finding>, ScanCoverage) {
    collect_with(REGISTRY, path, scan_material)
}

/// [`collect_findings_with`] over the languages of `registry` instead of `lang::REGISTRY`:
/// source files are dispatched by `registry`'s extensions, and the project passes and
/// `finish` hooks run in `registry` order. The production path passes `lang::REGISTRY`;
/// tests inject other plugins through it.
pub(crate) fn collect_with(
    registry: &[&dyn DynLanguage],
    path: &str,
    scan_material: bool,
) -> (Vec<Finding>, ScanCoverage) {
    let root = Path::new(path);
    let (root_name, root_version) = detect_application(root);
    let mut files = Vec::new();
    let mut walked: Vec<String> = Vec::new();
    let mut walk_errors = Vec::new();
    let mut build_files: Vec<(PathBuf, String)> = Vec::new();
    let mut manifests: Vec<(PathBuf, String)> = Vec::new();
    let mut other_files: Vec<(PathBuf, String, bool)> = Vec::new();
    for entry in WalkBuilder::new(root)
        .standard_filters(true)
        .require_git(false)
        .build()
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                walk_errors.push(error.to_string());
                continue;
            }
        };
        if let Some(error) = entry.error() {
            walk_errors.push(error.to_string());
        }
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            let rel_path = relative_location(root, entry.path());
            if is_build_file(entry.path()) {
                build_files.push((entry.path().to_path_buf(), rel_path.clone()));
            }
            if scan_material {
                if is_manifest_file(entry.path()) {
                    manifests.push((entry.path().to_path_buf(), rel_path.clone()));
                }
                if is_material_file(entry.path()) {
                    other_files.push((entry.path().to_path_buf(), rel_path.clone(), true));
                } else if is_config_file(entry.path()) {
                    other_files.push((entry.path().to_path_buf(), rel_path.clone(), false));
                }
            }
            if let Some(language) = language_in(registry, entry.path()) {
                files.push((entry.into_path(), rel_path.clone(), language));
            }
            walked.push(rel_path);
        }
    }

    files.sort_by(|a, b| a.1.cmp(&b.1));
    walked.sort();
    build_files.sort_by(|a, b| a.1.cmp(&b.1));
    walk_errors.sort();

    let results: Vec<_> = files
        .into_par_iter()
        .map(|(disk_path, rel_path, language)| {
            let result = std::fs::read_to_string(&disk_path)
                .map_err(anyhow::Error::from)
                .and_then(|code| language.scan_file(&rel_path, &code));
            (rel_path, result)
        })
        .collect();

    let mut findings = Vec::new();
    let mut facts = Vec::new();
    let mut files_scanned = 0;
    let mut failures = Vec::new();
    for (rel_path, result) in results {
        match result {
            Ok(scan) => {
                findings.extend(scan.findings);
                if scan.syntax_errors {
                    failures.push(format!(
                        "{rel_path}: syntax errors (partial findings retained)"
                    ));
                } else {
                    if let Some(file_facts) = scan.context {
                        facts.push(file_facts);
                    }
                    files_scanned += 1;
                }
            }
            Err(error) => failures.push(format!("{rel_path}: {error}")),
        }
    }

    let env = ProjectEnv {
        root: Some(root),
        files: &walked,
        build_files: &build_files,
    };
    resolve_projects(registry, facts, &env, &mut findings);

    other_files.sort_by(|a, b| a.1.cmp(&b.1));
    let material_paths: Vec<String> = other_files
        .iter()
        .filter(|(_, _, material)| *material)
        .map(|(_, rel, _)| rel.clone())
        .collect();
    let other_findings: Vec<Result<Vec<Finding>, String>> = other_files
        .into_par_iter()
        .map(|(disk_path, rel_path, material)| {
            if material {
                read_small(&disk_path, &rel_path, MAX_MATERIAL_BYTES)
                    .map(|bytes| scan_material_file(&rel_path, &bytes))
            } else {
                read_small(&disk_path, &rel_path, MAX_CONFIG_BYTES)
                    .map(|bytes| scan_config_file(&rel_path, &String::from_utf8_lossy(&bytes)))
            }
        })
        .collect();
    for result in other_findings {
        match result {
            Ok(found) => findings.extend(found),
            Err(skipped) => walk_errors.push(skipped),
        }
    }
    if scan_material {
        link_loaded_files(&mut findings, &material_paths);
    }
    manifests.sort_by(|a, b| a.1.cmp(&b.1));
    let mut manifest_texts: Vec<(String, String)> = Vec::new();
    for (path, rel) in manifests {
        match read_small(&path, &rel, MAX_CONFIG_BYTES * 4) {
            Ok(bytes) => manifest_texts.push((rel, String::from_utf8_lossy(&bytes).into_owned())),
            Err(skipped) => walk_errors.push(skipped),
        }
    }
    walk_errors.sort();
    let manifest_versions = manifest_versions(&manifest_texts);
    finish_projects(registry, &mut findings, &env);
    (
        findings,
        ScanCoverage {
            files_scanned,
            failures,
            walk_errors,
            root_name: Some(root_name),
            root_version,
            manifest_versions,
        },
    )
}
