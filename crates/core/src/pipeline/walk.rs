// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Traversal helpers: the coverage record and scan-root-relative paths.
//!
//! `ScanCoverage` is what a scan reports about itself (files scanned, failures, walk errors,
//! the application name and version, manifest versions); `export_bom` turns it into the BOM
//! `gerion:cbom:*` properties. Paths in findings are always relative to the scan root with
//! `/` separators. Position: used by `collect_findings_with` while it walks the tree.

use std::path::{Component as PathComponent, Path};

use crate::ecosystem::ManifestVersions;

/// What a scan reports about itself, exported as `gerion:cbom:*` metadata properties and the
/// application component.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanCoverage {
    /// Source files scanned without syntax errors (`gerion:cbom:files-scanned`).
    pub files_scanned: usize,
    /// One diagnostic per source file that failed or had syntax errors
    /// (`gerion:cbom:files-failed` counts them).
    pub failures: Vec<String>,
    /// Traversal errors and skipped non-source files, sorted (`gerion:cbom:walk-errors`).
    pub walk_errors: Vec<String>,
    /// The scan root's folder name, the default application name.
    pub root_name: Option<String>,
    /// The application version read from a manifest at the scan root.
    pub root_version: Option<String>,
    /// Exact library versions declared in dependency manifests.
    pub manifest_versions: ManifestVersions,
}

/// Read a file that is not source code, up to `limit` bytes. The error names the
/// file and why it was skipped, for the coverage report.
pub(super) fn read_small(path: &Path, rel: &str, limit: u64) -> Result<Vec<u8>, String> {
    let unreadable = |error: std::io::Error| format!("{rel}: not read ({error})");
    let len = std::fs::metadata(path).map_err(unreadable)?.len();
    if len > limit {
        return Err(format!("{rel}: not read (larger than {limit} bytes)"));
    }
    std::fs::read(path).map_err(unreadable)
}

pub(super) fn relative_location(root: &Path, entry_path: &Path) -> String {
    if let Ok(stripped) = entry_path.strip_prefix(root) {
        let parts: Vec<String> = stripped
            .components()
            .filter_map(|c| match c {
                PathComponent::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if !parts.is_empty() {
            return parts.join("/");
        }
        if let Some(name) = entry_path.file_name() {
            return name.to_string_lossy().into_owned();
        }
    }
    let parts: Vec<String> = entry_path
        .components()
        .filter_map(|c| match c {
            PathComponent::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        entry_path.to_string_lossy().into_owned()
    } else {
        parts.join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_location_normalizes_roots_and_single_files() {
        assert_eq!(
            relative_location(Path::new("/abs/proj"), Path::new("/abs/proj/pkg/keys.py")),
            "pkg/keys.py"
        );
        assert_eq!(
            relative_location(Path::new("."), Path::new("./pkg/keys.py")),
            "pkg/keys.py"
        );
        assert_eq!(
            relative_location(Path::new("../proj"), Path::new("../proj/pkg/keys.py")),
            "pkg/keys.py"
        );
        assert_eq!(
            relative_location(
                Path::new("/abs/proj/keys.py"),
                Path::new("/abs/proj/keys.py")
            ),
            "keys.py"
        );
    }
}
