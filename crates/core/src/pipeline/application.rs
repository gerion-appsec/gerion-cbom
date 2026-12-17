// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The scanned application's name and version.
//!
//! The name is the scan root's folder name. The version comes from the ecosystems'
//! manifests at the scan root, in `ecosystem::ECOSYSTEMS` order: `pyproject.toml`
//! (`project.version`, then `tool.poetry.version`), then `pom.xml` (the project's own
//! `version`, then the parent's); a placeholder such as `${revision}` is not a version.
//! Position: read once at the start of `collect_findings_with`, reported in the coverage.

use std::path::Path;

use crate::ecosystem::application_version;

pub(super) fn detect_application(path: &Path) -> (String, Option<String>) {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_owned)
        .or_else(|| {
            std::fs::canonicalize(path)
                .ok()
                .or_else(|| std::env::current_dir().ok().map(|cwd| cwd.join(path)))
                .and_then(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_owned))
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "application".to_string());

    let version = if path.is_dir() {
        application_version(path)
    } else {
        None
    };
    (name, version)
}
