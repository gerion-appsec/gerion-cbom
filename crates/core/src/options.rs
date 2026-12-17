// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Scan options: target `CycloneDX` version, application name, repository reference and the
//! switches that shape the export (unresolved assets, material scanning).
//! `ScanOptions::default()` is the behaviour of [`crate::execute_scan`].

use std::str::FromStr;

/// The `CycloneDX` schema version of the exported BOM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CycloneDxVersion {
    /// `CycloneDX` 1.6.
    V1_6,
    /// `CycloneDX` 1.7, the default.
    #[default]
    V1_7,
}

impl CycloneDxVersion {
    /// The version as written in `specVersion`: `"1.6"` or `"1.7"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1_6 => "1.6",
            Self::V1_7 => "1.7",
        }
    }
}

impl FromStr for CycloneDxVersion {
    type Err = anyhow::Error;

    fn from_str(version: &str) -> Result<Self, Self::Err> {
        match version {
            "1.6" => Ok(Self::V1_6),
            "1.7" => Ok(Self::V1_7),
            _ => anyhow::bail!("Supported CycloneDX versions are 1.6 and 1.7"),
        }
    }
}

/// Repository and commit of a checkout, recorded in `metadata.component`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VcsReference {
    /// The repository URL, exported as a `vcs` external reference.
    pub url: String,
    /// The scanned commit, exported in `pedigree.commits`.
    pub commit: String,
}

/// Export choices for a file or directory scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOptions {
    /// The `CycloneDX` schema to export.
    pub version: CycloneDxVersion,
    /// The application name in `metadata.component`; the scan root's folder name when
    /// `None`.
    pub name: Option<String>,
    /// The repository and commit of a checkout scan, recorded in `metadata.component`.
    pub vcs: Option<VcsReference>,
    /// Report known crypto calls whose algorithm is chosen at runtime as
    /// `unresolved-<role>` algorithms. Defaults to `true`.
    pub emit_unresolved: bool,
    /// Also read certificate, key and keystore files, TLS settings in configuration
    /// files, and library versions in dependency manifests. Defaults to `true`.
    pub scan_material: bool,
}

impl Default for ScanOptions {
    /// `CycloneDX` 1.7, unresolved assets and material files on, no name or repository.
    fn default() -> Self {
        Self {
            version: CycloneDxVersion::default(),
            name: None,
            vcs: None,
            emit_unresolved: true,
            scan_material: true,
        }
    }
}
