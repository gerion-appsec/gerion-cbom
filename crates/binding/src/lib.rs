// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Python extension module `gerion_cbom._gerion_cbom`: thin `pyo3` wrappers over the core crate.
//! Each function releases the GIL while it scans and returns a JSON string; every core error
//! becomes a `RuntimeError` (or `ValueError` for an unknown language). No scanning logic lives
//! here, so the Python package and the Rust API cannot drift apart.

use std::fmt::Display;

use gerion_cbom_core::name_findings;
use gerion_cbom_core::{ScanOptions, VcsReference, get_scanner_for_language, scan_with_options};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;

fn runtime_error(error: impl Display) -> PyErr {
    PyRuntimeError::new_err(error.to_string())
}

/// Scan with the given options and serialize the BOM without holding the GIL.
fn export_json(py: Python<'_>, path: &str, options: ScanOptions) -> PyResult<String> {
    py.detach(|| {
        let bom = scan_with_options(path, options).map_err(runtime_error)?;
        serde_json::to_string_pretty(&bom).map_err(runtime_error)
    })
}

/// Scan a file or directory and return a `CycloneDX` JSON document.
#[pyfunction(signature = (path, *, spec_version="1.7", name=None, emit_unresolved=true, scan_material=true))]
fn scan_directory(
    py: Python<'_>,
    path: &str,
    spec_version: &str,
    name: Option<String>,
    emit_unresolved: bool,
    scan_material: bool,
) -> PyResult<String> {
    let options = ScanOptions {
        version: spec_version.parse().map_err(runtime_error)?,
        name,
        emit_unresolved,
        scan_material,
        ..ScanOptions::default()
    };
    export_json(py, path, options)
}

/// Scan a repository checkout and record its repository URL and commit in
/// `metadata.component`.
#[pyfunction(signature = (path, *, vcs_url, commit, spec_version="1.7", name=None, emit_unresolved=true, scan_material=true))]
#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are the Python function's keyword arguments (see the signature above), so they cannot be grouped without changing the public API"
)]
fn scan_checkout(
    py: Python<'_>,
    path: &str,
    vcs_url: String,
    commit: String,
    spec_version: &str,
    name: Option<String>,
    emit_unresolved: bool,
    scan_material: bool,
) -> PyResult<String> {
    let options = ScanOptions {
        version: spec_version.parse().map_err(runtime_error)?,
        name,
        vcs: Some(VcsReference {
            url: vcs_url,
            commit,
        }),
        emit_unresolved,
        scan_material,
    };
    export_json(py, path, options)
}

/// Scan source text with a registered language scanner.
#[pyfunction]
fn scan_code_str(py: Python<'_>, code: &str, lang: &str) -> PyResult<String> {
    let scanner = get_scanner_for_language(lang)
        .ok_or_else(|| PyValueError::new_err(format!("Unknown language: {lang}")))?;
    py.detach(|| {
        let findings = scanner.scan_code("dummy", code).map_err(runtime_error)?;
        serde_json::to_string(&name_findings(findings)).map_err(runtime_error)
    })
}

#[pymodule]
fn _gerion_cbom(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(scan_directory, m)?)?;
    m.add_function(wrap_pyfunction!(scan_checkout, m)?)?;
    m.add_function(wrap_pyfunction!(scan_code_str, m)?)?;
    Ok(())
}
