// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Python detection configuration embedded from `config.toml`.
//!
//! The TOML is parsed once per process into plain structs that `queries` turns into the
//! tree-sitter crypto query. Invalid embedded data is a programmer error and panics at first
//! use; the scanner unit tests exercise it.

use serde::Deserialize;
use std::sync::OnceLock;

#[derive(Debug, Deserialize, Default)]
pub(super) struct PythonScannerConfig {
    #[serde(default)]
    pub(super) module_calls: Vec<PythonModuleCallGroup>,
    #[serde(default)]
    pub(super) module_factory: Vec<PythonModuleFactoryGroup>,
    #[serde(default)]
    pub(super) module_direct: Vec<PythonModuleDirectGroup>,
    #[serde(default)]
    pub(super) key_generation: Vec<PythonModuleMethodsGroup>,
    #[serde(default)]
    pub(super) randomness: Vec<PythonModuleMethodsGroup>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PythonModuleCallGroup {
    pub(super) modules: Vec<String>,
    pub(super) classes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PythonModuleFactoryGroup {
    pub(super) modules: Vec<String>,
    pub(super) method: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct PythonModuleDirectGroup {
    pub(super) modules: Vec<String>,
    pub(super) methods: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PythonModuleMethodsGroup {
    pub(super) modules: Vec<String>,
    pub(super) methods: Vec<String>,
}

static PYTHON_CONFIG: OnceLock<PythonScannerConfig> = OnceLock::new();

/// The embedded Python scanner configuration, parsed once per process.
///
/// # Panics
///
/// Panics when the embedded `config.toml` is invalid, which is a programmer error.
pub(super) fn python_config() -> &'static PythonScannerConfig {
    PYTHON_CONFIG.get_or_init(|| {
        toml::from_str(include_str!("config.toml")).expect("python.toml is invalid")
    })
}
