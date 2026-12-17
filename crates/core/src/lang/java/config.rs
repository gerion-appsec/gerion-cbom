// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Java detection configuration embedded from `config.toml`.
//!
//! The TOML is parsed once per process into plain structs. Two consumers read it:
//! `queries` turns `constructors`, `randomness_constructors`, `type_declarations` and
//! `enum_constants` into the tree-sitter crypto query, and the semantic JCA handler reads
//! `factory_methods` and `protocol_factories`. Invalid embedded data is a programmer error and
//! panics at first use; the scanner unit tests exercise it.

use serde::Deserialize;
use std::sync::OnceLock;

#[derive(Debug, Deserialize, Default)]
pub(crate) struct JavaScannerConfig {
    #[serde(default)]
    pub(crate) factory_methods: Vec<JavaFactoryGroup>,
    #[serde(default)]
    pub(crate) constructors: Vec<JavaClassGroup>,
    #[serde(default)]
    pub(crate) type_declarations: Vec<JavaClassGroup>,
    #[serde(default)]
    pub(crate) enum_constants: Vec<JavaClassGroup>,
    #[serde(default)]
    pub(crate) protocol_factories: Vec<JavaFactoryGroup>,
    #[serde(default)]
    pub(crate) randomness_constructors: Vec<JavaClassGroup>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct JavaFactoryGroup {
    pub(crate) classes: Vec<String>,
    pub(crate) method: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct JavaClassGroup {
    pub(crate) classes: Vec<String>,
}

static JAVA_CONFIG: OnceLock<JavaScannerConfig> = OnceLock::new();

/// The embedded Java scanner configuration, parsed once per process.
///
/// # Panics
///
/// Panics when the embedded `config.toml` is invalid, which is a programmer error.
pub(crate) fn java_config() -> &'static JavaScannerConfig {
    JAVA_CONFIG
        .get_or_init(|| toml::from_str(include_str!("config.toml")).expect("java.toml is invalid"))
}
