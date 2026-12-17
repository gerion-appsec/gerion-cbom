// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Builds the Kotlin crypto query text. The class lists are the JVM API names of the Java
//! detection configuration (`lang/java/config.toml`), which Kotlin calls unchanged; only the
//! patterns differ. The capture names are those of the Java query, so the Kotlin plugin routes
//! them to the same findings.

use crate::lang::engine::alternation as alt;
use crate::lang::java::config::{JavaClassGroup, JavaScannerConfig, java_config};
use std::sync::OnceLock;

static KOTLIN_QUERY: OnceLock<String> = OnceLock::new();

/// The Kotlin crypto query text, built once per process.
pub(super) fn kotlin_crypto_query() -> &'static str {
    KOTLIN_QUERY.get_or_init(|| build_kotlin_query(java_config()))
}

/// The class names of every group, in order.
fn classes(groups: &[JavaClassGroup]) -> Vec<String> {
    groups
        .iter()
        .flat_map(|g| g.classes.iter().cloned())
        .collect()
}

fn build_kotlin_query(cfg: &JavaScannerConfig) -> String {
    let mut parts = Vec::new();

    // Constructors: ClassName(...), the unqualified callee of a call with arguments.
    let ctor_classes = classes(&cfg.constructors);
    if !ctor_classes.is_empty() {
        let p = alt(&ctor_classes);
        parts.push(format!(
            r#"(call_expression
  . (simple_identifier) @class_name
  (call_suffix (value_arguments))
  (#match? @class_name "^({p})$")
) @crypto_instantiation"#
        ));
    }

    // Randomness constructors: SecureRandom().
    let rand_classes = classes(&cfg.randomness_constructors);
    if !rand_classes.is_empty() {
        let p = alt(&rand_classes);
        parts.push(format!(
            r#"(call_expression
  . (simple_identifier) @class_name
  (#match? @class_name "^({p})$")
) @randomness"#
        ));
    }

    // Declared property types: val key: PrivateKey = ..., also nullable (PrivateKey?).
    let type_classes = classes(&cfg.type_declarations);
    if !type_classes.is_empty() {
        let p = alt(&type_classes);
        parts.push(format!(
            r#"(property_declaration
  (variable_declaration
    (user_type . (type_identifier) @type_name .))
  (#match? @type_name "^({p})$")
) @key_declaration
(property_declaration
  (variable_declaration
    (nullable_type (user_type . (type_identifier) @type_name .)))
  (#match? @type_name "^({p})$")
) @key_declaration"#
        ));
    }

    // Enum constants: SignatureAlgorithm.HS256.
    let enum_classes = classes(&cfg.enum_constants);
    if !enum_classes.is_empty() {
        let p = alt(&enum_classes);
        parts.push(format!(
            r#"(navigation_expression
  . (simple_identifier) @enum_class
  (navigation_suffix (simple_identifier) @algo_name)
  (#match? @enum_class "^({p})$")
) @crypto_factory_call"#
        ));
    }

    parts.join("\n\n")
}
