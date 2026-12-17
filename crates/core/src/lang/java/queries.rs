// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Builds the Java crypto query text from the embedded detection configuration (`config`).
//! The query is built once per process; the capture names it defines are the contract with the
//! handlers registered in the Java plugin.

use super::config::JavaScannerConfig;
use crate::lang::engine::alternation as alt;
use std::sync::OnceLock;

static JAVA_QUERY: OnceLock<String> = OnceLock::new();

/// The Java crypto query text, built once per process.
pub(super) fn java_crypto_query() -> &'static str {
    JAVA_QUERY.get_or_init(|| build_java_query(super::config::java_config()))
}

fn build_java_query(cfg: &JavaScannerConfig) -> String {
    let mut parts = Vec::new();

    // 2. Constructors — new ClassName(...)
    let ctor_classes: Vec<String> = cfg
        .constructors
        .iter()
        .flat_map(|g| g.classes.iter().cloned())
        .collect();
    if !ctor_classes.is_empty() {
        let p = alt(&ctor_classes);
        parts.push(format!(
            r#"(object_creation_expression
  type: (type_identifier) @class_name
  arguments: (argument_list)
  (#match? @class_name "^({p})$")
) @crypto_instantiation"#
        ));
    }

    // 3. Randomness constructors — new SecureRandom()
    let rand_classes: Vec<String> = cfg
        .randomness_constructors
        .iter()
        .flat_map(|g| g.classes.iter().cloned())
        .collect();
    if !rand_classes.is_empty() {
        let p = alt(&rand_classes);
        parts.push(format!(
            r#"(object_creation_expression
  type: (type_identifier) @class_name
  (#match? @class_name "^({p})$")
) @randomness"#
        ));
    }

    // 5. Type declarations — Key var, PrivateKey var, etc.
    let type_classes: Vec<String> = cfg
        .type_declarations
        .iter()
        .flat_map(|g| g.classes.iter().cloned())
        .collect();
    if !type_classes.is_empty() {
        let p = alt(&type_classes);
        parts.push(format!(
            r#"(field_declaration
  type: (type_identifier) @type_name
  (#match? @type_name "^({p})$")
) @key_declaration
(local_variable_declaration
  type: (type_identifier) @type_name
  (#match? @type_name "^({p})$")
) @key_declaration"#
        ));
    }

    // 6. Enum constants — SignatureAlgorithm.HS256
    let enum_classes: Vec<String> = cfg
        .enum_constants
        .iter()
        .flat_map(|g| g.classes.iter().cloned())
        .collect();
    if !enum_classes.is_empty() {
        let p = alt(&enum_classes);
        parts.push(format!(
            r#"(field_access
  object: (identifier) @enum_class
  field: (identifier) @algo_name
  (#match? @enum_class "^({p})$")
) @crypto_factory_call"#
        ));
    }

    parts.join("\n\n")
}
