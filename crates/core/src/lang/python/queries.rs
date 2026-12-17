// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Builds the Python crypto query text from the embedded detection configuration (`config`).
//! The query is built once per process; the capture names it defines are the contract with the
//! handlers registered in the Python plugin.

use super::config::PythonScannerConfig;
use crate::lang::engine::alternation as alt;
use std::sync::OnceLock;

static PYTHON_QUERY: OnceLock<String> = OnceLock::new();

/// The Python crypto query text, built once per process.
pub(super) fn python_crypto_query() -> &'static str {
    PYTHON_QUERY.get_or_init(|| build_python_query(super::config::python_config()))
}

fn build_python_query(cfg: &PythonScannerConfig) -> String {
    let mut parts = Vec::new();

    // 1. module.Class() calls — hashes.SHA256(), algorithms.AES(), kdf.HKDF()
    for group in &cfg.module_calls {
        if group.classes.is_empty() {
            continue;
        }
        let mods = alt(&group.modules);
        let cls = alt(&group.classes);
        parts.push(format!(
            r#"(call
  function: (attribute
    object: (identifier) @module
    attribute: (identifier) @class
  )
  (#match? @module "^({mods})$")
  (#match? @class "^({cls})$")
) @crypto_call"#
        ));
    }

    // 2. module.method("algo") — hashlib.new("sha256")
    for group in &cfg.module_factory {
        let mods = alt(&group.modules);
        let method = &group.method;
        parts.push(format!(
            r#"(call
  function: (attribute
    object: (identifier) @module
    attribute: (identifier) @method
  )
  arguments: (argument_list (string) @algo_name)
  (#match? @module "^({mods})$")
  (#eq? @method "{method}")
) @crypto_call"#
        ));
    }

    // 3. module.method() direct — hashlib.sha256()
    for group in &cfg.module_direct {
        let mods = alt(&group.modules);
        let methods = alt(&group.methods);
        parts.push(format!(
            r#"(call
  function: (attribute
    object: (identifier) @module
    attribute: (identifier) @method
  )
  (#match? @module "^({mods})$")
  (#match? @method "^({methods})$")
) @crypto_direct"#
        ));
    }

    // 4. Key generation — rsa.generate_private_key(...)
    for group in &cfg.key_generation {
        let mods = alt(&group.modules);
        let methods = alt(&group.methods);
        parts.push(format!(
            r#"(call
  function: (attribute
    object: (identifier) @module
    attribute: (identifier) @call_method
  )
  (#match? @module "^({mods})$")
  (#match? @call_method "^({methods})$")
) @key_generation"#
        ));
    }

    // 5. Randomness — secrets.token_hex(), os.urandom()
    for group in &cfg.randomness {
        let mods = alt(&group.modules);
        let methods = alt(&group.methods);
        parts.push(format!(
            r#"(call
  function: (attribute
    object: (identifier) @module
    attribute: (identifier) @call_method
  )
  (#match? @module "^({mods})$")
  (#match? @call_method "^({methods})$")
) @randomness"#
        ));
    }

    parts.join("\n\n")
}
