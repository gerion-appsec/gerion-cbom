// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Predictable Python `random.*` draws: reported only when the value reaches a
//! key, IV, salt, nonce, token or password use, in the same function or through one call of a
//! helper function defined in the same module.

use super::security_use::{
    MAX_SCAN_DEPTH, collect_identifiers, is_test_source, security_generator, security_sink_call,
    weak_random_finding,
};
use super::taint::{UseSites, ascend};
use super::{ArgPos, CoreAccess, PythonAnalysis, Value};
use crate::finding::{Confidence, FileLocation};
use crate::lang::python::syntax::PythonGrammar;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// Draws returned by a helper function, and helper calls stored as security values.
#[derive(Debug, Default)]
pub(super) struct PyRandomState {
    helpers: Vec<(String, FileLocation)>,
    security_calls: HashMap<String, &'static str>,
}

/// The function whose body holds `node` (not inside a lambda or class of that body).
fn enclosing_function(mut node: Node) -> Option<Node> {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "function_definition" => return Some(parent),
            "lambda" | "class_definition" | "module" => return None,
            _ => node = parent,
        }
    }
    None
}

/// A function defined at module level (possibly decorated): the only helpers that a
/// bare-name call in the same module can reach.
fn is_module_function(function: Node) -> bool {
    let mut parent = function.parent();
    if parent.is_some_and(|p| p.kind() == "decorated_definition") {
        parent = parent.and_then(|p| p.parent());
    }
    parent.is_some_and(|p| p.kind() == "module")
}

fn enclosing_scope(mut node: Node) -> Option<Node> {
    while let Some(parent) = node.parent() {
        if matches!(parent.kind(), "function_definition" | "module") {
            return Some(parent);
        }
        node = parent;
    }
    None
}

/// Identifiers in `node` that name a tainted variable, in source order.
fn collect_uses<'a>(node: Node<'a>, code: &str, vars: &HashSet<String>) -> Vec<Node<'a>> {
    collect_identifiers(node, |n| vars.contains(&code[n.byte_range()]))
}

/// Modules whose calls take keys, IVs, nonces, salts or passwords.
const CRYPTO_MODULES: &[&str] = &[
    "hashlib",
    "hmac",
    "cryptography",
    "Crypto",
    "Cryptodome",
    "jwt",
    "jose",
    "argon2",
    "bcrypt",
    "passlib",
    "pyotp",
    "nacl",
    "oqs",
    "ecdsa",
];

/// Constructors whose first argument is a key.
const KEY_CONSTRUCTORS: &[&str] = &[
    "AES",
    "ChaCha20",
    "Camellia",
    "TripleDES",
    "SM4",
    "AESGCM",
    "AESGCMSIV",
    "AESCCM",
    "AESSIV",
    "AESOCB3",
    "ChaCha20Poly1305",
    "Fernet",
    "HMAC",
    "CMAC",
    "SecretBox",
    "TOTP",
    "HOTP",
];

fn crypto_module(path: &str) -> Option<&str> {
    let root = path.split('.').next().unwrap_or("");
    CRYPTO_MODULES.contains(&root).then_some(root)
}

/// The security use a crypto API keyword argument names.
fn crypto_keyword_use(keyword: &str) -> Option<&'static str> {
    match keyword {
        "key" | "secret" => Some("a key"),
        "iv" | "initialization_vector" => Some("an IV"),
        "nonce" => Some("a nonce"),
        "salt" => Some("a salt"),
        "password" => Some("a password"),
        _ => None,
    }
}

/// The security use of positional argument `index` of crypto API `path` in module `root`.
fn crypto_positional_use(root: &str, path: &str, index: usize) -> Option<&'static str> {
    let leaf = path.rsplit('.').next().unwrap_or(path);
    match (leaf, index) {
        ("CBC" | "CFB" | "CFB8" | "OFB" | "CTR" | "GCM", 0) => Some("an IV"),
        ("ChaCha20", 1) => Some("a nonce"),
        ("pbkdf2_hmac", 1) | ("scrypt", 0) => Some("a password"),
        ("pbkdf2_hmac", 2) | ("hashpw", 1) => Some("a salt"),
        ("new" | "HMAC" | "digest", 0) if root == "hmac" => Some("a key"),
        ("new", 0) if matches!(root, "Crypto" | "Cryptodome") => Some("a key"),
        ("encode", 1) if matches!(root, "jwt" | "jose") => Some("a key"),
        (leaf, 0) if KEY_CONSTRUCTORS.contains(&leaf) => Some("a key"),
        _ => None,
    }
}

impl PythonAnalysis<'_> {
    /// The name a call is made by: the attribute of `obj.f(...)` or `f` itself.
    fn py_callee_name<'s>(&'s self, func: Node) -> &'s str {
        func.child_by_field_name("attribute")
            .map(|a| self.text(a))
            .unwrap_or_else(|| self.text(func))
    }

    /// A call whose argument at `pos` becomes a security value: a crypto API argument
    /// by its role, or the argument of a store call such as `set_password(...)`.
    fn py_call_use(&self, func: Node, pos: Option<ArgPos>) -> Option<&'static str> {
        if let Value::Path(p) = self.value(func)
            && let Some(root) = crypto_module(&p)
        {
            return match pos? {
                ArgPos::Keyword(k) => crypto_keyword_use(k),
                ArgPos::Positional(i) => crypto_positional_use(root, &p, i),
            };
        }
        security_sink_call(self.py_callee_name(func))
    }

    /// The security use a value at `start` reaches before its statement ends; an
    /// identifier it is assigned to is added to `tainted` ([`ascend`] over [`PythonGrammar`]).
    fn py_random_ascent(
        &self,
        start: Node,
        tainted: &mut HashSet<String>,
        helpers: &mut Vec<String>,
    ) -> Option<&'static str> {
        let mut uses = PyUses {
            analysis: self,
            helpers,
        };
        ascend(&mut uses, start, self.core.code, tainted)
    }

    /// A `return` of the value: a function named for security material, or a module-level
    /// helper whose callers in the same module may store the value as one.
    fn py_return_use(&self, ret: Node, helpers: &mut Vec<String>) -> Option<&'static str> {
        let function = enclosing_function(ret)?;
        let name = self.text(function.child_by_field_name("name")?);
        security_generator(name).or_else(|| {
            if is_module_function(function) {
                helpers.push(name.into());
            }
            None
        })
    }

    /// Uses after `after` in `node` of a tainted name, each followed as the draw is. An
    /// assignment that does not derive its target from a tainted name clears it.
    fn py_taint_scan(
        &self,
        node: Node,
        after: usize,
        tainted: &mut HashSet<String>,
        helpers: &mut Vec<String>,
        depth: usize,
    ) -> Option<&'static str> {
        if depth > MAX_SCAN_DEPTH || node.end_byte() <= after {
            return None;
        }
        let later = node.start_byte() >= after;
        if node.start_byte() > after
            && matches!(node.kind(), "function_definition" | "class_definition")
        {
            return None;
        }
        if later && matches!(node.kind(), "assignment" | "augmented_assignment") {
            return self.py_taint_assignment(node, tainted, helpers);
        }
        if later && node.kind() == "identifier" && tainted.contains(self.text(node)) {
            return self.py_random_ascent(node, tainted, helpers);
        }
        let mut c = node.walk();
        let children: Vec<Node> = node.named_children(&mut c).collect();
        children
            .into_iter()
            .find_map(|child| self.py_taint_scan(child, after, tainted, helpers, depth + 1))
    }

    /// An assignment after the draw: follow the tainted names on its right side, after
    /// clearing a plain target that they do not flow into.
    fn py_taint_assignment(
        &self,
        node: Node,
        tainted: &mut HashSet<String>,
        helpers: &mut Vec<String>,
    ) -> Option<&'static str> {
        let lhs = node.child_by_field_name("left")?;
        let rhs = node.child_by_field_name("right")?;
        let uses = collect_uses(rhs, self.core.code, tainted);
        if node.kind() == "assignment" && lhs.kind() == "identifier" {
            tainted.remove(self.text(lhs));
        }
        uses.into_iter()
            .find_map(|u| self.py_random_ascent(u, tainted, helpers))
    }

    /// A `random.*` draw: emit it when it reaches a security use; remember it when it
    /// is returned by a helper whose callers may store it as one.
    pub(super) fn py_random_draw(&mut self, call: Node, f: Node, symbol: &str) {
        if is_test_source(self.core.path) {
            return;
        }
        let mut tainted = HashSet::new();
        let mut helpers = Vec::new();
        let found = self
            .py_random_ascent(call, &mut tainted, &mut helpers)
            .or_else(|| {
                if tainted.is_empty() {
                    return None;
                }
                let scope = enclosing_scope(call)?;
                self.py_taint_scan(scope, call.end_byte(), &mut tainted, &mut helpers, 0)
            });
        let pos = f.start_position();
        let loc = FileLocation {
            symbol: Some(symbol.into()),
            confidence: Confidence::Direct,
            path: self.core.path.into(),
            line: pos.row + 1,
            offset: pos.column,
            snippet: None,
        };
        match found {
            Some(use_) => {
                self.core.findings.push(weak_random_finding(
                    "random",
                    use_,
                    loc,
                    Confidence::Direct,
                ));
            }
            None => {
                for helper in helpers {
                    self.py.random.helpers.push((helper, loc.clone()));
                }
            }
        }
    }

    /// A call of a same-module function whose result is stored as a security value.
    pub(super) fn py_record_security_call(&mut self, call: Node, f: Node) {
        if f.kind() != "identifier" {
            return;
        }
        let mut tainted = HashSet::new();
        let mut helpers = Vec::new();
        if let Some(use_) = self.py_random_ascent(call, &mut tainted, &mut helpers) {
            self.py
                .random
                .security_calls
                .entry(self.text(f).into())
                .or_insert(use_);
        }
    }

    /// Draws returned by a helper whose result a caller in the same module stores as
    /// a security value.
    pub(super) fn py_resolve_random_helpers(&mut self) {
        let helpers = std::mem::take(&mut self.py.random.helpers);
        for (helper, loc) in helpers {
            if let Some(use_) = self.py.random.security_calls.get(&helper) {
                self.core.findings.push(weak_random_finding(
                    "random",
                    use_,
                    loc,
                    Confidence::Proximity,
                ));
            }
        }
    }
}

/// The Python use sites of an ascent: a call argument is a crypto API argument by its role or
/// the argument of a store call; a `return` is a generator function or a module-level helper.
struct PyUses<'s, 'a, 'h> {
    analysis: &'s PythonAnalysis<'a>,
    helpers: &'h mut Vec<String>,
}

impl UseSites for PyUses<'_, '_, '_> {
    type Syntax = PythonGrammar;

    fn argument_use(
        &mut self,
        call: Node<'_>,
        at: Option<ArgPos<'_>>,
        _tainted: &mut HashSet<String>,
    ) -> Option<&'static str> {
        let func = call.child_by_field_name("function")?;
        self.analysis.py_call_use(func, at)
    }

    fn return_use(&mut self, ret: Node<'_>) -> Option<&'static str> {
        self.analysis.py_return_use(ret, self.helpers)
    }
}
