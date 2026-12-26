// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Python scope handling of the semantic pass: class bodies, attribute and assignment
//! tracking, thin-wrapper summaries and the post-visit hook that reports bare algorithm
//! references and standard identifier strings. Extends `PythonAnalysis` with the state the
//! Python handlers in `python` need.

use super::python::{
    emit_django_hasher_findings, emit_passlib_scheme_finding, is_known_algorithm_path,
    lookup_django_hasher,
};
use super::python_frontend::{PyAttrBinding, PyClassScope};
use super::python_project::{InstanceDef, PendingPyKind, PendingPySite, PyConstValue, SymbolDef};
use super::{
    AlgorithmSpec, CoreAccess, Grammar, InstanceKind, PythonAnalysis, Value, provider_purl_for_path,
};
use crate::catalog::{CryptoType, lookup_algorithm};
use crate::ecosystem::pypi;
use crate::finding::{Confidence, FileLocation};
use crate::identifiers::{StandardIdentifier, lookup_noise, lookup_standard_identifier};
use crate::lang::python::syntax::{PythonGrammar, bytes_text};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

impl PythonAnalysis<'_> {
    /// True when currently directly inside a Python class body (class attributes, not inside a method).
    pub(super) fn in_py_class_body(&self) -> bool {
        self.py.class_stack.last().is_some_and(|c| !c.in_method)
    }

    pub(super) fn py_enter_class(&mut self, n: Node) {
        let name = n
            .child_by_field_name("name")
            .map(|id| self.text(id).to_string())
            .unwrap_or_default();
        let mut bases = Vec::new();
        let mut is_settings = false;
        if let Some(supers) = n.child_by_field_name("superclasses") {
            let mut c = supers.walk();
            for base in supers.named_children(&mut c) {
                if let Some(path) = self.resolve_node_path_from_bindings(base) {
                    let short = path.rsplit('.').next().unwrap_or(&path);
                    if matches!(short, "BaseSettings" | "BaseModel")
                        || self
                            .py
                            .classes_done
                            .get(short)
                            .is_some_and(|cls| cls.is_settings)
                    {
                        is_settings = true;
                    }
                    bases.push(path);
                }
            }
        }
        let mutated_attrs = n
            .child_by_field_name("body")
            .map(|body| collect_mutated_self_attrs(body, self.core.code))
            .unwrap_or_default();
        self.py.class_stack.push(PyClassScope {
            name,
            is_settings,
            bases,
            class_attrs: HashMap::new(),
            init_attrs: HashMap::new(),
            in_init: false,
            in_method: false,
            mutated_attrs,
        });
    }

    pub(super) fn py_exit_class(&mut self) {
        let Some(scope) = self.py.class_stack.pop() else {
            return;
        };
        if !scope.name.is_empty() {
            // Register top-level classes in PythonContext so other modules can inspect their attributes.
            if self.py.class_stack.is_empty() && self.py.fn_depth == 0 {
                let entry = self
                    .py
                    .project
                    .classes
                    .entry(scope.name.clone())
                    .or_default();
                entry.is_settings = scope.is_settings;
                entry.bases.clone_from(&scope.bases);
            }
            self.py.classes_done.insert(scope.name.clone(), scope);
        }
    }

    fn resolve_node_path_from_bindings(&self, node: Node) -> Option<String> {
        match node.kind() {
            "identifier" => {
                let name = self.text(node);
                match self.core.bindings.get(name) {
                    Some(Value::Path(p)) => Some(p.clone()),
                    _ => Some(name.to_string()),
                }
            }
            "attribute" => {
                let obj = node.child_by_field_name("object")?;
                let attr = node.child_by_field_name("attribute")?;
                let prefix = self.resolve_node_path_from_bindings(obj)?;
                Some(format!("{prefix}.{}", self.text(attr)))
            }
            _ => None,
        }
    }

    pub(super) fn py_lookup_self_or_cls_attr(
        &mut self,
        node: Node,
        is_self: bool,
        attr: &str,
    ) -> Value {
        let Some(cls) = self.py.class_stack.last() else {
            return Value::Unknown;
        };
        let found: Option<Option<PyAttrBinding>> = if is_self {
            if let Some(slot) = cls.init_attrs.get(attr) {
                Some(slot.clone())
            } else if !cls.mutated_attrs.contains(attr) {
                cls.class_attrs.get(attr).cloned()
            } else {
                Some(None)
            }
        } else {
            cls.class_attrs.get(attr).cloned()
        };

        let binding = match found {
            Some(Some(b)) => Some(b),
            Some(None) => None,
            None => {
                // Walk intra-file base classes for inherited class defaults.
                let bases = cls.bases.clone();
                self.lookup_inherited_class_attr(&bases, attr, 0)
            }
        };

        let Some(b) = binding else {
            return Value::Unknown;
        };
        if b.grounded {
            self.py.grounded_paths.insert(node.id());
        }
        self.core.node_confidence.insert(node.id(), b.confidence);
        b.value
    }

    fn lookup_inherited_class_attr(
        &self,
        bases: &[String],
        attr: &str,
        depth: usize,
    ) -> Option<PyAttrBinding> {
        if depth > 6 {
            return None;
        }
        for base in bases {
            let short = base.rsplit('.').next().unwrap_or(base);
            if let Some(parent) = self.py.classes_done.get(short) {
                if let Some(slot) = parent.class_attrs.get(attr) {
                    return slot.clone();
                }
                if let Some(found) =
                    self.lookup_inherited_class_attr(&parent.bases, attr, depth + 1)
                {
                    return Some(found);
                }
            }
        }
        None
    }

    pub(super) fn py_none_guard_var(&self, if_node: Node) -> Option<String> {
        // Must have no `elif_clause` or `else_clause`.
        if if_node.child_by_field_name("alternative").is_some() {
            return None;
        }
        let cond = if_node.child_by_field_name("condition")?;
        if cond.kind() != "comparison_operator" {
            return None;
        }
        let cond_text = self.text(cond).trim();
        let (lhs, rhs) = cond_text.split_once(" is ")?;
        if rhs.trim() != "None" {
            return None;
        }
        let var = lhs.trim();
        if var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !var.is_empty() {
            Some(var.to_string())
        } else {
            None
        }
    }

    /// Detect module-level single-return wrappers:
    /// - `def _lazy_sha1(s=b""): return hashlib.sha1(s)` -> algorithm wrapper
    /// - `def get_settings(): return Settings()` -> class factory wrapper
    pub(super) fn py_record_thin_wrapper(&mut self, fn_node: Node) {
        let Some(name_node) = fn_node.child_by_field_name("name") else {
            return;
        };
        let fn_name = self.text(name_node).to_string();
        let Some(body) = fn_node.child_by_field_name("body") else {
            return;
        };
        let mut cursor = body.walk();
        let stmts: Vec<Node> = body
            .named_children(&mut cursor)
            .filter(|ch| {
                if ch.kind() == "comment" {
                    return false;
                }
                // Skip leading docstring: `expression_statement` containing a single `string`.
                if ch.kind() == "expression_statement"
                    && ch.named_child_count() == 1
                    && ch.named_child(0).is_some_and(|s| s.kind() == "string")
                {
                    return false;
                }
                true
            })
            .collect();
        if stmts.len() != 1 || stmts[0].kind() != "return_statement" {
            return;
        }
        let Some(ret_expr) = stmts[0].named_child(0) else {
            return;
        };
        if ret_expr.kind() != "call" {
            return;
        }
        let Some(func) = ret_expr.child_by_field_name("function") else {
            return;
        };
        if let Value::Path(p) = self.value(func) {
            if is_known_algorithm_path(&p)
                && (self.py.grounded_paths.contains(&func.id()) || p.starts_with("hashlib."))
            {
                self.core
                    .bindings
                    .insert(fn_name.clone(), Value::Path(p.clone()));
                self.core
                    .binding_confidence
                    .insert(fn_name.clone(), Confidence::Resolved);
                let pos = fn_node.start_position();
                let sym = SymbolDef {
                    value: PyConstValue::AlgorithmPath(p),
                    line: pos.row + 1,
                    snippet: format!("def {fn_name}(...)"),
                    confidence: Confidence::Resolved,
                };
                self.py
                    .project
                    .module_symbols
                    .entry(fn_name)
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(sym));
                return;
            }
            if let Value::Instance(kind, cls_path, _) = self.value(ret_expr)
                && kind == InstanceKind::PyClass
            {
                self.py.class_factories.insert(fn_name, cls_path);
            }
        }
    }

    pub(super) fn py_handle_assignment(&mut self, n: Node) {
        let Some(left) = n.child_by_field_name("left") else {
            return;
        };
        let rhs = n.child_by_field_name("right");

        // Item 6: Django `PASSWORD_HASHERS = [...]` or `settings.PASSWORD_HASHERS = [...]`.
        let is_password_hashers = match left.kind() {
            "identifier" => self.text(left) == "PASSWORD_HASHERS",
            "attribute" => left
                .child_by_field_name("attribute")
                .is_some_and(|a| self.text(a) == "PASSWORD_HASHERS"),
            _ => false,
        };
        if is_password_hashers && let Some(rhs_node) = rhs {
            self.py_django_password_hashers(rhs_node);
        }

        // Item 3: `self.<attr> = <rhs>` inside `__init__`.
        if left.kind() == "attribute"
            && let Some(obj) = left.child_by_field_name("object")
            && obj.kind() == "identifier"
            && self.text(obj) == "self"
            && let Some(attr_node) = left.child_by_field_name("attribute")
            && self.py.class_stack.last().is_some_and(|c| c.in_init)
        {
            let attr = self.text(attr_node).to_string();
            let rhs_val = rhs.map(|r| self.value(r)).unwrap_or_default();
            let grounded = rhs.is_some_and(|r| self.py.grounded_paths.contains(&r.id()));
            let conf = rhs
                .and_then(|r| self.core.node_confidence.get(&r.id()).copied())
                .unwrap_or(Confidence::Resolved);
            if let Some(cls) = self.py.class_stack.last_mut() {
                if cls.mutated_attrs.contains(&attr) || self.py.branch_depth > 0 {
                    cls.init_attrs.insert(attr, None);
                } else if rhs_val != Value::Unknown {
                    let binding = PyAttrBinding {
                        value: rhs_val,
                        grounded,
                        confidence: conf,
                    };
                    cls.init_attrs
                        .entry(attr)
                        .and_modify(|slot| *slot = None)
                        .or_insert(Some(binding));
                } else {
                    cls.init_attrs.insert(attr, None);
                }
            }
            return;
        }

        if left.kind() != "identifier" {
            return;
        }
        let var_name = self.text(left).to_string();
        let rhs_val = rhs.map(|r| self.value(r)).unwrap_or_default();
        let rhs_grounded = rhs.is_some_and(|r| self.py.grounded_paths.contains(&r.id()));
        let rhs_conf = rhs.and_then(|r| self.core.node_confidence.get(&r.id()).copied());

        // Case 1: Class attribute directly inside a class body (`not in_method`).
        if self.in_py_class_body() {
            let is_top_class = self.py.class_stack.len() == 1 && self.py.fn_depth == 0;
            let cls_name = self.py.class_stack.last().unwrap().name.clone();
            let const_val = rhs.and_then(|r| self.value_to_py_const(&rhs_val, r));

            if let Some(cls) = self.py.class_stack.last_mut() {
                if rhs.is_none() || self.py.branch_depth > 0 || rhs_val == Value::Unknown {
                    cls.class_attrs.insert(var_name.clone(), None);
                } else {
                    let binding = PyAttrBinding {
                        value: rhs_val.clone(),
                        grounded: rhs_grounded,
                        confidence: Confidence::ConfigurationDefault,
                    };
                    cls.class_attrs
                        .entry(var_name.clone())
                        .and_modify(|slot| *slot = None)
                        .or_insert(Some(binding));
                }
            }

            if is_top_class && !cls_name.is_empty() {
                let snippet = format_assignment_snippet(&var_name, rhs.map(|r| self.text(r)));
                let class_def = self.py.project.classes.entry(cls_name).or_default();
                if rhs.is_none() || self.py.branch_depth > 0 {
                    class_def.attrs.insert(var_name.clone(), None);
                } else if let Some(val) = const_val {
                    let sym = SymbolDef {
                        value: val,
                        line: n.start_position().row + 1,
                        snippet,
                        confidence: Confidence::ConfigurationDefault,
                    };
                    class_def
                        .attrs
                        .entry(var_name.clone())
                        .and_modify(|slot| *slot = None)
                        .or_insert(Some(sym));
                } else {
                    class_def.attrs.insert(var_name.clone(), None);
                }
            }

            self.core.bindings.insert(var_name.clone(), rhs_val);
            self.core
                .binding_confidence
                .insert(var_name, Confidence::ConfigurationDefault);
            return;
        }

        // Case 2: Module top-level assignment (not inside any function or class).
        if self.py.class_stack.is_empty() && self.py.fn_depth == 0 {
            // Check for module-level class instance: `settings = Settings(...)` or `settings = get_settings()`.
            if let Value::Instance(ref kind, ref cls_path, _) = rhs_val
                && *kind == InstanceKind::PyClass
            {
                if self.py.branch_depth > 0 {
                    self.py.project.instances.insert(var_name.clone(), None);
                } else {
                    let overrides = rhs
                        .map(|r| self.extract_instantiation_overrides(r))
                        .unwrap_or_default();
                    let inst = InstanceDef {
                        class_path: cls_path.clone(),
                        overrides,
                    };
                    self.py
                        .project
                        .instances
                        .entry(var_name.clone())
                        .and_modify(|slot| *slot = None)
                        .or_insert(Some(inst));
                }
                // Bind `settings` to `Value::Path("settings")` so same-file `settings.ATTR`
                // resolves through `instances["settings"]` in the project pass.
                self.core
                    .bindings
                    .insert(var_name.clone(), Value::Path(var_name.clone()));
                self.core.binding_confidence.remove(&var_name);
                return;
            }

            // Module-level constant assignment.
            if self.py.branch_depth > 0 {
                self.py
                    .project
                    .module_symbols
                    .insert(var_name.clone(), None);
            } else if let Some(rhs_node) = rhs
                && let Some(const_val) = self.value_to_py_const(&rhs_val, rhs_node)
            {
                let sym = SymbolDef {
                    value: const_val,
                    line: n.start_position().row + 1,
                    snippet: format_assignment_snippet(&var_name, Some(self.text(rhs_node))),
                    confidence: rhs_conf.unwrap_or(Confidence::Resolved),
                };
                self.py
                    .project
                    .module_symbols
                    .entry(var_name.clone())
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(sym));
            } else {
                // Non-constant or bare annotation poisons any earlier constant of the same name.
                self.py
                    .project
                    .module_symbols
                    .insert(var_name.clone(), None);
            }
        }

        // Normal local / module binding update.
        self.core.bindings.insert(var_name.clone(), rhs_val);
        if let Some(c) = rhs_conf {
            self.core.binding_confidence.insert(var_name, c);
        } else {
            self.core.binding_confidence.remove(&var_name);
        }
    }

    fn extract_instantiation_overrides(&self, call: Node) -> HashMap<String, SymbolDef> {
        let mut overrides = HashMap::new();
        if call.kind() != "call" {
            return overrides;
        }
        for arg in PythonGrammar::arguments(call) {
            if arg.kind() == "keyword_argument"
                && let (Some(k), Some(v_node)) = (
                    arg.child_by_field_name("name"),
                    arg.child_by_field_name("value"),
                )
            {
                let key = self.text(k).to_string();
                let val = self.value(v_node);
                if let Some(const_val) = self.value_to_py_const(&val, v_node) {
                    overrides.insert(
                        key.clone(),
                        SymbolDef {
                            value: const_val,
                            line: arg.start_position().row + 1,
                            snippet: format_assignment_snippet(&key, Some(self.text(v_node))),
                            confidence: Confidence::ConfigurationDefault,
                        },
                    );
                }
            }
        }
        overrides
    }

    fn value_to_py_const(&self, val: &Value, rhs_node: Node) -> Option<PyConstValue> {
        match val {
            Value::Literal(s) if s.len() <= 200 => Some(PyConstValue::Literal(s.clone())),
            Value::Integer(i) => Some(PyConstValue::Integer(*i)),
            Value::LiteralSet(list) if !list.is_empty() => {
                Some(PyConstValue::LiteralList(list.clone()))
            }
            Value::Path(p) => {
                if is_known_algorithm_path(p)
                    && (self.py.grounded_paths.contains(&rhs_node.id())
                        || p.starts_with("hashlib."))
                {
                    Some(PyConstValue::AlgorithmPath(p.clone()))
                } else {
                    Some(PyConstValue::Ref(p.clone()))
                }
            }
            _ => None,
        }
    }

    /// Item 6: Django `PASSWORD_HASHERS` setting list/tuple of hasher class paths.
    fn py_django_password_hashers(&mut self, rhs: Node) {
        if matches!(rhs.kind(), "list" | "tuple" | "set") {
            let mut c = rhs.walk();
            for elem in rhs.named_children(&mut c) {
                if elem.kind() == "comment" {
                    continue;
                }
                match self.value(elem) {
                    Value::Literal(class_path) => {
                        if lookup_django_hasher(&class_path).is_some() {
                            let pos = elem.start_position();
                            let loc = FileLocation {
                                symbol: Some("PASSWORD_HASHERS".into()),
                                confidence: Confidence::ConfigurationDefault,
                                path: self.core.path.into(),
                                line: pos.row + 1,
                                offset: pos.column,
                                snippet: Some(self.text(elem).into()),
                            };
                            self.core
                                .findings
                                .extend(emit_django_hasher_findings(&loc, &class_path));
                        }
                    }
                    Value::Path(p) => {
                        let pos = elem.start_position();
                        self.py.project.pending.push(PendingPySite {
                            loc: FileLocation {
                                symbol: Some("PASSWORD_HASHERS".into()),
                                confidence: Confidence::ConfigurationDefault,
                                path: self.core.path.into(),
                                line: pos.row + 1,
                                offset: pos.column,
                                snippet: Some(self.text(elem).into()),
                            },
                            provider: None,
                            kind: PendingPyKind::DjangoPasswordHasher { target_path: p },
                        });
                    }
                    _ => {}
                }
            }
            return;
        }
        match self.value(rhs) {
            Value::LiteralSet(items) => {
                let pos = rhs.start_position();
                for class_path in items {
                    if lookup_django_hasher(&class_path).is_some() {
                        let loc = FileLocation {
                            symbol: Some("PASSWORD_HASHERS".into()),
                            confidence: Confidence::ConfigurationDefault,
                            path: self.core.path.into(),
                            line: pos.row + 1,
                            offset: pos.column,
                            snippet: Some(class_path.clone()),
                        };
                        self.core
                            .findings
                            .extend(emit_django_hasher_findings(&loc, &class_path));
                    }
                }
            }
            Value::Path(p) => {
                let pos = rhs.start_position();
                self.py.project.pending.push(PendingPySite {
                    loc: FileLocation {
                        symbol: Some("PASSWORD_HASHERS".into()),
                        confidence: Confidence::ConfigurationDefault,
                        path: self.core.path.into(),
                        line: pos.row + 1,
                        offset: pos.column,
                        snippet: Some(self.text(rhs).into()),
                    },
                    provider: None,
                    kind: PendingPyKind::DjangoPasswordHasher { target_path: p },
                });
            }
            _ => {}
        }
    }

    /// Post-visit hook for Python expressions:
    /// - Step 3.11.1: bare algorithm references (e.g. `hashlib.sha256`, `hashes.SHA256`, `algorithms.AES`)
    /// - Step 3.11.2: standard identifier strings (JWA, SSH, TLS) in dict keys, comparisons, or arguments
    pub(super) fn py_post_visit(&mut self, n: Node, value: &Value) {
        match n.kind() {
            "attribute" | "identifier" => {
                if let Value::Path(path) = value {
                    self.py_algorithm_reference(n, path);
                }
            }
            "string" => match value {
                Value::Literal(text) => self.py_standard_identifier_string(n, text),
                // `b"ssh-ed25519"`: the value keeps only the length, the source has the text.
                Value::Bytes(_) => {
                    if let Some(text) = bytes_text(self.text(n)) {
                        self.py_standard_identifier_string(n, text);
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    /// Step 3.11.1 — Emit a bare (non-called) algorithm reference with confidence 0.8.
    fn py_algorithm_reference(&mut self, n: Node, path: &str) {
        // Only these roots can emit below. Checking them first spares the ancestor walk of
        // `is_standalone_reference` for almost every identifier.
        if !REFERENCE_ROOTS.iter().any(|root| path.starts_with(root))
            || !is_standalone_reference(n, self.core.code)
        {
            return;
        }
        // Only recognize paths grounded in a real import (or stdlib hashlib).
        let bound = self.bound_root_path::<PythonGrammar>(n).or_else(|| {
            self.py
                .grounded_paths
                .contains(&n.id())
                .then(|| path.to_string())
        });
        if bound.is_none() && !path.starts_with("hashlib.") {
            return;
        }
        let provider = bound
            .as_deref()
            .and_then(|p| provider_purl_for_path(&pypi::PyPi, p))
            .or_else(|| {
                path.starts_with("hashlib.")
                    .then(|| pypi::PYTHON_STDLIB.into())
            });
        let ref_confidence = if self.in_py_class_body() {
            Confidence::ConfigurationDefault
        } else {
            self.core
                .node_confidence
                .get(&n.id())
                .copied()
                .unwrap_or(Confidence::Resolved)
                .min(Confidence::Resolved)
        };

        // Item 6: standalone `passlib.hash.<scheme>` reference (e.g. `HASHER = passlib.hash.pbkdf2_sha256`).
        if let Some(scheme) = path.strip_prefix("passlib.hash.")
            && !scheme.contains('.')
        {
            let pos = n.start_position();
            let loc = FileLocation {
                symbol: Some(self.text(n).into()),
                confidence: ref_confidence,
                path: self.core.path.into(),
                line: pos.row + 1,
                offset: pos.column,
                snippet: Some(self.text(n).into()),
            };
            if let Some(finding) =
                emit_passlib_scheme_finding(loc, self.text(n), scheme, None, provider)
            {
                self.core.findings.push(finding);
                let idx = self.core.findings.len() - 1;
                self.record_ref_finding(n, idx);
            }
            return;
        }

        // stdlib ssl.TLSVersion.*
        if let Some(ver) = path.strip_prefix("ssl.TLSVersion.") {
            let proto =
                matches!(ver, "SSLv3" | "TLSv1" | "TLSv1_1" | "TLSv1_2" | "TLSv1_3").then_some(ver);
            if let Some(proto_str) = proto {
                self.emit_protocol(n, proto_str, self.text(n), provider);
                let idx = self.core.findings.len() - 1;
                self.core.findings[idx].location.confidence = Confidence::Resolved;
                self.record_ref_finding(n, idx);
            }
            return;
        }

        // Resolve known algorithm objects across stdlib hashlib, pyca/cryptography, and PyCryptodome.
        let resolved: Option<(String, &str, Option<&str>, Option<String>)> =
            if let Some(name) = path.strip_prefix("hashlib.") {
                resolve_hashlib_ref(name).map(|(alg, prim)| (alg, prim, None, None))
            } else if let Some(pyca) = path.strip_prefix("cryptography.") {
                let ppath = pyca.strip_prefix("hazmat.primitives.").unwrap_or(pyca);
                if let Some(h) = ppath.strip_prefix("hashes.") {
                    resolve_pyca_hash_ref(h).map(|(alg, prim)| (alg, prim, None, None))
                } else if let Some(a) = ppath
                    .strip_prefix("ciphers.algorithms.")
                    .or_else(|| pyca.strip_prefix("hazmat.decrepit.ciphers.algorithms."))
                {
                    resolve_pyca_cipher_ref(a).map(|(alg, prim)| {
                        let sibling_mode = self.sibling_pyca_mode(n);
                        let eff_prim = match (prim, sibling_mode) {
                            ("block-cipher", Some("gcm" | "ccm" | "other")) => "ae",
                            _ => prim,
                        };
                        (alg, eff_prim, sibling_mode, None)
                    })
                } else if let Some(aead) = ppath.strip_prefix("ciphers.aead.") {
                    match aead {
                        "AESGCM" => Some(("AES-GCM".into(), "ae", Some("gcm"), None)),
                        "AESCCM" => Some(("AES-CCM".into(), "ae", Some("ccm"), None)),
                        "AESOCB3" => Some(("AES-OCB3".into(), "ae", Some("other"), None)),
                        "AESGCMSIV" => Some(("AES-GCM-SIV".into(), "ae", Some("other"), None)),
                        "AESSIV" => Some(("AES-SIV".into(), "ae", Some("other"), None)),
                        "ChaCha20Poly1305" => Some(("ChaCha20-Poly1305".into(), "ae", None, None)),
                        _ => None,
                    }
                } else if let Some(curve_cls) = ppath.strip_prefix("asymmetric.ec.") {
                    let curve = match curve_cls {
                        "SECP192R1" => Some("nist/P-192"),
                        "SECP224R1" => Some("nist/P-224"),
                        "SECP256R1" => Some("nist/P-256"),
                        "SECP384R1" => Some("nist/P-384"),
                        "SECP521R1" => Some("nist/P-521"),
                        "SECP256K1" => Some("secg/secp256k1"),
                        _ => None,
                    };
                    curve.map(|c| ("EC".into(), "pke", None, Some(c.into())))
                } else if let Some(key) = ppath.strip_prefix("asymmetric.")
                    && self.is_mapped_value(n)
                {
                    resolve_pyca_key_class(key).map(|(alg, prim)| (alg.into(), prim, None, None))
                } else {
                    None
                }
            } else if let Some(crypto) = path
                .strip_prefix("Crypto.")
                .or_else(|| path.strip_prefix("Cryptodome."))
            {
                if let Some(h) = crypto.strip_prefix("Hash.") {
                    resolve_pycryptodome_hash_ref(h).map(|(alg, prim)| (alg, prim, None, None))
                } else if let Some(c) = crypto.strip_prefix("Cipher.") {
                    resolve_pycryptodome_cipher_ref(c).map(|(alg, prim)| (alg, prim, None, None))
                } else {
                    None
                }
            } else {
                None
            };

        if let Some((alg, prim, mode, curve)) = resolved {
            self.algorithm(
                n,
                AlgorithmSpec::new(self.text(n), &alg, prim)
                    .mode(mode)
                    .curve(curve)
                    .provider(provider),
            );
            let idx = self.core.findings.len() - 1;
            self.core.findings[idx].location.confidence = ref_confidence;
            self.record_ref_finding(n, idx);
        }
    }

    /// Whether `n` is a value of a dictionary, other than the fields of a `TypedDict`, which are
    /// type annotations.
    fn is_mapped_value(&self, n: Node) -> bool {
        let Some(pair) = n.parent().filter(|p| p.kind() == "pair") else {
            return false;
        };
        let function = pair
            .parent()
            .and_then(|dictionary| dictionary.parent())
            .filter(|arguments| arguments.kind() == "argument_list")
            .and_then(|arguments| arguments.parent())
            .and_then(|call| call.child_by_field_name("function"));
        !function.is_some_and(|f| {
            matches!(self.value(f), Value::Path(p)
                if matches!(p.as_str(), "typing.TypedDict" | "typing_extensions.TypedDict"))
        })
    }

    /// When `algorithms.AES` appears inside a tuple/dict/list alongside `modes.CTR`,
    /// return the mode string so the reference captures `AES-CTR`.
    fn sibling_pyca_mode(&self, n: Node) -> Option<&'static str> {
        let mut cur = n.parent()?;
        // Step out of `pair` (dict value) into the enclosing `dictionary`/`tuple`/`list`.
        if cur.kind() == "pair" {
            cur = cur.parent()?;
        }
        if !matches!(cur.kind(), "tuple" | "list" | "dictionary") {
            return None;
        }
        let mut cursor = cur.walk();
        for child in cur.named_children(&mut cursor) {
            let candidate = if child.kind() == "pair" {
                child.child_by_field_name("value")
            } else {
                Some(child)
            };
            let Some(cand) = candidate else { continue };
            if let Value::Path(p) = self.value(cand)
                && let Some(mode) = p.strip_prefix("cryptography.hazmat.primitives.ciphers.modes.")
            {
                return match mode {
                    "GCM" => Some("gcm"),
                    "CCM" => Some("ccm"),
                    "CBC" => Some("cbc"),
                    "ECB" => Some("ecb"),
                    "CFB" | "CFB8" => Some("cfb"),
                    "OFB" => Some("ofb"),
                    "CTR" => Some("ctr"),
                    "XTS" | "OCB3" | "SIV" => Some("other"),
                    _ => None,
                };
            }
        }
        None
    }

    /// Step 3.11.2 — Emit standard JWA / SSH / TLS / Noise algorithm identifier strings
    /// appearing as dict keys, comparisons, arguments, or table/container items.
    fn py_standard_identifier_string(&mut self, n: Node, raw: &str) {
        // The table lookup first: it spares the ancestor walk for almost every string.
        let noise = lookup_noise(raw);
        let ids: Vec<StandardIdentifier> = lookup_standard_identifier(raw)
            .into_iter()
            .chain(noise.into_iter().flatten())
            .collect();
        if ids.is_empty() || !is_identifier_string_context(n, self.core.code) {
            return;
        }
        let is_default = n
            .parent()
            .is_some_and(|p| matches!(p.kind(), "default_parameter" | "typed_default_parameter"));
        let conf = if is_default || self.in_py_class_body() {
            Confidence::ConfigurationDefault
        } else {
            Confidence::Resolved
        };
        for id in ids {
            let idx = self.emit_standard_identifier(n, self.text(n), raw, id, conf, None);
            self.record_ref_finding(n, idx);
        }
    }
}

/// The path roots `py_algorithm_reference` can emit for; any other path emits nothing.
const REFERENCE_ROOTS: [&str; 6] = [
    "passlib.hash.",
    "ssl.TLSVersion.",
    "hashlib.",
    "cryptography.",
    "Crypto.",
    "Cryptodome.",
];

fn is_standalone_reference(n: Node, code: &str) -> bool {
    let Some(parent) = n.parent() else {
        return false;
    };
    // Skip the function of a call (handled by `py_call`), intermediate attribute objects,
    // import statements, assignment targets, type annotations, and isinstance/issubclass checks.
    match parent.kind() {
        "call"
            if parent
                .child_by_field_name("function")
                .is_some_and(|f| f.id() == n.id()) =>
        {
            return false;
        }
        "attribute"
            if parent
                .child_by_field_name("object")
                .is_some_and(|o| o.id() == n.id()) =>
        {
            return false;
        }
        "attribute"
            if parent
                .child_by_field_name("attribute")
                .is_some_and(|a| a.id() == n.id()) =>
        {
            return false;
        }
        "dotted_name"
        | "aliased_import"
        | "import_statement"
        | "import_from_statement"
        | "default_parameter"
        | "typed_default_parameter"
        | "type"
        | "generic_type" => {
            return false;
        }
        "keyword_argument"
            if parent
                .child_by_field_name("name")
                .is_some_and(|k| k.id() == n.id()) =>
        {
            return false;
        }
        "assignment" | "augmented_assignment"
            if parent
                .child_by_field_name("left")
                .is_some_and(|l| l.id() == n.id()) =>
        {
            return false;
        }
        _ => {}
    }
    // Walk up to make sure we are not inside a type annotation or `isinstance`/`issubclass` call.
    let mut cur = parent;
    for _ in 0..6 {
        match cur.kind() {
            "type" | "generic_type" | "import_statement" | "import_from_statement" => {
                return false;
            }
            "call" => {
                if let Some(func) = cur.child_by_field_name("function")
                    && matches!(&code[func.byte_range()], "isinstance" | "issubclass")
                {
                    return false;
                }
                break;
            }
            "function_definition" | "class_definition" | "module" => break,
            _ => {}
        }
        let Some(p) = cur.parent() else { break };
        cur = p;
    }
    true
}

fn is_identifier_string_context(n: Node, code: &str) -> bool {
    // Reject f-strings (contain `interpolation` children) and docstrings (`expression_statement > string`).
    let mut c = n.walk();
    if n.named_children(&mut c)
        .any(|ch| ch.kind() == "interpolation")
    {
        return false;
    }
    let Some(parent) = n.parent() else {
        return false;
    };
    let ok = match parent.kind() {
        // Dict keys (e.g. `{"RS256": ...}`, `{"aes256-ctr": ...}`) or dict values (`{"alg": "RS256"}`),
        // comparisons (`if alg == "RS256":`, `if kex in ("curve25519-sha256",):`), call arguments
        // (`register("RS256", ...)` or `encode(..., algorithm="RS256")`), containers (tuples,
        // lists, sets of algorithm names) and return values (`return "RS256"`).
        "pair"
        | "comparison_operator"
        | "argument_list"
        | "keyword_argument"
        | "tuple"
        | "list"
        | "set"
        | "return_statement" => true,
        // Parameter defaults (`def sign(data, alg="RS256")`).
        "default_parameter" | "typed_default_parameter" => parent
            .child_by_field_name("value")
            .is_some_and(|v| v.id() == n.id()),
        // Direct constant assignment (`name = "RS256"`, `DEFAULT_ALG = "HS256"`).
        "assignment" => parent
            .child_by_field_name("right")
            .is_some_and(|r| r.id() == n.id()),
        _ => false,
    };
    if !ok {
        return false;
    }
    // Skip test/contract assertions (`assert x == "HS256"`, `self.assertEqual(..., "HS256")`).
    let mut cur = parent;
    for _ in 0..6 {
        match cur.kind() {
            "assert_statement" => return false,
            "call" => {
                if let Some(func) = cur.child_by_field_name("function") {
                    let name = func
                        .child_by_field_name("attribute")
                        .map(|a| &code[a.byte_range()])
                        .unwrap_or(&code[func.byte_range()]);
                    if name.starts_with("assert") {
                        return false;
                    }
                }
            }
            "function_definition" | "class_definition" | "module" => break,
            _ => {}
        }
        let Some(p) = cur.parent() else { break };
        cur = p;
    }
    true
}

fn resolve_hashlib_ref(name: &str) -> Option<(String, &'static str)> {
    let normalized = if name.starts_with("shake_") {
        name.replace('_', "")
    } else {
        name.replace('_', "-")
    };
    if matches!(
        lookup_algorithm(&normalized.to_uppercase()),
        Some((
            _,
            CryptoType::Algorithm {
                primitive: "hash" | "xof",
                ..
            }
        ))
    ) {
        let prim = if normalized.to_ascii_uppercase().starts_with("SHAKE") {
            "xof"
        } else {
            "hash"
        };
        Some((normalized, prim))
    } else {
        None
    }
}

fn resolve_pyca_hash_ref(leaf: &str) -> Option<(String, &'static str)> {
    if matches!(
        leaf,
        "Hash" | "HashAlgorithm" | "HashContext" | "ExtendableOutputFunction"
    ) {
        return None;
    }
    let normalized = leaf.replace('_', "-");
    if matches!(
        lookup_algorithm(&normalized.to_uppercase()),
        Some((
            _,
            CryptoType::Algorithm {
                primitive: "hash" | "xof",
                ..
            }
        ))
    ) {
        let prim = if normalized.to_ascii_uppercase().starts_with("SHAKE") {
            "xof"
        } else {
            "hash"
        };
        Some((normalized, prim))
    } else {
        None
    }
}

fn resolve_pyca_cipher_ref(leaf: &str) -> Option<(String, &'static str)> {
    let prim = match leaf {
        "AES" | "AES128" | "AES256" | "Camellia" | "TripleDES" | "SM4" | "CAST5" | "SEED"
        | "Blowfish" | "IDEA" | "RC2" => "block-cipher",
        "ChaCha20" | "ARC4" => "stream-cipher",
        _ => return None,
    };
    Some((leaf.into(), prim))
}

/// The algorithm and primitive of a pyca key class that belongs to one algorithm
/// (`ed25519.Ed25519PrivateKey`), as a table that maps names to key classes gives it.
fn resolve_pyca_key_class(path: &str) -> Option<(&'static str, &'static str)> {
    let (_, class) = path.split_once('.')?;
    match class
        .strip_suffix("PrivateKey")
        .or_else(|| class.strip_suffix("PublicKey"))?
    {
        "Ed25519" => Some(("Ed25519", "signature")),
        "Ed448" => Some(("Ed448", "signature")),
        "X25519" => Some(("X25519", "key-agree")),
        "X448" => Some(("X448", "key-agree")),
        _ => None,
    }
}

fn resolve_pycryptodome_hash_ref(leaf: &str) -> Option<(String, &'static str)> {
    match leaf {
        "SHA256" | "SHA384" | "SHA512" | "SHA224" | "SHA1" | "MD5" | "MD2" | "MD4"
        | "RIPEMD160" | "SHA3_224" | "SHA3_256" | "SHA3_384" | "SHA3_512" | "BLAKE2b"
        | "BLAKE2s" => Some((leaf.replace('_', "-"), "hash")),
        "SHAKE128" | "SHAKE256" => Some((leaf.into(), "xof")),
        _ => None,
    }
}

fn resolve_pycryptodome_cipher_ref(leaf: &str) -> Option<(String, &'static str)> {
    Some(match leaf {
        "AES" => ("AES".into(), "block-cipher"),
        "DES" => ("DES".into(), "block-cipher"),
        "DES3" => ("3DES".into(), "block-cipher"),
        "Blowfish" => ("BLOWFISH".into(), "block-cipher"),
        "CAST" => ("CAST5".into(), "block-cipher"),
        "ARC2" => ("RC2".into(), "block-cipher"),
        "ARC4" => ("RC4".into(), "stream-cipher"),
        "ChaCha20" => ("CHACHA20".into(), "stream-cipher"),
        "Salsa20" => ("Salsa20".into(), "stream-cipher"),
        "ChaCha20_Poly1305" => ("ChaCha20-Poly1305".into(), "ae"),
        _ => return None,
    })
}

/// Collect any attribute name `<attr>` assigned via `self.<attr> = ...` inside
/// methods OTHER than `__init__` of a class body.
fn collect_mutated_self_attrs(body: Node, code: &str) -> HashSet<String> {
    let mut mutated = HashSet::new();
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        let fn_node = if child.kind() == "decorated_definition" {
            child.child_by_field_name("definition")
        } else {
            Some(child)
        };
        let Some(f) = fn_node.filter(|n| n.kind() == "function_definition") else {
            continue;
        };
        let is_init = f
            .child_by_field_name("name")
            .is_some_and(|n| &code[n.byte_range()] == "__init__");
        if is_init {
            continue;
        }
        if let Some(fn_body) = f.child_by_field_name("body") {
            scan_self_assignments(fn_body, code, &mut mutated);
        }
    }
    mutated
}

fn scan_self_assignments(node: Node, code: &str, out: &mut HashSet<String>) {
    if matches!(node.kind(), "class_definition" | "function_definition") {
        return;
    }
    if matches!(node.kind(), "assignment" | "augmented_assignment")
        && let Some(lhs) = node.child_by_field_name("left")
        && lhs.kind() == "attribute"
        && lhs
            .child_by_field_name("object")
            .is_some_and(|o| o.kind() == "identifier" && &code[o.byte_range()] == "self")
        && let Some(attr) = lhs.child_by_field_name("attribute")
    {
        out.insert(code[attr.byte_range()].to_string());
    }
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        scan_self_assignments(child, code, out);
    }
}

fn format_assignment_snippet(name: &str, rhs_text: Option<&str>) -> String {
    match rhs_text {
        Some(rhs) => {
            let compact: String = rhs.split_whitespace().collect::<Vec<_>>().join(" ");
            if compact.chars().count() > 80 {
                let prefix: String = compact.chars().take(77).collect();
                format!("{name} = {prefix}...")
            } else {
                format!("{name} = {compact}")
            }
        }
        None => name.to_string(),
    }
}
