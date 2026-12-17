// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Python frontend: the Python state of one walk and the hooks the shared walk calls for
//! Python files. The library handlers, class and settings tracking and the project facts are
//! `impl PythonAnalysis` blocks in the `python*.rs` modules.

use super::python_random::PyRandomState;
use super::value::InstanceKind;
use super::walk::{Frontend, NoneGuard, Role};
use super::{CoreAccess, PythonContext, SemanticCore, Value};
use crate::finding::{Confidence, Finding};
use crate::lang::python::syntax::PythonGrammar;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// What a `self.x` or `cls.x` attribute was bound to in a class body or `__init__`.
#[derive(Debug, Clone, Default)]
pub(super) struct PyAttrBinding {
    pub(super) value: Value,
    pub(super) grounded: bool,
    pub(super) confidence: Confidence,
}

/// A Python class being visited, or a visited top-level class.
#[derive(Debug, Clone, Default)]
pub(super) struct PyClassScope {
    pub(super) name: String,
    pub(super) is_settings: bool,
    pub(super) bases: Vec<String>,
    pub(super) class_attrs: HashMap<String, Option<PyAttrBinding>>,
    pub(super) init_attrs: HashMap<String, Option<PyAttrBinding>>,
    pub(super) in_init: bool,
    pub(super) in_method: bool,
    pub(super) mutated_attrs: HashSet<String>,
}

/// The Python-only state of one walk.
///
/// Every field is written only by the Python hooks of the walk or by a Python handler.
#[derive(Debug)]
pub(super) struct PythonState {
    /// The per-file project facts: imports, classes, settings and calls to resolve later.
    pub(super) project: PythonContext,
    /// Expression nodes whose path starts at an imported name.
    pub(super) grounded_paths: HashSet<usize>,
    /// The classes being visited, innermost last.
    pub(super) class_stack: Vec<PyClassScope>,
    /// The top-level classes already visited, by name.
    pub(super) classes_done: HashMap<String, PyClassScope>,
    /// Module-level functions that return an instance of a project class, by function name, with
    /// the class path.
    pub(super) class_factories: HashMap<String, String>,
    /// The tracking state of the `random` module's draws.
    pub(super) random: PyRandomState,
    /// How many function definitions enclose the node being visited.
    pub(super) fn_depth: usize,
    /// How many branch statements (`if`, `for`, `while`, `try`, `match`) enclose the node being
    /// visited.
    pub(super) branch_depth: usize,
}

/// One walk over one Python file: the shared core plus the Python state.
#[derive(Debug)]
pub(super) struct PythonAnalysis<'a> {
    pub(super) core: SemanticCore<'a>,
    pub(super) py: PythonState,
}

impl<'a> CoreAccess<'a> for PythonAnalysis<'a> {
    fn core(&self) -> &SemanticCore<'a> {
        &self.core
    }
    fn core_mut(&mut self) -> &mut SemanticCore<'a> {
        &mut self.core
    }
}

impl<'a> PythonAnalysis<'a> {
    /// A fresh walk over the Python source `code`, reported at `path`.
    pub(super) fn new(code: &'a str, path: &'a str) -> Self {
        Self {
            core: SemanticCore::new(code, path),
            py: PythonState {
                project: PythonContext {
                    file_path: path.into(),
                    ..Default::default()
                },
                grounded_paths: HashSet::new(),
                class_stack: Vec::new(),
                classes_done: HashMap::new(),
                class_factories: HashMap::new(),
                random: PyRandomState::default(),
                fn_depth: 0,
                branch_depth: 0,
            },
        }
    }

    /// Emits the operation `function` at `n` on the asset `origin` (`SemanticCore::operation`).
    pub(super) fn operation(
        &mut self,
        n: Node,
        origin: usize,
        symbol: &str,
        function: &str,
        bits: Option<u32>,
    ) {
        self.core.operation(n, origin, symbol, function, bits);
    }

    /// A Python `attribute`: `self.x`/`cls.x` from the class scopes, an attribute of an imported
    /// path, or an attribute of a project-class instance.
    pub(super) fn py_field_access(&mut self, n: Node) -> Value {
        let object = n.child_by_field_name("object");
        let field = n
            .child_by_field_name("attribute")
            .or(n.child_by_field_name("field"));
        if let Some(obj) = object
            && obj.kind() == "identifier"
            && matches!(self.text(obj), "self" | "cls")
            && let Some(f) = field
            && !self.py.class_stack.is_empty()
        {
            self.py_lookup_self_or_cls_attr(n, self.text(obj) == "self", self.text(f))
        } else {
            match (object.map(|o| (o, self.value(o))), field) {
                (Some((obj, Value::Path(path))), Some(f)) => {
                    let name = self.text(f);
                    if self.py.grounded_paths.contains(&obj.id()) {
                        self.py.grounded_paths.insert(n.id());
                    }
                    Value::Path(format!("{path}.{name}"))
                }
                (Some((_, Value::Instance(InstanceKind::PyClass, cls_path, _))), Some(f)) => {
                    Value::Path(format!("{cls_path}.{}", self.text(f)))
                }
                _ => Value::Unknown,
            }
        }
    }
}

impl<'a> Frontend<'a> for PythonAnalysis<'a> {
    type Grammar = PythonGrammar;
    /// For a function inside a class: the class's `in_init` and `in_method` before it.
    type Saved = Option<(bool, bool)>;
    type Facts = PythonContext;

    const BINDING_CONFIDENCE: bool = true;

    fn import(&mut self, n: Node<'_>) {
        self.py_import(n);
    }

    /// A class opens its class scope; a function counts its depth and marks the enclosing
    /// class as in a method (and in `__init__` when it is the first method level); a branch
    /// counts its depth.
    fn enter(&mut self, n: Node<'_>, role: Role) -> Option<(bool, bool)> {
        match role {
            Role::TypeDecl => {
                self.py_enter_class(n);
                None
            }
            Role::Function => {
                self.py.fn_depth += 1;
                let fn_is_init = n
                    .child_by_field_name("name")
                    .is_some_and(|id| self.text(id) == "__init__");
                self.py.class_stack.last_mut().map(|cls| {
                    let prev = (cls.in_init, cls.in_method);
                    let is_init = !cls.in_method && fn_is_init;
                    cls.in_method = true;
                    cls.in_init = is_init;
                    prev
                })
            }
            Role::Branch => {
                self.py.branch_depth += 1;
                None
            }
            _ => None,
        }
    }

    /// Each parameter is bound to an unknown value without a confidence.
    fn bind_parameters(&mut self, n: Node<'_>) {
        if let Some(params) = n.child_by_field_name("parameters") {
            let mut c = params.walk();
            for p in params.named_children(&mut c) {
                let name = p
                    .child_by_field_name("name")
                    .or_else(|| p.named_child(0))
                    .unwrap_or(p);
                self.core
                    .bindings
                    .insert(self.text(name).into(), Value::Unknown);
                self.core.binding_confidence.remove(self.text(name));
            }
        }
    }

    /// `if x is None:` (and its variants) guards `x`; the body is a `block`.
    fn none_guard(&self, n: Node<'_>, role: Role) -> Option<NoneGuard> {
        (role == Role::Branch && n.kind() == "if_statement")
            .then(|| self.py_none_guard_var(n))
            .flatten()
            .map(|var| NoneGuard {
                var,
                body_kind: "block",
            })
    }

    fn children_done(&mut self, _n: Node<'_>, role: Role) {
        if role == Role::Branch {
            self.py.branch_depth -= 1;
        }
    }

    /// A name bound to a path is grounded in an import.
    fn identifier(&mut self, n: Node<'_>, bound: Option<&Value>) {
        if let Some(Value::Path(_)) = bound {
            self.py.grounded_paths.insert(n.id());
        }
    }

    fn field_access(&mut self, n: Node<'_>) -> Value {
        self.py_field_access(n)
    }

    fn call(&mut self, n: Node<'_>) -> Value {
        self.py_call(n)
    }

    fn assignment(&mut self, n: Node<'_>) -> Value {
        self.py_handle_assignment(n);
        Value::Unknown
    }

    /// `a or b` with an unknown `a` (a configuration default), default parameters of
    /// `__init__`, and `with … as x` / `except … as x` patterns.
    fn specific(&mut self, n: Node<'_>) -> Value {
        match n.kind() {
            "boolean_operator" => {
                let op = n.child_by_field_name("operator").map(|c| self.text(c));
                if op == Some("or")
                    && let (Some(left), Some(right)) = (
                        n.child_by_field_name("left"),
                        n.child_by_field_name("right"),
                    )
                    && self.value(left) == Value::Unknown
                {
                    let rv = self.value(right);
                    if rv == Value::Unknown {
                        Value::Unknown
                    } else {
                        if self.py.grounded_paths.contains(&right.id()) {
                            self.py.grounded_paths.insert(n.id());
                        }
                        self.core
                            .node_confidence
                            .insert(n.id(), Confidence::ConfigurationDefault);
                        rv
                    }
                } else {
                    Value::Unknown
                }
            }
            "default_parameter" | "typed_default_parameter"
                if self.py.class_stack.last().is_some_and(|c| c.in_init) =>
            {
                if let (Some(name), Some(val_node)) = (
                    n.child_by_field_name("name"),
                    n.child_by_field_name("value"),
                ) {
                    let v = self.value(val_node);
                    if v != Value::Unknown {
                        let var = self.text(name).to_string();
                        self.core.bindings.insert(var.clone(), v);
                        self.core
                            .binding_confidence
                            .insert(var, Confidence::ConfigurationDefault);
                    }
                }
                Value::Unknown
            }
            "as_pattern" => {
                if let (Some(expr), Some(alias)) =
                    (n.named_child(0), n.child_by_field_name("alias"))
                {
                    let target = alias.named_child(0).unwrap_or(alias);
                    if target.kind() == "identifier" {
                        self.core
                            .bindings
                            .insert(self.text(target).into(), self.value(expr));
                    }
                }
                Value::Unknown
            }
            _ => Value::Unknown,
        }
    }

    fn post_visit(&mut self, n: Node<'_>, value: &Value) {
        self.py_post_visit(n, value);
    }

    /// A function restores its depth and the enclosing class's flags; a class closes its
    /// class scope.
    fn exit(&mut self, _n: Node<'_>, role: Role, saved: Option<(bool, bool)>) {
        match role {
            Role::Function => {
                self.py.fn_depth -= 1;
                if let Some((prev_init, prev_method)) = saved
                    && let Some(cls) = self.py.class_stack.last_mut()
                {
                    cls.in_init = prev_init;
                    cls.in_method = prev_method;
                }
            }
            Role::TypeDecl => self.py_exit_class(),
            _ => {}
        }
    }

    /// A module-level function outside any class may be a thin wrapper around a crypto call.
    fn after_scope(&mut self, n: Node<'_>, role: Role) {
        if role == Role::Function && self.py.fn_depth == 0 && self.py.class_stack.is_empty() {
            self.py_record_thin_wrapper(n);
        }
    }

    /// Resolves the `random` helpers, applies the walk and returns the Python project facts.
    fn finish(mut self, findings: &mut Vec<Finding>) -> PythonContext {
        self.py_resolve_random_helpers();
        self.core.finish(findings);
        self.py.project
    }
}
