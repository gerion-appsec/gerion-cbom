// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Java frontend: the hooks the shared walk calls for Java files, on
//! `JavaAnalysis = JvmAnalysis<JavaGrammar>`. The JVM state and the JCA, library,
//! value-tracking and predictable-random handlers are in `crate::lang::jvm`.

use super::walk::{Frontend, Role};
use super::{CoreAccess, Value};
use crate::finding::Finding;
use crate::lang::java::syntax::JavaGrammar;
use crate::lang::jvm::{JavaAnalysis, JavaContext, drop_stub_findings, parameter_set};
use std::collections::HashMap;
use tree_sitter::Node;

impl JavaAnalysis<'_> {
    /// A Java `variable_declarator` or `assignment_expression`: security-use bindings, value
    /// tracking, field defaults, constants and the local binding of the name.
    pub(in crate::lang) fn java_assignment(&mut self, n: Node) {
        let kind = n.kind();
        // One ascent for the whole node: `Node::parent` searches from the root.
        let parent = n.parent();
        let name = n
            .child_by_field_name("name")
            .or(n.child_by_field_name("left"));
        let rhs = n
            .child_by_field_name("value")
            .or(n.child_by_field_name("right"));
        if let Some(left) = name {
            self.record_security_binding(left, rhs);
        }
        if kind == "variable_declarator" {
            self.track_java_declarator(n, parent);
            if let Some(ty) = parent.and_then(|p| p.child_by_field_name("type"))
                && let Some(value) = rhs
            {
                self.core.settle_declared_key(ty, value);
            }
        } else if let Some(left) = name {
            let plain = n
                .child_by_field_name("operator")
                .is_some_and(|op| self.text(op) == "=");
            self.track_field_write(left, rhs, plain);
        }
        if let Some(left) = name
            && left.kind() == "field_access"
            && left
                .child_by_field_name("object")
                .is_some_and(|o| o.kind() == "this")
            && let Some(f) = left.child_by_field_name("field")
        {
            let v = rhs.map(|r| self.value(r)).unwrap_or_default();
            let fname = self.text(f).to_string();
            if v != Value::Unknown {
                self.java
                    .field_defaults
                    .entry(fname)
                    .and_modify(|existing| {
                        if matches!(existing, Value::Path(_)) {
                            *existing = v.clone();
                        } else if *existing != v {
                            *existing = Value::Unknown;
                        }
                    })
                    .or_insert(v);
            }
        } else if let Some(name) = name.filter(|id| id.kind() == "identifier") {
            let has_rhs = rhs.is_some();
            let mut v = rhs.map(|r| self.value(r)).unwrap_or_default();
            if v == Value::Unknown
                && let Some(ty) = parent.and_then(|p| p.child_by_field_name("type"))
            {
                v = self.value(ty);
            }
            if let Some(parent) = parent {
                let is_const_decl = parent.kind() == "constant_declaration";
                let is_final_field = parent.kind() == "field_declaration"
                    && parent.child(0).is_some_and(|m| {
                        m.kind() == "modifiers"
                            && self.text(m).split_whitespace().any(|w| w == "final")
                    });
                let is_static_field = parent.kind() == "field_declaration"
                    && parent.child(0).is_some_and(|m| {
                        m.kind() == "modifiers"
                            && self.text(m).split_whitespace().any(|w| w == "static")
                    });
                if (is_const_decl || (is_final_field && is_static_field))
                    && let Value::Literal(ref lit) = v
                {
                    self.record_constant(self.text(name), lit);
                }
            }
            if let Some(parent) = parent.filter(|p| p.kind() == "field_declaration")
                && !parent.child(0).is_some_and(|m| {
                    m.kind() == "modifiers" && self.text(m).split_whitespace().any(|w| w == "final")
                })
            {
                if has_rhs && v != Value::Unknown {
                    self.java
                        .field_defaults
                        .entry(self.text(name).into())
                        .or_insert(v);
                }
                v = Value::Unknown;
            }
            self.core.bindings.insert(self.text(name).into(), v);
        }
    }
}

/// What the Java frontend saves on entering a node and restores on leaving it.
#[derive(Debug)]
pub(in crate::lang) enum JavaSaved {
    /// Nothing: the node is neither a type nor a method.
    Nothing,
    /// A type: the enclosing type's field values.
    Type(HashMap<String, Value>),
    /// A method or constructor: the enclosing method's `liboqs` random algorithm.
    Method(Option<String>),
    /// A Mockito stubbing call (`jvm::stubs`).
    Stub,
}

impl<'a> Frontend<'a> for JavaAnalysis<'a> {
    type Grammar = JavaGrammar;
    type Saved = JavaSaved;
    type Facts = JavaContext;

    /// `import a.b.C;` binds `C` to the path `a.b.C`; `import a.b.*;` records the wildcard
    /// package. `static` imports are read the same way.
    fn import(&mut self, n: Node<'_>) {
        let import = self
            .text(n)
            .trim_start_matches("import ")
            .trim_end_matches(';')
            .trim()
            .trim_start_matches("static ")
            .trim();
        if let Some(pkg) = import.strip_suffix(".*") {
            self.java.wildcards.insert(pkg.trim().into());
        } else if let Some((_, short)) = import.rsplit_once('.') {
            self.java.imports.push(import.into());
            self.core
                .bindings
                .insert(short.into(), Value::Path(import.into()));
        }
    }

    fn package(&mut self, n: Node<'_>) {
        if let Some(name) = n.named_child(0) {
            self.java.project.set_package(self.text(name));
        }
    }

    /// A type saves and clears the field values and pushes its name; a method saves the
    /// `liboqs` random algorithm, opens its value-tracking scope and records its security-use
    /// parameters; a Mockito stubbing call opens a stub.
    fn enter(&mut self, n: Node<'_>, role: Role) -> JavaSaved {
        match role {
            Role::TypeDecl => {
                let saved = self.java.field_defaults.clone();
                if let Some(name) = n.child_by_field_name("name") {
                    self.java.type_stack.push(self.text(name).into());
                }
                self.java.field_defaults.clear();
                self.enter_java_class(n);
                JavaSaved::Type(saved)
            }
            Role::Function => {
                let saved = self.java.liboqs_rand_algo.clone();
                self.enter_java_method(n);
                self.record_security_params();
                JavaSaved::Method(saved)
            }
            Role::Call if self.enter_stub(n) => JavaSaved::Stub,
            _ => JavaSaved::Nothing,
        }
    }

    /// A method records its value facts, then closes its value-tracking scope.
    fn children_done(&mut self, n: Node<'_>, role: Role) {
        if role == Role::Function {
            if n.kind() == "method_declaration" {
                self.record_method(n);
            }
            self.exit_java_method(n);
        }
    }

    /// An unbound name may be a field of the enclosing type.
    fn unbound(&self, name: &str) -> Option<Value> {
        self.java.field_defaults.get(name).cloned()
    }

    /// `this.f` reads the binding or the field value; `Path.f` is a Bouncy Castle parameter
    /// set or goes to the JCA field handler. Inside a stub it is nothing.
    fn field_access(&mut self, n: Node<'_>) -> Value {
        if self.in_stub() {
            return Value::Unknown;
        }
        let object = n.child_by_field_name("object");
        let field = n.child_by_field_name("field");
        if object.is_some_and(|o| o.kind() == "this")
            && let Some(f) = field
        {
            let fname = self.text(f);
            self.core
                .bindings
                .get(fname)
                .or_else(|| self.java.field_defaults.get(fname))
                .cloned()
                .unwrap_or_default()
        } else {
            match (object.map(|o| self.value(o)), field) {
                (Some(Value::Path(path)), Some(f)) => {
                    let name = self.text(f);
                    parameter_set(&path, name)
                        .unwrap_or_else(|| self.java_field_access(n, &path, name))
                }
                _ => Value::Unknown,
            }
        }
    }

    /// The JVM handlers; a call inside a stub is not made there and reaches none.
    fn call(&mut self, n: Node<'_>) -> Value {
        if self.in_stub() {
            return Value::Unknown;
        }
        self.java_call(n)
    }

    fn assignment(&mut self, n: Node<'_>) -> Value {
        self.java_assignment(n);
        Value::Unknown
    }

    /// Array creation, typed resources and parameters, enum constants, returns, `++`/`--`,
    /// `this(…)`/`super(…)` and method references.
    fn specific(&mut self, n: Node<'_>) -> Value {
        match n.kind() {
            "array_creation_expression" => {
                if let Some(v) = n.child_by_field_name("value") {
                    self.value(v)
                } else if n
                    .child_by_field_name("type")
                    .is_some_and(|ty| self.text(ty) == "byte")
                    && n.children_by_field_name("dimensions", &mut n.walk())
                        .count()
                        == 1
                {
                    match n
                        .child_by_field_name("dimensions")
                        .and_then(|dim| dim.named_child(0))
                        .map(|len| self.value(len))
                    {
                        Some(Value::Integer(len)) => Value::Bytes(len),
                        _ => Value::Unknown,
                    }
                } else {
                    Value::Unknown
                }
            }
            "resource" | "formal_parameter" => {
                if let (Some(name), Some(ty)) =
                    (n.child_by_field_name("name"), n.child_by_field_name("type"))
                {
                    self.core
                        .bindings
                        .insert(self.text(name).into(), self.value(ty));
                }
                Value::Unknown
            }
            "enum_constant" => {
                self.record_enum_constant(n);
                Value::Unknown
            }
            "return_statement" => {
                self.track_java_return(n);
                self.record_security_return(n);
                Value::Unknown
            }
            "update_expression" => {
                if let Some(operand) = n.named_child(0) {
                    self.track_field_write(operand, None, false);
                }
                Value::Unknown
            }
            "explicit_constructor_invocation" => {
                self.record_explicit_constructor_call(n);
                Value::Unknown
            }
            "method_reference" => {
                self.record_method_reference(n);
                Value::Unknown
            }
            _ => Value::Unknown,
        }
    }

    /// A type closes its class scope, pops its name and restores the field values; a method
    /// restores the `liboqs` random algorithm; a stub closes.
    fn exit(&mut self, n: Node<'_>, _role: Role, saved: JavaSaved) {
        match saved {
            JavaSaved::Type(fields) => {
                self.exit_java_class(n);
                if n.child_by_field_name("name").is_some() {
                    self.java.type_stack.pop();
                }
                self.java.field_defaults = fields;
            }
            JavaSaved::Method(rand) => self.java.liboqs_rand_algo = rand,
            JavaSaved::Stub => self.exit_stub(),
            JavaSaved::Nothing => {}
        }
    }

    /// Resolves the file's value facts, applies the walk and returns the Java project facts.
    fn finish(mut self, findings: &mut Vec<Finding>) -> JavaContext {
        self.finish_java_values();
        let stubs = std::mem::take(&mut self.java.stub_spans);
        self.core.finish(findings);
        drop_stub_findings(&stubs, findings);
        self.java.project
    }
}
