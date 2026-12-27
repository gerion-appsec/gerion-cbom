// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Kotlin frontend: the hooks the shared walk calls for Kotlin files, on `KotlinAnalysis`,
//! a `JvmAnalysis<KotlinGrammar>` plus the callees of the calls being walked. The JCA, library,
//! value-tracking and predictable-random handlers are those of `crate::lang::jvm`; this module
//! holds what Kotlin spells differently from Java: imports with aliases, properties, templates,
//! `if`/`when` as values, the collection builders (`arrayOf`, `listOf`), `ByteArray(n)` and the
//! scope functions `apply`/`also`, which return their receiver.
//!
//! It also names declarations as Java sees them, for the JVM project pass shared with Java: a
//! top-level constant or function belongs to the file facade (`FooKt`, or the
//! `@file:JvmName`), a top-level constant also to its package (`import a.b.TOP`), and a
//! companion constant to the outer class and to `Outer.Companion`. Constants of the file and of
//! the enclosing types are read before the walk, so a use before the declaration sees them. A
//! property read on a known JCA or JOSE value calls its Java getter (`kp.public` is
//! `kp.getPublic()`), and a property write its setter (`engine.enabledProtocols = …` is
//! `engine.setEnabledProtocols(…)`). A top-level function is also keyed by its package, so that
//! Kotlin calls of it (unqualified, or imported) reach its wrapper summary and its parameters.
//!
//! Inside a scope function (`apply`, `run`, `with`, `also`, `let`) whose receiver has a known
//! value, an unqualified call, property read or property write that names a member of the
//! receiver (or one through `this`, or through `it`) runs the handlers of that call on the
//! receiver, and the receiver's updated value flows out of the block (`kotlin_receivers`).

use super::kotlin_receivers::{
    Members, Scope, ScopeKind, has_member, is_tls_class, is_transparent, members_of_value, updates,
};
use super::walk::{Frontend, Role};
use super::{CoreAccess, SemanticCore, TextPart, Value, is_entry_path, text_parts, text_value};
use crate::finding::{Confidence, Finding};
use crate::lang::jvm::{
    CallSite, JavaContext, JvmAnalysis, JvmSyntax, TopLevel, VariableScope, drop_stub_findings,
    parameter_set,
};
use crate::lang::kotlin::syntax::{
    KotlinGrammar, child_of_kind, has_token, is_collection_builder, is_expression_body,
};
use crate::lang::semantic::Grammar;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tree_sitter::Node;

/// Kotlin properties that read a Java getter the JVM handlers know, with the getter: the
/// property name is the getter's name without `get`, its first letter lower-cased (`iv` for
/// `getIV`).
const GETTERS: &[(&str, &str)] = &[
    ("public", "getPublic"),
    ("private", "getPrivate"),
    ("encoded", "getEncoded"),
    ("algorithm", "getAlgorithm"),
    ("format", "getFormat"),
    ("iv", "getIV"),
    ("parameters", "getParameters"),
    ("blockSize", "getBlockSize"),
    ("macLength", "getMacLength"),
    ("provider", "getProvider"),
    ("keyBitLength", "getKeyBitLength"),
    ("minKeyBitLength", "getMinKeyBitLength"),
    ("digestLength", "getDigestLength"),
    ("id", "getId"),
    ("name", "getName"),
    ("value", "getValue"),
    ("compactSerialization", "getCompactSerialization"),
    ("plaintextString", "getPlaintextString"),
    ("plaintextBytes", "getPlaintextBytes"),
];

/// Kotlin properties that write through a Java setter the JVM handlers know, with the
/// setter: TLS protocols, suites and socket factories, jose4j headers, JJWT's signing key, Shiro's cipher and
/// hash services and the Password4j hash request builder.
const SETTERS: &[(&str, &str)] = &[
    ("enabledProtocols", "setEnabledProtocols"),
    ("enabledCipherSuites", "setEnabledCipherSuites"),
    ("protocols", "setProtocols"),
    ("sslSocketFactory", "setSSLSocketFactory"),
    ("algorithmHeaderValue", "setAlgorithmHeaderValue"),
    (
        "encryptionMethodHeaderParameter",
        "setEncryptionMethodHeaderParameter",
    ),
    ("signingKey", "setSigningKey"),
    ("mode", "setMode"),
    ("modeName", "setModeName"),
    ("streamingMode", "setStreamingMode"),
    ("paddingScheme", "setPaddingScheme"),
    ("paddingSchemeName", "setPaddingSchemeName"),
    ("keySize", "setKeySize"),
    ("hashAlgorithmName", "setHashAlgorithmName"),
    ("defaultAlgorithmName", "setDefaultAlgorithmName"),
    ("algorithmName", "setAlgorithmName"),
];

/// Whether `value` is an object the JCA or JOSE handlers know (a factory, service, operation,
/// key, recognised instance or JOSE value), whose property reads are getter calls.
fn is_known_object(value: &Value) -> bool {
    matches!(
        value,
        Value::Factory { .. }
            | Value::Service { .. }
            | Value::Argon2Builder { .. }
            | Value::Operation { .. }
            | Value::Key(..)
            | Value::Instance(..)
            | Value::JoseAlg { .. }
            | Value::JoseKey { .. }
            | Value::JoseSigner { .. }
            | Value::JoseContext { .. }
    )
}

/// The simple name of the file facade of the Kotlin file at `path`: its stem with the first
/// letter upper-cased and every character that is not a letter, a digit or `_` replaced by
/// `_`, then `Kt` (`crypto-util.kt` is `Crypto_utilKt`).
fn facade_name(path: &str) -> String {
    let stem = Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let mut name: String = stem
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if let Some(first) = name.chars().next() {
        let upper: String = first.to_uppercase().collect();
        name.replace_range(..first.len_utf8(), &upper);
    }
    name.push_str("Kt");
    name
}

/// The facade name of `@file:JvmName("Name")` among the file annotations of `root`.
fn jvm_name<'a>(root: Node, code: &'a str) -> Option<&'a str> {
    let mut c = root.walk();
    root.named_children(&mut c)
        .filter(|a| a.kind() == "file_annotation")
        .filter_map(|a| child_of_kind(a, "constructor_invocation"))
        .find(|i| {
            child_of_kind(*i, "user_type").is_some_and(|t| {
                let name = &code[t.byte_range()];
                matches!(name, "JvmName" | "kotlin.jvm.JvmName")
            })
        })
        .and_then(|i| child_of_kind(i, "value_arguments"))
        .and_then(|args| args.named_child(0))
        .and_then(|arg| arg.named_child(0))
        .and_then(|lit| match KotlinGrammar::string(lit, code) {
            Value::Literal(_) => {
                child_of_kind(lit, "string_content").map(|s| &code[s.byte_range()])
            }
            _ => None,
        })
}

/// The walk over one Kotlin file: the JVM walk state, read through [`KotlinGrammar`], and the
/// callees of the calls being walked.
#[derive(Debug)]
pub(in crate::lang) struct KotlinAnalysis<'a> {
    pub(in crate::lang) jvm: JvmAnalysis<'a, KotlinGrammar>,
    /// The ids of the `navigation_expression` callees of the calls being walked, innermost
    /// last: `Cipher.getInstance` in `Cipher.getInstance("AES")` is a method, not a field.
    callees: Vec<usize>,
    /// Whether each function being walked is a top-level `fun`, innermost last.
    top_level_functions: Vec<bool>,
    /// The simple name of the file facade, which holds the top-level declarations for Java.
    facade: String,
    /// The constants of the file, then of each enclosing type (its companion included),
    /// innermost last: the `val` and `const val` properties initialised with a string without
    /// templates or an integer, by name. Read before the walk reaches them.
    constants: Vec<HashMap<&'a str, Value>>,
    /// The scope-function calls and opaque lambdas being walked, innermost last.
    scopes: Vec<Scope>,
    /// Whether the file imports from `javax.net.ssl`, read once at the first call that needs
    /// it (after the imports).
    imports_jsse: Option<bool>,
}

impl<'a> KotlinAnalysis<'a> {
    /// A fresh walk over the Kotlin source `code`, reported at `path`.
    pub(in crate::lang) fn new(code: &'a str, path: &'a str) -> Self {
        let mut jvm = JvmAnalysis::new(code, path);
        jvm.java.top_level = Some(TopLevel::default());
        Self {
            jvm,
            callees: Vec::new(),
            top_level_functions: Vec::new(),
            facade: facade_name(path),
            constants: Vec::new(),
            scopes: Vec::new(),
            imports_jsse: None,
        }
    }

    /// Reads what the walk needs before it starts: the `@file:JvmName` facade and the
    /// top-level constants of the file `root`.
    pub(in crate::lang) fn seed(&mut self, root: Node) {
        if let Some(name) = jvm_name(root, self.jvm.core.code) {
            self.facade = name.into();
        }
        let constants = self.literal_constants(root);
        self.constants.push(constants);
    }

    /// The `val` and `const val` properties written directly in `body` (the file, or a class
    /// body and its companion bodies) whose initialiser is a string without templates or an
    /// integer literal, with that value.
    fn literal_constants(&self, body: Node) -> HashMap<&'a str, Value> {
        let code = self.jvm.core.code;
        let mut constants = HashMap::new();
        let mut c = body.walk();
        for member in body.named_children(&mut c) {
            match member.kind() {
                "property_declaration" => {
                    if !KotlinGrammar::modifiers(member, code).final_ {
                        continue;
                    }
                    let Some(variable) = KotlinGrammar::variable_decl(member) else {
                        continue;
                    };
                    let (Some(name), Some(value)) = (variable.name, variable.value) else {
                        continue;
                    };
                    let value = match KotlinGrammar::role(value.kind()) {
                        Role::IntegerLit => KotlinGrammar::integer(value, code)
                            .map(Value::Integer)
                            .unwrap_or_default(),
                        _ if value.kind() == "string_literal" => KotlinGrammar::string(value, code),
                        _ => Value::Unknown,
                    };
                    if value != Value::Unknown {
                        constants.insert(&code[name.byte_range()], value);
                    }
                }
                "companion_object" => {
                    if let Some(inner) = child_of_kind(member, "class_body") {
                        constants.extend(self.literal_constants(inner));
                    }
                }
                _ => {}
            }
        }
        constants
    }

    /// The names of the functions declared directly in the type body `body` and in its
    /// companion bodies: an unqualified call of one of them is a member call.
    fn member_functions(&self, body: Node) -> HashSet<&'a str> {
        let code = self.jvm.core.code;
        let mut names = HashSet::new();
        let mut c = body.walk();
        for member in body.named_children(&mut c) {
            match member.kind() {
                "function_declaration" => {
                    if let Some(name) = KotlinGrammar::function_decl(member).and_then(|f| f.name) {
                        names.insert(&code[name.byte_range()]);
                    }
                }
                "companion_object" => {
                    if let Some(inner) = child_of_kind(member, "class_body") {
                        names.extend(self.member_functions(inner));
                    }
                }
                _ => {}
            }
        }
        names
    }

    /// The owner of the file's top-level functions in a Kotlin method key: the package, empty
    /// for the default package.
    fn package_owner(&self) -> String {
        self.jvm
            .java
            .project
            .package_name()
            .unwrap_or_default()
            .into()
    }

    /// Records the constant `name` = `literal` of a property declared in `container`, under
    /// every owner Java or Kotlin names it by: a top-level constant under the file facade and
    /// the package, a companion constant under the outer class and the companion, any other
    /// under the enclosing type.
    fn record_constant(&mut self, container: Node, name: &str, literal: &str) {
        if container.kind() == "source_file" {
            let project = &self.jvm.java.project;
            let facade = project.qualify(&self.facade);
            let package = project.package_name().map(str::to_string);
            self.jvm.record_constant_of(facade, name, literal);
            if let Some(package) = package {
                self.jvm.record_constant_of(package, name, literal);
            }
            return;
        }
        self.jvm.record_constant(name, literal);
        if let Some(companion) = container
            .parent()
            .filter(|o| o.kind() == "companion_object")
            && !self.jvm.java.type_stack.is_empty()
        {
            let companion_name =
                child_of_kind(companion, "type_identifier").map_or("Companion", |t| self.text(t));
            let outer = self.jvm.java.type_stack.join(".");
            let owner = self
                .jvm
                .java
                .project
                .qualify(&format!("{outer}.{companion_name}"));
            self.jvm.record_constant_of(owner, name, literal);
        }
    }

    /// `x.prop` on a known JCA or JOSE value `receiver`: the handlers of the Java getter call
    /// `x.getProp()`, when [`GETTERS`] names one.
    fn getter(&mut self, n: Node, object: Node, field: Node) -> Option<Value> {
        let property = self.text(field);
        let (_, getter) = GETTERS.iter().find(|(p, _)| *p == property)?;
        let call = CallSite {
            node: n,
            receiver: Some(object),
            type_node: None,
            name: Some(field),
            method: getter,
            args: Vec::new(),
            constructor: false,
        };
        Some(self.jvm.java_call_site(&call))
    }

    /// `x.prop = v` on a known JCA or JOSE value, or on a typed variable or class (`engine:
    /// SSLEngine`): the handlers of the Java setter call `x.setProp(v)`, when [`SETTERS`]
    /// names one.
    fn setter(&mut self, n: Node, object: Node, field: Node, value: Node) {
        let property = self.text(field);
        let Some((_, setter)) = SETTERS.iter().find(|(p, _)| *p == property) else {
            return;
        };
        let receiver = self.value(object);
        if !is_known_object(&receiver) && !matches!(receiver, Value::Path(_)) {
            return;
        }
        let call = CallSite {
            node: n,
            receiver: Some(object),
            type_node: None,
            name: Some(field),
            method: setter,
            args: vec![value],
            constructor: false,
        };
        self.jvm.java_call_site(&call);
    }

    /// The scope that the call `n` opens for its trailing lambda: a scope function on a
    /// receiver (`x.apply { … }`, `with(x) { … }`), or, while a receiver is in scope, an
    /// opaque lambda of any call but the [`is_transparent`] ones. `None` otherwise.
    fn scope_of_call(&self, n: Node) -> Option<Scope> {
        let lambda = child_of_kind(n, "call_suffix")
            .and_then(|s| child_of_kind(s, "annotated_lambda"))
            .and_then(|a| child_of_kind(a, "lambda_literal"))?;
        let code = self.jvm.core.code;
        let call = KotlinGrammar::method_call(n, code)?;
        let method = self.text(call.name?);
        let kind = match (method, call.receiver) {
            ("apply" | "run", Some(_)) | ("with", None) => ScopeKind::This,
            ("also" | "let", Some(_)) => ScopeKind::Param,
            _ if self.receiver_in_scope() && !is_transparent(method) => ScopeKind::Opaque,
            _ => return None,
        };
        let receiver = match kind {
            ScopeKind::Opaque => None,
            _ if method == "with" => match KotlinGrammar::arguments(n).as_slice() {
                [receiver, _] => Some(*receiver),
                _ => return None,
            },
            _ => call.receiver,
        };
        Some(Scope {
            call: n.id(),
            lambda: lambda.id(),
            kind,
            receiver: receiver.map(|r| r.id()),
            name: receiver
                .filter(|r| r.kind() == "simple_identifier")
                .map(|r| self.text(r).into()),
            class: receiver.and_then(|r| self.constructed_class(r)),
            active: false,
            members: None,
            initial: Value::Unknown,
            value: Value::Unknown,
            param: None,
        })
    }

    /// The class path a constructor call `n` creates, its first segment resolved through the
    /// imports (`okhttp3.ConnectionSpec.Builder` for `ConnectionSpec.Builder(…)`).
    fn constructed_class(&self, n: Node) -> Option<String> {
        let call = KotlinGrammar::call_site(n, self.jvm.core.code)?;
        let ty = self.text(call.type_node.filter(|_| call.constructor)?);
        let (root, rest) = ty.split_once('.').unwrap_or((ty, ""));
        Some(match self.jvm.core.bindings.get(root) {
            Some(Value::Path(path)) if rest.is_empty() => path.clone(),
            Some(Value::Path(path)) => format!("{path}.{rest}"),
            _ => ty.into(),
        })
    }

    /// The members of a receiver of value `value`, or of class `class` when its value is a
    /// path or unknown: `None` when the handlers know neither.
    fn members_of(&self, value: &Value, class: Option<&str>) -> Option<Members> {
        if let Some(members) = members_of_value(value) {
            return Some(members);
        }
        let path = match value {
            Value::Path(path) => path.as_str(),
            Value::Unknown => class?,
            _ => return None,
        };
        if is_tls_class(path) {
            Some(Members::Tls)
        } else if path.ends_with("CertificatePinner.Builder")
            && self.jvm.is_class_of(path, "okhttp3")
        {
            Some(Members::Pinner)
        } else if path.ends_with("ConnectionSpec.Builder") && self.jvm.is_class_of(path, "okhttp3")
        {
            Some(Members::ConnectionSpec)
        } else {
            None
        }
    }

    /// Whether a known receiver is `this` at this point of the walk.
    fn receiver_in_scope(&self) -> bool {
        self.scopes
            .iter()
            .any(|s| s.active && s.kind == ScopeKind::This && s.members.is_some())
    }

    /// Enters the lambda `n` of the innermost scope: reads the receiver's value and members.
    /// Returns whether `n` is that lambda.
    fn enter_scope(&mut self, n: Node) -> bool {
        let Some(scope) = self.scopes.last() else {
            return false;
        };
        if scope.lambda != n.id() || scope.active {
            return false;
        }
        let value = scope
            .receiver
            .and_then(|r| self.jvm.core.values.get(&r).cloned())
            .unwrap_or_default();
        let members = match scope.kind {
            ScopeKind::Opaque => None,
            _ => self.members_of(&value, scope.class.as_deref()),
        };
        let param = (scope.kind == ScopeKind::Param).then(|| {
            child_of_kind(n, "lambda_parameters")
                .and_then(|p| child_of_kind(p, "variable_declaration"))
                .and_then(|d| child_of_kind(d, "simple_identifier"))
                .map_or("it", |p| self.text(p))
                .to_string()
        });
        let Some(scope) = self.scopes.last_mut() else {
            return false;
        };
        scope.active = true;
        scope.members = members;
        scope.initial = value.clone();
        scope.value = value;
        scope.param = param;
        true
    }

    /// Leaves the lambda of the innermost scope: the value its parameter was rebound to in
    /// the block (`it.init(…)`) updates the receiver.
    fn exit_scope(&mut self) {
        let Some(scope) = self.scopes.last() else {
            return;
        };
        let rebound = scope
            .param
            .as_deref()
            .filter(|_| scope.members.is_some())
            .and_then(|p| self.jvm.core.bindings.get(p))
            .filter(|v| updates(v, &scope.value))
            .cloned();
        if let Some(scope) = self.scopes.last_mut() {
            if let Some(value) = rebound {
                scope.value = value;
            }
            scope.active = false;
        }
    }

    /// The receiver's value after the scope-function call `n`, when `n` opened the innermost
    /// scope; a receiver that is a name is rebound to it when the block changed it.
    fn close_scope(&mut self, n: Node) -> Option<Value> {
        let scope = self
            .scopes
            .last()
            .filter(|s| s.call == n.id() && s.kind != ScopeKind::Opaque)?;
        if let Some(name) = &scope.name
            && scope.value != scope.initial
        {
            self.jvm
                .core
                .bindings
                .insert(name.clone(), scope.value.clone());
        }
        Some(scope.value.clone())
    }

    /// The innermost scope whose receiver is `this` and has the member `method` (`None`:
    /// `this` itself). A receiver without the member is passed over, as Kotlin resolves an
    /// unqualified name; an unknown receiver or an opaque lambda ends the search.
    fn receiver_scope(&self, method: Option<&str>) -> Option<usize> {
        for (i, scope) in self.scopes.iter().enumerate().rev() {
            if !scope.active || scope.kind == ScopeKind::Param {
                continue;
            }
            let members = scope.members?;
            match method {
                Some(method) if !has_member(members, &scope.value, method) => {}
                _ => return Some(i),
            }
        }
        None
    }

    /// Runs the handlers of `call` on the receiver of the scope `scope`, with the node
    /// `stand_in` (the call itself, or `this`) standing for the receiver, and updates the
    /// receiver with the value a handler rebinds it to or a builder call returns.
    fn call_on_receiver(&mut self, scope: usize, call: &CallSite, stand_in: Node) -> Value {
        let receiver = match (&self.scopes[scope].value, &self.scopes[scope].class) {
            (Value::Unknown, Some(class)) => Value::Path(class.clone()),
            (value, _) => value.clone(),
        };
        self.jvm.core.values.insert(stand_in.id(), receiver);
        self.jvm.java.implicit_receiver = Some((stand_in.id(), None));
        let result = self.jvm.java_call_site(call);
        let rebound = self.jvm.java.implicit_receiver.take().and_then(|(_, v)| v);
        self.jvm.core.values.remove(&stand_in.id());
        let current = &mut self.scopes[scope].value;
        if let Some(value) = rebound {
            *current = value;
        } else if updates(&result, current) {
            current.clone_from(&result);
        }
        result
    }

    /// The call `n` on an implicit receiver: an unqualified call of a member of a known
    /// receiver in scope, or a call through `this` inside such a block. `None` for any other
    /// call.
    fn implicit_call(&mut self, n: Node) -> Option<Value> {
        let mut call = KotlinGrammar::call_site(n, self.jvm.core.code)?;
        if call.constructor || call.method.is_empty() {
            return None;
        }
        match call.receiver {
            None => {
                let scope = self.receiver_scope(Some(call.method))?;
                call.receiver = Some(n);
                Some(self.call_on_receiver(scope, &call, n))
            }
            Some(this) if is_plain_this(this) => {
                let scope = self.receiver_scope(None)?;
                Some(self.call_on_receiver(scope, &call, this))
            }
            Some(_) => None,
        }
    }

    /// `prop = v` naming a setter of a known receiver in scope, or `this.prop = v` inside such
    /// a block: the receiver's setter. Returns whether the assignment writes to the receiver
    /// (and not to a variable or a field of the enclosing class).
    fn implicit_setter(&mut self, n: Node, left: Node, value: Node) -> bool {
        let (stand_in, field, scope) = if left.kind() == "simple_identifier" {
            let name = self.text(left);
            if self.jvm.core.bindings.get(name).is_some() || self.unbound(name).is_some() {
                return false;
            }
            let Some((_, setter)) = SETTERS.iter().find(|(p, _)| *p == name) else {
                return false;
            };
            let Some(scope) = self.receiver_scope(Some(setter)) else {
                return false;
            };
            (n, left, scope)
        } else {
            let Some(access) = KotlinGrammar::field_access(left) else {
                return false;
            };
            let (Some(this), Some(field)) = (access.object, access.field) else {
                return false;
            };
            if !is_plain_this(this) {
                return false;
            }
            let Some(scope) = self.receiver_scope(None) else {
                return false;
            };
            (this, field, scope)
        };
        let property = self.text(field);
        if let Some((_, setter)) = SETTERS.iter().find(|(p, _)| *p == property) {
            let call = CallSite {
                node: n,
                receiver: Some(stand_in),
                type_node: None,
                name: Some(field),
                method: setter,
                args: vec![value],
                constructor: false,
            };
            self.call_on_receiver(scope, &call, stand_in);
        }
        true
    }

    /// The getter that the property read `field` (an unqualified name `n`, or `this.prop`)
    /// calls on a known JCA or JOSE receiver in scope. `None` when there is none.
    fn implicit_getter(&mut self, n: Node, field: Node, stand_in: Node) -> Option<Value> {
        let property = self.text(field);
        let (_, getter) = GETTERS.iter().find(|(p, _)| *p == property)?;
        let scope = if stand_in.id() == n.id() {
            self.receiver_scope(Some(getter))?
        } else {
            self.receiver_scope(None)?
        };
        if !is_known_object(&self.scopes[scope].value) {
            return None;
        }
        let call = CallSite {
            node: n,
            receiver: Some(stand_in),
            type_node: None,
            name: Some(field),
            method: getter,
            args: Vec::new(),
            constructor: false,
        };
        Some(self.call_on_receiver(scope, &call, stand_in))
    }

    /// The JSSE object that a known JSSE factory method returns (`ctx.createSSLEngine()` is an
    /// `SSLEngine`), in a file that imports `javax.net.ssl`, as Java reads it from the
    /// declared type. `None` for any other call.
    fn jsse_result(&mut self, n: Node) -> Option<Value> {
        let imports = *self
            .imports_jsse
            .get_or_insert_with(|| self.jvm.imports_from("javax.net.ssl"));
        if !imports {
            return None;
        }
        let call = KotlinGrammar::method_call(n, self.jvm.core.code)?;
        call.receiver?;
        let class = match self.text(call.name?) {
            "createSSLEngine" => "SSLEngine",
            "getSSLParameters" | "getDefaultSSLParameters" | "getSupportedSSLParameters" => {
                "SSLParameters"
            }
            _ => return None,
        };
        Some(Value::Path(format!("javax.net.ssl.{class}")))
    }

    /// The value of a declared type (`SecretKey`, `javax.crypto.SecretKey`, `SecretKey?`): the
    /// value of its single type name, or its text as a path.
    fn type_value(&self, ty: Node) -> Value {
        let ty = match ty.kind() {
            "nullable_type" => match child_of_kind(ty, "user_type") {
                Some(inner) => inner,
                None => return Value::Unknown,
            },
            "user_type" => ty,
            _ => return Value::Unknown,
        };
        let mut c = ty.walk();
        let names: Vec<Node> = ty
            .named_children(&mut c)
            .filter(|n| n.kind() == "type_identifier")
            .collect();
        match names.as_slice() {
            [single] if ty.named_child_count() == 1 => self.value(*single),
            _ => Value::Path(self.text(ty).into()),
        }
    }

    /// `val x: T = v` and `var x = v`: security-use bindings, value tracking, field defaults,
    /// constants and the binding of the name in the enclosing scope.
    fn property(&mut self, n: Node) {
        let Some(variable) = KotlinGrammar::variable_decl(n) else {
            return;
        };
        let Some(name) = variable.name else {
            return;
        };
        // One ascent for the whole node: `Node::parent` searches from the root.
        let parent = n.parent();
        let rhs = variable.value;
        self.jvm.record_security_binding(name, rhs);
        self.jvm.track_java_declarator(n, parent);
        if let Some(ty) = child_of_kind(n, "variable_declaration").and_then(|d| d.named_child(1))
            && let Some(value) = rhs
        {
            self.jvm.core.settle_declared_key(ty, value);
        }
        let mut v = rhs.map(|r| self.value(r)).unwrap_or_default();
        if v == Value::Unknown
            && let Some(ty) =
                child_of_kind(n, "variable_declaration").and_then(|d| d.named_child(1))
        {
            v = self.type_value(ty);
        }
        if let Some(container) = parent
            && let VariableScope::Field(decl) = KotlinGrammar::variable_scope(n, container)
        {
            let modifiers = KotlinGrammar::modifiers(decl, self.jvm.core.code);
            if modifiers.static_
                && modifiers.final_
                && let Value::Literal(ref lit) = v
            {
                self.record_constant(container, self.text(name), lit);
            }
            if !modifiers.final_ {
                if rhs.is_some() && v != Value::Unknown {
                    self.jvm
                        .java
                        .field_defaults
                        .entry(self.text(name).into())
                        .or_insert(v);
                }
                v = Value::Unknown;
            }
        }
        self.jvm.core.bindings.insert(self.text(name).into(), v);
    }

    /// `x = v`, `x += v`, `this.f = v`, `o.f = v`: security-use bindings, field writes, the
    /// field value written through `this`, a setter property of another object, and the
    /// binding of a simple name (unknown after a compound assignment). Inside a scope function
    /// on a known receiver, `prop = v` naming the receiver's setter and `this.prop = v` write
    /// to the receiver instead.
    fn assign(&mut self, n: Node) {
        let Some(assignment) = KotlinGrammar::assignment(n) else {
            return;
        };
        let Some(left) = assignment.left else {
            return;
        };
        let rhs = assignment.right;
        let plain = has_token(n, "=");
        self.jvm.record_security_binding(left, rhs);
        let on_receiver = plain
            && !self.scopes.is_empty()
            && rhs.is_some_and(|value| self.implicit_setter(n, left, value));
        if on_receiver {
            return;
        }
        self.jvm.track_field_write(left, rhs, plain);
        let access = KotlinGrammar::field_access(left);
        if plain
            && let Some(access) = access
            && let (Some(object), Some(field), Some(value)) = (access.object, access.field, rhs)
            && !KotlinGrammar::is_this(object)
        {
            self.setter(n, object, field, value);
        }
        if let Some(access) = access
            && access.object.is_some_and(KotlinGrammar::is_this)
            && let Some(f) = access.field
        {
            let v = rhs.map(|r| self.value(r)).unwrap_or_default();
            if v != Value::Unknown {
                self.jvm
                    .java
                    .field_defaults
                    .entry(self.text(f).into())
                    .and_modify(|existing| {
                        if matches!(existing, Value::Path(_)) {
                            *existing = v.clone();
                        } else if *existing != v {
                            *existing = Value::Unknown;
                        }
                    })
                    .or_insert(v);
            }
        } else if KotlinGrammar::is_name(left) {
            let v = match rhs {
                Some(r) if plain => self.value(r),
                _ => Value::Unknown,
            };
            self.jvm.core.bindings.insert(self.text(left).into(), v);
        }
    }

    /// Kotlin's library calls that Java writes with syntax: the collection builders (a set of
    /// literals when every argument is one), `ByteArray(n)` (an array of `n` bytes),
    /// `apply`/`also`, which return their receiver, and the `random()` extension of a
    /// collection, array, string or range, a draw from `Random.Default`. `None` for any other
    /// call.
    fn kotlin_call(&mut self, n: Node) -> Option<Value> {
        let code = self.jvm.core.code;
        if is_collection_builder(n, code) {
            let args = KotlinGrammar::arguments(n);
            let mut literals = Vec::new();
            for arg in &args {
                let Value::Literal(s) = self.value(*arg) else {
                    return Some(Value::Unknown);
                };
                literals.push(s);
            }
            return Some(if literals.is_empty() {
                Value::Unknown
            } else {
                Value::LiteralSet(literals)
            });
        }
        let call = KotlinGrammar::call_site(n, code)?;
        if call.constructor {
            let ty = call.type_node?;
            if self.text(ty) != "ByteArray" {
                return None;
            }
            return Some(match call.args.as_slice() {
                [len] => match self.value(*len) {
                    Value::Integer(len) => Value::Bytes(len),
                    _ => Value::Unknown,
                },
                _ => Value::Unknown,
            });
        }
        if matches!(call.method, "apply" | "also") {
            return Some(match self.close_scope(n) {
                Some(value) => value,
                None => call.receiver.map(|r| self.value(r)).unwrap_or_default(),
            });
        }
        if call.method == "random"
            && call.args.is_empty()
            && let Some(receiver) = call.receiver
            && !self.names_type(receiver)
        {
            self.jvm.default_random_draw(n);
            return Some(Value::Unknown);
        }
        None
    }

    /// Whether the expression `n` names a class or an object (`Math`, `a.b.Keys`): its value is
    /// a path whose last segment starts with an upper-case letter.
    fn names_type(&self, n: Node) -> bool {
        matches!(self.value(n), Value::Path(p)
            if p.rsplit('.').next().is_some_and(|s| s.starts_with(char::is_uppercase)))
    }

    /// A string literal, or a template whose parts all have a literal or integer value,
    /// folded into one literal; a template that also reads enum entries (`"Hmac${E.X}"`) is
    /// a [`Value::Text`]; any other template is unknown.
    fn string(&self, n: Node) -> Value {
        if !has_parts(n) {
            return KotlinGrammar::string(n, self.jvm.core.code);
        }
        // A plain string until a part is an enum entry or a text; then the parts.
        let mut folded = String::new();
        let mut parts: Option<Vec<TextPart>> = None;
        let mut c = n.walk();
        for part in n.named_children(&mut c) {
            let literal = match part.kind() {
                "string_content" => {
                    let text = self.text(part);
                    match parts.as_mut() {
                        Some(parts) => parts.push(TextPart::Literal(text.into())),
                        None => folded.push_str(text),
                    }
                    continue;
                }
                "interpolated_identifier" | "interpolated_expression" => match self.value(part) {
                    Value::Literal(s) => s,
                    Value::Integer(i) => i.to_string(),
                    value => {
                        let Some(read) = text_parts(&value) else {
                            return Value::Unknown;
                        };
                        parts
                            .get_or_insert_with(|| {
                                vec![TextPart::Literal(std::mem::take(&mut folded))]
                            })
                            .extend(read);
                        continue;
                    }
                },
                _ => continue,
            };
            match parts.as_mut() {
                Some(parts) => parts.push(TextPart::Literal(literal)),
                None => folded.push_str(&literal),
            }
        }
        parts.map_or(Value::Literal(folded), text_value)
    }

    /// The value of an `if` with an `else`, or of a `when`, used as an expression: the set of
    /// the literals its branches end with, in order and without repeats, with proximity
    /// confidence (as Java's `?:`); `None` when no branch has a literal.
    fn branch_literals(&mut self, n: Node) -> Option<Value> {
        let bodies: Vec<Node> = match n.kind() {
            "if_expression" => {
                let [consequence, alternative] = KotlinGrammar::conditional_branches(n);
                vec![consequence?, alternative?]
            }
            "when_expression" => {
                let mut c = n.walk();
                n.named_children(&mut c)
                    .filter(|e| e.kind() == "when_entry")
                    .filter_map(|e| child_of_kind(e, "control_structure_body"))
                    .collect()
            }
            _ => return None,
        };
        let mut literals: Vec<String> = Vec::new();
        for body in bodies {
            let items = match branch_result(body).map(|r| self.value(r)) {
                Some(Value::Literal(s)) => vec![s],
                Some(Value::LiteralSet(items)) => items,
                _ => Vec::new(),
            };
            for item in items {
                if !literals.contains(&item) {
                    literals.push(item);
                }
            }
        }
        if literals.is_empty() {
            return None;
        }
        self.jvm
            .core
            .node_confidence
            .insert(n.id(), Confidence::Proximity);
        Some(Value::LiteralSet(literals))
    }
}

/// Whether `n` is `this` without a label (`this@Outer` names another receiver).
fn is_plain_this(n: Node) -> bool {
    KotlinGrammar::is_this(n) && n.named_child_count() == 0
}

/// Whether the unqualified name `n` is read as a value (an argument, a statement, an
/// initialiser, a returned value, the right of an assignment or the receiver of a member
/// access), not declared or called. Reads the parent.
fn is_value_read(n: Node) -> bool {
    n.parent().is_some_and(|p| match p.kind() {
        "value_argument"
        | "statements"
        | "property_declaration"
        | "jump_expression"
        | "assignment"
        | "parenthesized_expression" => true,
        "navigation_expression" => p.named_child(0) == Some(n),
        _ => false,
    })
}

/// Whether the declaration `n` is at the top level of its file (reads the parent).
fn is_top_level(n: Node) -> bool {
    n.parent().is_some_and(|p| p.kind() == "source_file")
}

/// Whether the string literal `n` has template parts.
fn has_parts(n: Node) -> bool {
    let mut c = n.walk();
    n.named_children(&mut c).any(|p| {
        matches!(
            p.kind(),
            "interpolated_identifier" | "interpolated_expression"
        )
    })
}

/// The expression a branch body ends with: its single expression, or the last statement of
/// its block.
fn branch_result(body: Node) -> Option<Node> {
    let mut c = body.walk();
    let children: Vec<Node> = body
        .named_children(&mut c)
        .filter(|n| !matches!(n.kind(), "line_comment" | "multiline_comment"))
        .collect();
    match children.as_slice() {
        [block] if block.kind() == "statements" => {
            let mut bc = block.walk();
            block.named_children(&mut bc).last()
        }
        [single] => Some(*single),
        _ => None,
    }
}

impl<'a> CoreAccess<'a> for KotlinAnalysis<'a> {
    fn core(&self) -> &SemanticCore<'a> {
        &self.jvm.core
    }
    fn core_mut(&mut self) -> &mut SemanticCore<'a> {
        &mut self.jvm.core
    }
}

/// What the Kotlin frontend saves on entering a node and restores on leaving it.
#[derive(Debug)]
pub(in crate::lang) enum KotlinSaved {
    /// Nothing: the node is neither a type, a function nor a call.
    Nothing,
    /// A type: the enclosing type's field values.
    Type(HashMap<String, Value>),
    /// A function or constructor: the enclosing function's `liboqs` random algorithm.
    Method(Option<String>),
    /// A call: whether its callee id was pushed, whether it opened a scope, and whether it
    /// is a Mockito or `MockK` stub (`jvm::stubs`).
    Call {
        callee: bool,
        scope: bool,
        stub: bool,
    },
    /// The lambda of the innermost scope.
    Scope,
}

impl<'a> Frontend<'a> for KotlinAnalysis<'a> {
    type Grammar = KotlinGrammar;
    type Saved = KotlinSaved;
    type Facts = JavaContext;

    /// `import a.b.C` binds `C` (or the alias of `import a.b.C as D`) to the path `a.b.C`;
    /// `import a.b.*` records the wildcard package.
    fn import(&mut self, n: Node<'_>) {
        let Some(path) = child_of_kind(n, "identifier") else {
            return;
        };
        let path: String = self.text(path).split_whitespace().collect();
        if child_of_kind(n, "wildcard_import").is_some() {
            self.jvm.java.wildcards.insert(path);
            return;
        }
        let alias = child_of_kind(n, "import_alias")
            .and_then(|a| a.named_child(0))
            .map(|a| self.text(a));
        if let Some((root, _)) = path.split_once('.')
            && path.matches('.').count() == 1
        {
            self.jvm.java.project.add_package_root(root);
        }
        let short = alias.or_else(|| path.rsplit('.').next().filter(|s| *s != path.as_str()));
        self.jvm.java.imports.push(path.clone());
        if let Some(short) = short {
            let short = short.to_string();
            self.jvm.core.bindings.insert(short, Value::Path(path));
        }
    }

    fn package(&mut self, n: Node<'_>) {
        if let Some(name) = child_of_kind(n, "identifier") {
            let name: String = self.text(name).split_whitespace().collect();
            self.jvm.java.project.set_package(&name);
            self.jvm.java.project.add_package_root(&name);
        }
    }

    /// A type saves and clears the field values and pushes its name; a function saves the
    /// `liboqs` random algorithm, opens its value-tracking scope and records its security-use
    /// parameters; a call notes its callee and the scope its trailing lambda opens; the lambda
    /// of that scope reads the receiver.
    fn enter(&mut self, n: Node<'_>, role: Role) -> KotlinSaved {
        match role {
            Role::TypeDecl => {
                let saved = self.jvm.java.field_defaults.clone();
                let decl = KotlinGrammar::class_decl(n);
                if let Some(name) = decl.and_then(|c| c.name) {
                    self.jvm.java.type_stack.push(self.text(name).into());
                }
                let body = decl.and_then(|c| c.body);
                let constants = body
                    .map(|body| self.literal_constants(body))
                    .unwrap_or_default();
                self.constants.push(constants);
                let members = body
                    .map(|body| self.member_functions(body))
                    .unwrap_or_default();
                if let Some(top) = self.jvm.java.top_level.as_mut() {
                    top.members.push(members);
                }
                self.jvm.java.field_defaults.clear();
                self.jvm.enter_java_class(n);
                KotlinSaved::Type(saved)
            }
            Role::Function => {
                let saved = self.jvm.java.liboqs_rand_algo.clone();
                self.jvm.enter_java_method(n);
                let top_level = n.kind() == "function_declaration" && is_top_level(n);
                self.top_level_functions.push(top_level);
                if top_level
                    && let Some(name) = KotlinGrammar::function_decl(n).and_then(|f| f.name)
                {
                    let owner = self.package_owner();
                    self.jvm.key_method_scope(owner, self.text(name));
                }
                self.jvm.record_security_params();
                KotlinSaved::Method(saved)
            }
            Role::Call => {
                let callee = n
                    .named_child(0)
                    .filter(|c| c.kind() == "navigation_expression");
                if let Some(callee) = callee {
                    self.callees.push(callee.id());
                }
                let scope = self.scope_of_call(n);
                let opened = scope.is_some();
                if let Some(scope) = scope {
                    self.scopes.push(scope);
                }
                let stub = self.jvm.enter_stub(n);
                if callee.is_none() && !opened && !stub {
                    KotlinSaved::Nothing
                } else {
                    KotlinSaved::Call {
                        callee: callee.is_some(),
                        scope: opened,
                        stub,
                    }
                }
            }
            Role::Lambda if self.enter_scope(n) => KotlinSaved::Scope,
            _ => KotlinSaved::Nothing,
        }
    }

    /// A function returns its expression body, records its value facts, then closes its
    /// value-tracking scope.
    fn children_done(&mut self, n: Node<'_>, role: Role) {
        if role == Role::Function {
            if n.kind() == "function_declaration" {
                if let Some(body) = KotlinGrammar::function_decl(n)
                    .and_then(|f| f.body.filter(|b| is_expression_body(*b)))
                {
                    self.jvm.track_java_return(body);
                    self.jvm.record_security_return(body);
                }
                if self.top_level_functions.last() == Some(&true) {
                    let facade = self.jvm.java.project.qualify(&self.facade);
                    let package = self.package_owner();
                    self.jvm.record_method_under(n, [facade, package]);
                } else {
                    self.jvm.record_method(n);
                }
            }
            self.jvm.exit_java_method(n);
        }
    }

    /// An unbound name may be a field of the enclosing type, or a constant of an enclosing
    /// type or of the file declared later.
    fn unbound(&self, name: &str) -> Option<Value> {
        self.jvm.java.field_defaults.get(name).cloned().or_else(|| {
            self.constants
                .iter()
                .rev()
                .find_map(|constants| constants.get(name).cloned())
        })
    }

    /// `this.f` reads the binding or the field value; `Path.f` is a Bouncy Castle parameter
    /// set or goes to the JCA field handler. The callee of a call is not a field, and inside a
    /// stub nothing is.
    fn field_access(&mut self, n: Node<'_>) -> Value {
        if self.callees.last() == Some(&n.id()) || self.jvm.in_stub() {
            return Value::Unknown;
        }
        let Some(access) = KotlinGrammar::field_access(n) else {
            return Value::Unknown;
        };
        if let (Some(this), Some(f)) = (access.object, access.field)
            && is_plain_this(this)
            && self.receiver_scope(None).is_some()
        {
            return self.implicit_getter(n, f, this).unwrap_or_default();
        }
        if access.object.is_some_and(KotlinGrammar::is_this)
            && let Some(f) = access.field
        {
            let fname = self.text(f);
            self.jvm
                .core
                .bindings
                .get(fname)
                .or_else(|| self.jvm.java.field_defaults.get(fname))
                .cloned()
                .unwrap_or_default()
        } else {
            match (
                access.object,
                access.object.map(|o| self.value(o)),
                access.field,
            ) {
                // `E.X.name`: Kotlin's `Enum.name` is final, so it is the entry's identifier.
                (_, Some(Value::Path(path)), Some(f))
                    if self.text(f) == "name" && is_entry_path(&path) =>
                {
                    Value::Text(vec![TextPart::Entry {
                        path,
                        to_string: false,
                    }])
                }
                (_, Some(Value::Path(path)), Some(f)) => {
                    let name = self.text(f);
                    parameter_set(&path, name)
                        .unwrap_or_else(|| self.jvm.java_field_access(n, &path, name))
                }
                (Some(object), Some(receiver), Some(f)) if is_known_object(&receiver) => {
                    self.getter(n, object, f).unwrap_or_default()
                }
                _ => Value::Unknown,
            }
        }
    }

    /// A call on an implicit receiver, then Kotlin's own calls, then the JVM handlers; a JSSE
    /// factory method returns its object, and a scope-function call rebinds its receiver. A
    /// call inside a stub (`every { … }`) is not made there and reaches no handler.
    fn call(&mut self, n: Node<'_>) -> Value {
        if self.jvm.in_stub() {
            self.close_scope(n);
            return Value::Unknown;
        }
        if self.receiver_in_scope()
            && let Some(value) = self.implicit_call(n)
        {
            return value;
        }
        let value = match self.kotlin_call(n) {
            Some(value) => value,
            None => self.jvm.java_call(n),
        };
        self.close_scope(n);
        if value == Value::Unknown {
            return self.jsse_result(n).unwrap_or_default();
        }
        value
    }

    /// The parameter of an `also`/`let` lambda on a known receiver is bound to the receiver.
    fn bind_parameters(&mut self, n: Node<'_>) {
        if let Some(scope) = self.scopes.last()
            && scope.lambda == n.id()
            && scope.members.is_some()
            && let Some(param) = scope.param.clone()
        {
            let value = scope.value.clone();
            self.jvm.core.bindings.insert(param, value);
        }
    }

    fn assignment(&mut self, n: Node<'_>) -> Value {
        if n.kind() == "property_declaration" {
            self.property(n);
        } else {
            self.assign(n);
        }
        Value::Unknown
    }

    /// Strings and templates, returns, `++`/`--`, typed parameters, enum entries, callable
    /// references and `this(…)`/`super(…)` delegations.
    fn specific(&mut self, n: Node<'_>) -> Value {
        match n.kind() {
            "string_literal" => self.string(n),
            "jump_expression" => {
                if KotlinGrammar::is_return(n) {
                    self.jvm.track_java_return(n);
                    self.jvm.record_security_return(n);
                }
                Value::Unknown
            }
            "postfix_expression" | "prefix_expression" => {
                if (has_token(n, "++") || has_token(n, "--"))
                    && let Some(operand) = n.named_child(0)
                {
                    self.jvm.track_field_write(operand, None, false);
                }
                Value::Unknown
            }
            "parameter" | "class_parameter" => {
                if let Some(name) = child_of_kind(n, "simple_identifier") {
                    let mut c = n.walk();
                    let ty = n
                        .named_children(&mut c)
                        .find(|t| matches!(t.kind(), "user_type" | "nullable_type"));
                    let v = ty.map(|t| self.type_value(t)).unwrap_or_default();
                    self.jvm.core.bindings.insert(self.text(name).into(), v);
                }
                Value::Unknown
            }
            "enum_entry" => {
                self.jvm.record_enum_constant(n);
                Value::Unknown
            }
            "callable_reference" => {
                self.jvm.record_method_reference(n);
                Value::Unknown
            }
            "constructor_delegation_call" => {
                self.jvm.record_explicit_constructor_call(n);
                Value::Unknown
            }
            "delegation_specifier" => {
                if let Some(inv) = child_of_kind(n, "constructor_invocation") {
                    let type_node = child_of_kind(inv, "user_type");
                    let args = KotlinGrammar::arguments(inv);
                    self.jvm.record_object_creation(inv, type_node, &args);
                }
                Value::Unknown
            }
            _ => Value::Unknown,
        }
    }

    /// An `if` or `when` whose value the walk does not know (it is a branch) takes the set of
    /// its branch literals.
    fn post_visit(&mut self, n: Node<'_>, value: &Value) {
        if *value == Value::Unknown
            && let Some(literals) = self.branch_literals(n)
        {
            self.jvm.core.values.insert(n.id(), literals);
        }
        if n.kind() == "simple_identifier"
            && self.receiver_in_scope()
            && matches!(value, Value::Path(p) if p == self.text(n))
            && GETTERS.iter().any(|(p, _)| *p == self.text(n))
            && is_value_read(n)
            && let Some(read) = self.implicit_getter(n, n, n)
            && read != Value::Unknown
        {
            self.jvm.core.values.insert(n.id(), read);
        }
    }

    /// A type closes its class scope, pops its name and restores the field values; a function
    /// restores the `liboqs` random algorithm; a call forgets its callee and its scope; the
    /// lambda of a scope hands the value of its parameter back to the receiver.
    fn exit(&mut self, n: Node<'_>, _role: Role, saved: KotlinSaved) {
        match saved {
            KotlinSaved::Type(fields) => {
                self.constants.pop();
                if let Some(top) = self.jvm.java.top_level.as_mut() {
                    top.members.pop();
                }
                self.jvm.exit_java_class(n);
                if KotlinGrammar::class_decl(n).is_some_and(|c| c.name.is_some()) {
                    self.jvm.java.type_stack.pop();
                }
                self.jvm.java.field_defaults = fields;
            }
            KotlinSaved::Method(rand) => {
                self.top_level_functions.pop();
                self.jvm.java.liboqs_rand_algo = rand;
            }
            KotlinSaved::Call {
                callee,
                scope,
                stub,
            } => {
                if callee {
                    self.callees.pop();
                }
                if scope {
                    self.scopes.pop();
                }
                if stub {
                    self.jvm.exit_stub();
                }
            }
            KotlinSaved::Scope => self.exit_scope(),
            KotlinSaved::Nothing => {}
        }
    }

    /// Resolves the file's value facts, applies the walk and returns the JVM project facts.
    fn finish(mut self, findings: &mut Vec<Finding>) -> JavaContext {
        self.jvm.finish_java_values();
        let stubs = std::mem::take(&mut self.jvm.java.stub_spans);
        self.jvm.core.finish(findings);
        drop_stub_findings(&stubs, findings);
        self.jvm.java.project
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::engine::parse_with;

    #[test]
    fn facades_follow_the_file_name_or_jvm_name() {
        assert_eq!(facade_name("src/a/Crypto.kt"), "CryptoKt");
        assert_eq!(facade_name("crypto-util.kt"), "Crypto_utilKt");
        assert_eq!(facade_name("ünicode.kt"), "ÜnicodeKt");
        let code = "@file:Suppress(\"x\")\n@file:JvmName(\"Names\")\npackage a\nconst val X = 1\n";
        let tree = parse_with(tree_sitter_kotlin_codanna::LANGUAGE, code, "Kotlin").unwrap();
        assert_eq!(jvm_name(tree.root_node(), code), Some("Names"));
        let code = "@file:JvmName(\"N$x\")\npackage a\n";
        let tree = parse_with(tree_sitter_kotlin_codanna::LANGUAGE, code, "Kotlin").unwrap();
        assert_eq!(
            jvm_name(tree.root_node(), code),
            None,
            "a template is not a name"
        );
    }

    #[test]
    fn literal_constants_are_final_literals_of_the_body_and_its_companion() {
        let code = "const val A = \"x\"\nval B = 2\nvar C = \"v\"\nval D = \"$A\"\nval E = f()\n\
                    class K { val F = \"f\"; companion object { const val G = \"g\" } }\n";
        let tree = parse_with(tree_sitter_kotlin_codanna::LANGUAGE, code, "Kotlin").unwrap();
        let analysis = KotlinAnalysis::new(code, "K.kt");
        let root = tree.root_node();
        let top = analysis.literal_constants(root);
        let mut names: Vec<&str> = top.keys().copied().collect();
        names.sort_unstable();
        assert_eq!(names, ["A", "B"]);
        assert_eq!(top["A"], Value::Literal("x".into()));
        assert_eq!(top["B"], Value::Integer(2));
        let mut c = root.walk();
        let class = root.named_children(&mut c).last().unwrap();
        let body = KotlinGrammar::class_decl(class)
            .and_then(|c| c.body)
            .unwrap();
        let mut names: Vec<&str> = analysis.literal_constants(body).into_keys().collect();
        names.sort_unstable();
        assert_eq!(names, ["F", "G"]);
    }

    #[test]
    fn setters_are_java_setters_of_their_property() {
        for (property, setter) in SETTERS {
            let rest = setter.strip_prefix("set").unwrap();
            // Kotlin lowers a leading acronym as a whole: `setSSLSocketFactory` is
            // `sslSocketFactory`.
            let capitals = rest.chars().take_while(char::is_ascii_uppercase).count();
            let (head, tail) = rest.split_at(capitals.saturating_sub(1).max(1));
            assert_eq!(*property, head.to_lowercase() + tail, "{setter}");
        }
    }

    #[test]
    fn unqualified_calls_reach_members_imports_or_the_package() {
        let mut analysis = KotlinAnalysis::new("", "K.kt");
        let key = |a: &KotlinAnalysis, m: &str| a.jvm.top_level_callee(m);
        assert_eq!(key(&analysis, "md"), Some((String::new(), "md".into())));
        analysis.jvm.java.project.set_package("a.b");
        analysis
            .jvm
            .core
            .bindings
            .insert("h".into(), Value::Path("c.d.hash".into()));
        analysis
            .jvm
            .core
            .bindings
            .insert("k".into(), Value::Path("c.d.Key".into()));
        analysis
            .jvm
            .java
            .top_level
            .as_mut()
            .unwrap()
            .members
            .push(HashSet::from(["own"]));
        assert_eq!(key(&analysis, "md"), Some(("a.b".into(), "md".into())));
        assert_eq!(key(&analysis, "h"), Some(("c.d".into(), "hash".into())));
        assert_eq!(
            key(&analysis, "k"),
            Some(("a.b".into(), "k".into())),
            "a typed value is not a function"
        );
        assert_eq!(key(&analysis, "own"), None, "a member wins");
        assert_eq!(key(&analysis, ""), None);
        let java = JvmAnalysis::<crate::lang::java::syntax::JavaGrammar>::new("", "J.java");
        assert_eq!(
            java.top_level_callee("md"),
            None,
            "Java has no top-level functions"
        );
    }

    #[test]
    fn getters_are_java_getters_of_their_property() {
        for (property, getter) in GETTERS {
            let rest = getter.strip_prefix("get").unwrap();
            let lowered = rest.to_lowercase();
            assert!(
                *property == "iv" && rest == "IV"
                    || property[..1] == lowered[..1] && property[1..] == rest[1..],
                "{property} {getter}"
            );
        }
    }
}
