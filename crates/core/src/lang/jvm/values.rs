// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded Java value tracking across methods. Each file records small facts
//! (method and constructor parameters at crypto sinks, call-site arguments, single-assignment
//! fields, constant returns); the project context merges them once into a `ValueIndex` and
//! resolves every sink against it.
//!
//! Resolution is bounded in depth so cyclic call graphs terminate.

use super::project::{drop_in_background, factory_finding, resolve_constant_value};
use super::{
    BodyBinding, Delegation, FunctionKind, JvmAnalysis, JvmSyntax, ParamExtra, VariableScope,
};
pub(in crate::lang) use crate::finding::KeepSites;
use crate::finding::{Confidence, FileLocation, Finding};
use crate::lang::semantic::{CoreAccess, Role, TextPart, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use tree_sitter::Node;

mod bind;

use bind::{Signature, bind_calls};

/// Qualified class, method name and number of named parameters. Constructors are
/// named `<init>`.
pub(in crate::lang) type MethodKey = (String, String, usize);

/// The method name of a constructor in a `MethodKey`.
const CONSTRUCTOR: &str = "<init>";

/// A call site, identified by file and line, in sorted order.
type Site = (Rc<str>, usize, usize);

/// A call that may reach a method but whose receiver is unknown: arity (None for a
/// method reference), file and package.
type UnknownCaller = (Option<usize>, Rc<str>, Rc<str>);

/// Call edges followed from a sink to the caller that supplies the value.
const MAX_CALL_DEPTH: usize = 3;
/// Distinct values at one sink above which it collapses to the unresolved asset.
const MAX_VALUES: usize = 8;

/// Where a Java expression's value comes from, as far as one file can tell.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::lang) enum Origin {
    Literals(Vec<String>),
    Constant {
        owner: String,
        field: String,
        wildcards: Vec<String>,
    },
    Param {
        method: MethodKey,
        index: usize,
    },
    Field {
        class: String,
        field: String,
    },
    Return(MethodKey),
    /// A final field assigned a different constructor parameter in each constructor. Empty for
    /// a property that a data class `copy` keeps: it adds no value.
    Either(Vec<Origin>),
    /// A string of literals and enum entry names ([`Value::Text`]).
    Text(Vec<TextOrigin>),
    Unknown,
}

/// A part of an [`Origin::Text`]: a literal, or the name of the entry `field` of the first
/// enum among `owners` (qualified candidates, innermost first) that the project declares,
/// else of the one `{wildcard}.{owner}` enum.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::lang) enum TextOrigin {
    Literal(String),
    Entry {
        owners: Vec<String>,
        field: String,
        wildcards: Vec<String>,
        to_string: bool,
    },
}

/// The project's enum entries by qualified enum and entry name, with whether the enum (or
/// the entry) overrides `toString`.
pub(in crate::lang) type EnumEntries = HashMap<(String, String), bool>;

impl Origin {
    fn is_tracked(&self) -> bool {
        matches!(
            self,
            Self::Param { .. } | Self::Field { .. } | Self::Return(_) | Self::Text(_)
        )
    }

    fn is_constant_value(&self) -> bool {
        matches!(
            self,
            Self::Literals(_) | Self::Constant { .. } | Self::Text(_)
        )
    }

    fn is_constructor_param(&self) -> bool {
        matches!(self, Self::Param { method, .. } if method.1 == CONSTRUCTOR)
    }
}

#[derive(Debug)]
struct MethodFact {
    key: MethodKey,
    public: bool,
    private: bool,
    returns: Vec<Origin>,
    /// How callers may name and omit arguments (Kotlin); `None` when they cannot.
    signature: Option<Signature>,
    /// The primary constructor of a data class, which its `copy` also calls.
    data: bool,
}

#[derive(Debug)]
enum Callee {
    Keyed(MethodKey),
    /// A call whose receiver type is unknown, or a method reference (`arity` None).
    Unkeyed {
        name: String,
        arity: Option<usize>,
    },
    /// A constructor reference (`C::new`, `::C`): any constructor of the class.
    Constructors(String),
}

#[derive(Debug)]
struct CallFact {
    callee: Callee,
    args: Vec<Origin>,
    /// The name each argument is passed under; empty when every one is positional.
    names: Vec<Option<String>>,
    /// Whether the last argument is a lambda after the parentheses.
    trailing_lambda: bool,
    line: usize,
    offset: usize,
}

#[derive(Debug)]
struct SinkFact {
    origin: Origin,
    class: String,
    method: String,
    provider: Option<String>,
    loc: FileLocation,
    operations: Vec<(FileLocation, String)>,
}

#[derive(Debug)]
struct FieldDecl {
    class: String,
    field: String,
    final_: bool,
    final_or_private: bool,
    init: Option<Origin>,
}

#[derive(Debug)]
struct FieldWrite {
    class: String,
    field: String,
    /// The constructor (by its start byte) that assigns the field, if any.
    ctor: Option<usize>,
    origin: Origin,
}

#[derive(Debug)]
struct CtorFact {
    class: String,
    id: usize,
    delegating: bool,
}

/// Per-file facts for value tracking.
#[derive(Debug, Default)]
pub(in crate::lang) struct ValueFacts {
    path: String,
    package: String,
    methods: Vec<MethodFact>,
    calls: Vec<CallFact>,
    sinks: Vec<SinkFact>,
    fields: Vec<FieldDecl>,
    field_writes: Vec<FieldWrite>,
    ctors: Vec<CtorFact>,
    /// Nested classes: the path from the outermost type (`Outer.Inner`) and the class key.
    nested: Vec<(String, String)>,
}

/// Lexical state of the method being visited; names borrow the source text.
#[derive(Debug)]
pub(in crate::lang) struct MethodScope<'a> {
    /// Set for methods and constructors declared directly in a named class; None for
    /// methods of anonymous classes, whose parameters are never tracked.
    pub(in crate::lang) key: Option<MethodKey>,
    pub(in crate::lang) ctor: Option<usize>,
    pub(in crate::lang) delegating: bool,
    pub(in crate::lang) public: bool,
    private: bool,
    pub(in crate::lang) params: Vec<&'a str>,
    assigned: HashSet<&'a str>,
    declared: HashMap<&'a str, usize>,
    locals: HashMap<&'a str, Origin>,
    returns: Vec<Origin>,
    node: usize,
    /// False for an `init {}` block of a class with a primary constructor, which shares the
    /// `MethodFact` and `CtorFact` emitted by the class itself.
    emit_facts: bool,
}

impl MethodScope<'_> {
    /// A name declared in the method body (a local, lambda or catch parameter).
    pub(in crate::lang) fn declares(&self, name: &str) -> bool {
        self.declared.contains_key(name)
    }

    pub(in crate::lang) fn param_index(&self, name: &str) -> Option<usize> {
        self.params.iter().position(|p| *p == name)
    }
}

/// A class's primary constructor, in scope for its header (`: Base(x)`), its property
/// initialisers (`val f = x`) and its `init {}` blocks (Kotlin).
#[derive(Debug)]
pub(in crate::lang) struct PrimaryCtor<'a> {
    pub(in crate::lang) key: MethodKey,
    pub(in crate::lang) id: usize,
    pub(in crate::lang) params: Vec<&'a str>,
    /// The index of its `MethodFact`, whose signature is set once the class was visited.
    fact: usize,
}

/// Lexical state of the named class being visited.
#[derive(Debug)]
pub(in crate::lang) struct ClassScope<'a> {
    pub(in crate::lang) key: String,
    pub(in crate::lang) named_class: bool,
    pub(in crate::lang) fields: HashSet<&'a str>,
    /// Fields initialised with a non-cryptographic generator, by generator name.
    pub(in crate::lang) weak_random_fields: HashMap<&'a str, &'static str>,
    /// Method stack depth when this class opened; while equal, expressions sit in the class
    /// header or property initialisers (outside methods, secondary constructors and `init`).
    pub(in crate::lang) method_depth: usize,
    /// The class's primary constructor, if any (Kotlin).
    pub(in crate::lang) primary_ctor: Option<PrimaryCtor<'a>>,
}

/// Per-file scopes and sink bookkeeping for the Java front end.
#[derive(Debug, Default)]
pub(in crate::lang) struct JavaScopes<'a> {
    pub(in crate::lang) methods: Vec<MethodScope<'a>>,
    pub(in crate::lang) classes: Vec<ClassScope<'a>>,
    /// Finding index of an unresolved sink or one of its operations -> sink index.
    tracked: HashMap<usize, usize>,
}

/// A JDK class, whose methods are never project methods.
pub(super) fn is_jdk_class(path: &str) -> bool {
    path.starts_with("java.") || path.starts_with("javax.")
}

/// The class a type names, without its type arguments: `Outer.Inner` for `Outer<T>.Inner<U>`.
fn class_name(text: &str) -> String {
    let mut depth = 0usize;
    text.chars()
        .filter(|c| {
            match c {
                '<' => depth += 1,
                '>' => {
                    depth = depth.saturating_sub(1);
                    return false;
                }
                _ => {}
            }
            depth == 0 && !c.is_whitespace()
        })
        .collect()
}

/// What a simple name outside every method of its class stands for.
enum InitializerName {
    /// A parameter or local of a lambda or accessor around it.
    Rebound,
    /// A property: a constructor parameter is not in scope in a property accessor.
    InAccessor,
    /// What the class scope gives it: a constructor parameter, then a property.
    Outer,
}

/// Names assigned and names declared anywhere in a method body, without entering
/// nested class bodies (anonymous classes have their own scopes).
type BodyNames<'a> = (HashSet<&'a str>, HashMap<&'a str, usize>);

fn scan_method_body<'a, S: JvmSyntax>(code: &'a str, body: Node) -> BodyNames<'a> {
    let mut assigned = HashSet::new();
    let mut declared: HashMap<&'a str, usize> = HashMap::new();
    let text = |n: Node| &code[n.byte_range()];
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        let descend = S::body_bindings(n, &mut |binding| match binding {
            BodyBinding::Assigned(name) => {
                assigned.insert(text(name));
            }
            BodyBinding::Declared(name) => *declared.entry(text(name)).or_default() += 1,
        });
        if !descend {
            continue;
        }
        let mut c = n.walk();
        stack.extend(n.named_children(&mut c));
    }
    (assigned, declared)
}

/// The nearest enclosing class (not an interface or enum) of `node`.
fn enclosing_class<S: JvmSyntax>(node: Node) -> Option<Node> {
    let mut cur = node.parent();
    while let Some(n) = cur {
        if S::class_decl(n).is_some_and(|c| c.class) {
            return Some(n);
        }
        cur = n.parent();
    }
    None
}

/// The nearest enclosing method, constructor or lambda of `node`.
pub(super) fn enclosing_function<S: JvmSyntax>(node: Node) -> Option<Node> {
    let mut cur = node.parent();
    while let Some(n) = cur {
        if S::function_decl(n).is_some() {
            return Some(n);
        }
        cur = n.parent();
    }
    None
}

impl<'a, S: JvmSyntax> JvmAnalysis<'a, S> {
    /// Opens the scope of the type declaration `n` (a class, interface or enum): its key and
    /// the fields its body declares. A declaration without a name opens none.
    pub(in crate::lang) fn enter_java_class(&mut self, n: Node) {
        let Some(decl) = S::class_decl(n) else {
            return;
        };
        let Some(name) = decl.name else {
            return;
        };
        let key = self.java.project.qualify(self.text(name));
        if self.java.type_stack.len() > 1 {
            let path = self.java.type_stack.join(".");
            self.java.project.values.nested.push((path, key.clone()));
        }
        let mut fields = HashSet::new();
        let mut weak_random_fields = HashMap::new();
        for variable in decl.body.map(S::class_fields).unwrap_or_default() {
            let Some(field) = variable.name else {
                continue;
            };
            let field = self.text(field);
            if let Some(generator) = variable.value.and_then(|v| self.weak_random_initializer(v)) {
                weak_random_fields.insert(field, generator);
            }
            fields.insert(field);
        }
        let mut primary_ctor = None;
        if decl.class
            && let Some(pc) = S::primary_constructor(n, self.core.code)
        {
            let params: Vec<&'a str> = pc.params.iter().map(|p| self.text(p.name)).collect();
            let ctor_key = (key.clone(), CONSTRUCTOR.to_string(), params.len());
            let ctor_id = pc.node.start_byte();
            for (index, param) in pc.params.iter().enumerate() {
                if let Some(mods) = param.property {
                    let field = self.text(param.name);
                    if let Some(generator) = param
                        .extra
                        .default_value
                        .and_then(|v| self.weak_random_initializer(v))
                    {
                        weak_random_fields.insert(field, generator);
                    }
                    fields.insert(field);
                    self.java.project.values.fields.push(FieldDecl {
                        class: key.clone(),
                        field: field.into(),
                        final_: mods.final_,
                        final_or_private: mods.final_ || mods.private,
                        init: Some(Origin::Param {
                            method: ctor_key.clone(),
                            index,
                        }),
                    });
                }
            }
            let fact = self.java.project.values.methods.len();
            self.java.project.values.methods.push(MethodFact {
                key: ctor_key.clone(),
                public: pc.modifiers.public || pc.modifiers.protected,
                private: pc.modifiers.private,
                returns: Vec::new(),
                signature: None,
                data: pc.data,
            });
            self.java.project.values.ctors.push(CtorFact {
                class: key.clone(),
                id: ctor_id,
                delegating: false,
            });
            primary_ctor = Some(PrimaryCtor {
                key: ctor_key,
                id: ctor_id,
                params,
                fact,
            });
        }
        self.java.scopes.classes.push(ClassScope {
            key,
            named_class: decl.class,
            fields,
            weak_random_fields,
            method_depth: self.java.scopes.methods.len(),
            primary_ctor,
        });
    }

    /// Closes the scope that [`Self::enter_java_class`] opened for `n`, if it opened one.
    pub(in crate::lang) fn exit_java_class(&mut self, n: Node) {
        if S::class_decl(n).is_some_and(|c| c.name.is_some()) {
            let scope = self.java.scopes.classes.pop();
            if let Some(primary) = scope.and_then(|c| c.primary_ctor)
                && let Some(decl) = S::primary_constructor(n, self.core.code)
            {
                let extras: Vec<ParamExtra> = decl.params.iter().map(|p| p.extra).collect();
                self.java.project.values.methods[primary.fact].signature =
                    self.signature(&primary.params, &extras);
            }
        }
    }

    /// Opens the value-tracking scope of the method or constructor `n`.
    pub(in crate::lang) fn enter_java_method(&mut self, n: Node) {
        let Some(function) = S::function_decl(n) else {
            return;
        };
        let in_named_class = S::declaring_class(n).is_some();
        let params: Vec<&'a str> = S::parameter_names(n)
            .unwrap_or_default()
            .into_iter()
            .map(|v| self.text(v))
            .collect();
        let (assigned, declared) = function
            .body
            .map(|b| scan_method_body::<S>(self.core.code, b))
            .unwrap_or_default();
        let is_ctor = function.kind == FunctionKind::Constructor;
        if in_named_class
            && is_ctor
            && S::is_primary_initializer(n)
            && let Some(primary) = self
                .java
                .scopes
                .classes
                .last()
                .and_then(|c| c.primary_ctor.as_ref())
        {
            let key = Some(primary.key.clone());
            let ctor = Some(primary.id);
            let params = primary.params.clone();
            self.java.scopes.methods.push(MethodScope {
                key,
                ctor,
                delegating: false,
                public: false,
                private: false,
                params,
                assigned,
                declared,
                locals: HashMap::new(),
                returns: Vec::new(),
                node: n.id(),
                emit_facts: false,
            });
            return;
        }
        let class = self.java.scopes.classes.last().map(|c| c.key.clone());
        let key = match (&class, function.name) {
            (Some(class), _) if in_named_class && is_ctor => {
                Some((class.clone(), CONSTRUCTOR.to_string(), params.len()))
            }
            (Some(class), Some(name)) if in_named_class => {
                Some((class.clone(), self.text(name).to_string(), params.len()))
            }
            _ => None,
        };
        let delegating = is_ctor
            && function
                .body
                .and_then(|b| S::statements(b).first().copied())
                .is_some_and(|s| S::explicit_constructor_call(s) == Some(Delegation::This));
        let modifiers = S::modifiers(n, self.core.code);
        self.java.scopes.methods.push(MethodScope {
            key,
            ctor: (is_ctor && in_named_class).then_some(n.start_byte()),
            delegating,
            public: modifiers.public || modifiers.protected,
            private: modifiers.private,
            params,
            assigned,
            declared,
            locals: HashMap::new(),
            returns: Vec::new(),
            node: n.id(),
            emit_facts: true,
        });
    }

    /// Keys the method scope just opened as the function `name` of `owner` (Kotlin: a
    /// top-level function, keyed by its package), so that its parameters are tracked.
    pub(in crate::lang) fn key_method_scope(&mut self, owner: String, name: &str) {
        if let Some(scope) = self.java.scopes.methods.last_mut() {
            scope.key = Some((owner, name.into(), scope.params.len()));
        }
    }

    /// Records the facts of the method or constructor `n` and closes its scope.
    pub(in crate::lang) fn exit_java_method(&mut self, n: Node) {
        let Some(scope) = self.java.scopes.methods.pop() else {
            return;
        };
        if !scope.emit_facts {
            return;
        }
        // The default values have been visited by now; they read the outer scope.
        let signature = self.signature(&scope.params, &S::parameter_extras(n));
        if let Some(key) = scope.key {
            self.java.project.values.methods.push(MethodFact {
                key,
                public: scope.public,
                private: scope.private,
                returns: scope.returns,
                signature,
                data: false,
            });
        }
        if let (Some(id), Some(class)) = (scope.ctor, self.java.scopes.classes.last()) {
            self.java.project.values.ctors.push(CtorFact {
                class: class.key.clone(),
                id,
                delegating: scope.delegating,
            });
        }
    }

    /// A class field named by `n`: `this.f`, or a bare `f` that no parameter or local shadows.
    fn field_of(&self, n: Node) -> Option<(String, String)> {
        let class = self.java.scopes.classes.last().filter(|c| c.named_class)?;
        let access = S::field_access(n);
        let name = match n {
            _ if access.is_some_and(|a| a.object.is_some_and(S::is_this)) => {
                self.text(access?.field?)
            }
            _ if S::is_name(n) => {
                let name = self.text(n);
                if self
                    .java
                    .scopes
                    .methods
                    .last()
                    .is_some_and(|m| m.declares(name) || m.param_index(name).is_some())
                {
                    return None;
                }
                name
            }
            _ => return None,
        };
        class
            .fields
            .contains(name)
            .then(|| (class.key.clone(), name.to_string()))
    }

    /// The method a call `target.method(args)` invokes, when the receiver type is known.
    fn callee(&self, target: Option<Node>, method: &str, arity: usize) -> Callee {
        let class = match target {
            None => {
                if let Some((owner, name)) = self.top_level_callee(method) {
                    return Callee::Keyed((owner, name, arity));
                }
                self.java.scopes.classes.last().map(|c| c.key.clone())
            }
            Some(t) if S::is_this(t) => self.java.scopes.classes.last().map(|c| c.key.clone()),
            Some(t) => match self.value(t) {
                Value::Path(p) => Some(self.java.project.qualify(&p)),
                _ => None,
            },
        };
        match class {
            Some(class) => Callee::Keyed((class, method.into(), arity)),
            None => Callee::Unkeyed {
                name: method.into(),
                arity: Some(arity),
            },
        }
    }

    /// Where the value of Java expression `n` comes from.
    pub(in crate::lang) fn origin_of(&self, n: Node) -> Origin {
        match self.value(n) {
            Value::Literal(s) => return Origin::Literals(vec![s]),
            Value::LiteralSet(items) => return Origin::Literals(items),
            Value::Text(parts) => return self.text_origin(&parts),
            _ => {}
        }
        let role = S::role(n.kind());
        match n {
            // A parenthesized expression has no `value`: its first named child, as the walk.
            _ if role == Role::Parenthesized => n
                .named_child(0)
                .map(|v| self.origin_of(v))
                .unwrap_or(Origin::Unknown),
            _ if role == Role::Cast => S::cast_parts(n)[0]
                .or_else(|| n.named_child(0))
                .map(|v| self.origin_of(v))
                .unwrap_or(Origin::Unknown),
            _ if S::is_name(n) => {
                let name = self.text(n);
                if let Some(class) = self.java.scopes.classes.last()
                    && self.java.scopes.methods.len() == class.method_depth
                {
                    let param = class.primary_ctor.as_ref().and_then(|primary| {
                        let index = primary.params.iter().position(|p| *p == name)?;
                        Some((primary, index))
                    });
                    if param.is_some() || class.fields.contains(name) {
                        match self.initializer_name(n, name) {
                            InitializerName::Rebound => return Origin::Unknown,
                            InitializerName::InAccessor => {}
                            InitializerName::Outer => {
                                if let Some((primary, index)) = param {
                                    return Origin::Param {
                                        method: primary.key.clone(),
                                        index,
                                    };
                                }
                            }
                        }
                    }
                }
                if let Some(scope) = self.java.scopes.methods.last() {
                    if let Some(origin) = scope.locals.get(name) {
                        return origin.clone();
                    }
                    if scope.declares(name) {
                        return Origin::Unknown;
                    }
                    if let Some(index) = scope.param_index(name) {
                        return match &scope.key {
                            Some(method) if !scope.assigned.contains(name) => Origin::Param {
                                method: method.clone(),
                                index,
                            },
                            _ => Origin::Unknown,
                        };
                    }
                }
                self.field_of(n)
                    .map(|(class, field)| Origin::Field { class, field })
                    .unwrap_or(Origin::Unknown)
            }
            _ if S::field_access(n).is_some() => {
                if let Some((class, field)) = self.field_of(n) {
                    return Origin::Field { class, field };
                }
                match self.value(n) {
                    Value::Path(p) => match p.rsplit_once('.') {
                        Some((owner, field)) if !owner.is_empty() && !field.is_empty() => {
                            Origin::Constant {
                                owner: self.java.project.qualify(owner),
                                field: field.into(),
                                wildcards: self.java.wildcards.iter().cloned().collect(),
                            }
                        }
                        _ => Origin::Unknown,
                    },
                    _ => Origin::Unknown,
                }
            }
            _ if let Some(call) = S::method_call(n, self.core.code) => {
                let Some(name) = call.name else {
                    return Origin::Unknown;
                };
                match self.callee(call.receiver, self.text(name), S::arguments(n).len()) {
                    Callee::Keyed(key) => Origin::Return(key),
                    Callee::Unkeyed { .. } | Callee::Constructors(_) => Origin::Unknown,
                }
            }
            _ => Origin::Unknown,
        }
    }

    /// What the simple name `n`, outside every method of its class (a property or field
    /// initialiser, the class header, a property accessor), stands for.
    fn initializer_name(&self, n: Node, name: &str) -> InitializerName {
        let mut cur = n.parent();
        while let Some(node) = cur {
            if S::class_decl(node).is_some() {
                break;
            }
            let accessor = S::is_accessor(node);
            if accessor || S::function_decl(node).is_some() {
                let params = S::parameter_names(node).unwrap_or_default();
                if params.iter().any(|p| self.text(*p) == name)
                    || scan_method_body::<S>(self.core.code, node)
                        .1
                        .contains_key(name)
                {
                    return InitializerName::Rebound;
                }
            }
            if accessor {
                return InitializerName::InAccessor;
            }
            cur = node.parent();
        }
        InitializerName::Outer
    }

    /// The signature of a function whose parameters `params` may be named or omitted by its
    /// callers as `extras` says; `None` when the language has neither (Java).
    fn signature(&self, params: &[&str], extras: &[ParamExtra]) -> Option<Signature> {
        if params.is_empty() || extras.len() != params.len() {
            return None;
        }
        let default = |value: Node| {
            // A default that reads another parameter depends on the call.
            if S::is_name(value) && params.contains(&self.text(value)) {
                return Origin::Unknown;
            }
            let origin = self.origin_of(value);
            if origin.is_constant_value() {
                origin
            } else {
                Origin::Unknown
            }
        };
        Some(Signature {
            names: params.iter().map(ToString::to_string).collect(),
            defaults: extras
                .iter()
                .map(|e| e.default_value.map(default))
                .collect(),
            vararg: extras.iter().position(|e| e.vararg),
        })
    }

    /// The name each argument of `call` is passed under, empty when none has one, and whether
    /// the last is a trailing lambda.
    pub(super) fn argument_labels(&self, call: Node) -> (Vec<Option<String>>, bool) {
        let (names, trailing) = S::argument_labels(call, self.core.code);
        let names = names.into_iter().map(|n| n.map(str::to_string));
        (names.collect(), trailing)
    }

    /// The origin of a [`Value::Text`]: each entry path with the enums it may name here.
    fn text_origin(&self, parts: &[TextPart]) -> Origin {
        let wildcards: Vec<String> = self.java.wildcards.iter().cloned().collect();
        let package = self.java.project.package_name();
        let qualified = |name: &str| match package {
            Some(p) => format!("{p}.{name}"),
            None => name.to_string(),
        };
        let parts = parts
            .iter()
            .map(|part| match part {
                TextPart::Literal(s) => TextOrigin::Literal(s.clone()),
                TextPart::Entry { path, to_string } => {
                    let (owner, field) = path.rsplit_once('.').unwrap_or(("", path));
                    // A nested enum of an enclosing type, innermost first, then the enum as
                    // written (imported or fully qualified), then in the file's package.
                    let stack = &self.java.type_stack;
                    let mut owners: Vec<String> = (1..=stack.len())
                        .rev()
                        .map(|i| qualified(&format!("{}.{owner}", stack[..i].join("."))))
                        .collect();
                    owners.push(owner.to_string());
                    owners.push(qualified(owner));
                    owners.dedup();
                    TextOrigin::Entry {
                        owners,
                        field: field.into(),
                        wildcards: wildcards.clone(),
                        to_string: *to_string,
                    }
                }
            })
            .collect();
        Origin::Text(parts)
    }

    /// Record a call for value tracking: keyed calls keep their argument origins,
    /// calls on unknown receivers only their name, as a possible unknown caller.
    pub(in crate::lang) fn record_value_call(
        &mut self,
        n: Node,
        target: Option<Node>,
        method: &str,
        args: &[Node],
    ) {
        if (args.is_empty() && !S::OPTIONAL_ARGUMENTS)
            || target.is_some_and(|t| matches!(self.value(t), Value::Path(p) if is_jdk_class(&p)))
        {
            return;
        }
        let callee = self.callee(target, method, args.len());
        let mut origins: Vec<Origin> = match callee {
            Callee::Keyed(_) => args.iter().map(|a| self.origin_of(*a)).collect(),
            Callee::Unkeyed { .. } | Callee::Constructors(_) => Vec::new(),
        };
        // A missing argument reads as unknown: keep no vector when every one is.
        if origins.iter().all(|o| *o == Origin::Unknown) {
            origins = Vec::new();
        }
        let (names, trailing_lambda) = self.argument_labels(n);
        let pos = n.start_position();
        self.java.project.values.calls.push(CallFact {
            callee,
            args: origins,
            names,
            trailing_lambda,
            line: pos.row + 1,
            offset: pos.column,
        });
    }

    /// `new C(args)`, `this(args)` or `super(args)`: a call of a constructor of `class`.
    fn record_constructor_call(&mut self, n: Node, class: String, args: &[Node]) {
        if args.is_empty() && !S::OPTIONAL_ARGUMENTS {
            return;
        }
        let mut origins: Vec<Origin> = args.iter().map(|a| self.origin_of(*a)).collect();
        if origins.iter().all(|o| *o == Origin::Unknown) {
            origins = Vec::new();
        }
        let (names, trailing_lambda) = self.argument_labels(n);
        let pos = n.start_position();
        self.java.project.values.calls.push(CallFact {
            callee: Callee::Keyed((class, CONSTRUCTOR.into(), args.len())),
            args: origins,
            names,
            trailing_lambda,
            line: pos.row + 1,
            offset: pos.column,
        });
    }

    /// The qualified class a type node names, without type arguments.
    fn class_of_type(&self, ty: Node) -> String {
        self.java.project.qualify(&class_name(self.text(ty)))
    }

    /// `new C(args)`, recorded as a call of `C`'s constructor, with `type_node` the `C` of the
    /// call site.
    pub(in crate::lang) fn record_object_creation(
        &mut self,
        n: Node,
        type_node: Option<Node>,
        args: &[Node],
    ) {
        if let Some(ty) = type_node {
            let class = self.class_of_type(ty);
            self.record_constructor_call(n, class, args);
        }
    }

    /// `this(args)` or `super(args)` in a constructor.
    pub(in crate::lang) fn record_explicit_constructor_call(&mut self, n: Node) {
        let Some(scope) = self.java.scopes.classes.last().filter(|c| c.named_class) else {
            return;
        };
        let class = match S::explicit_constructor_call(n) {
            Some(Delegation::This) => scope.key.clone(),
            Some(Delegation::Super) => {
                let superclass = enclosing_class::<S>(n)
                    .and_then(S::class_decl)
                    .and_then(|c| c.superclass);
                match superclass {
                    Some(ty) => self.class_of_type(ty),
                    None => return,
                }
            }
            None => return,
        };
        let args = S::arguments(n);
        self.record_constructor_call(n, class, &args);
    }

    /// `Foo::make` or `this::make`: a caller with unknown arguments for any `make`. `Foo::new`
    /// (Kotlin `::Foo`) is one for the constructors of `Foo`.
    pub(in crate::lang) fn record_method_reference(&mut self, n: Node) {
        if let Some(class) = S::constructor_reference(n, self.core.code) {
            let class = self.java.project.qualify(&class_name(class));
            let pos = n.start_position();
            self.java.project.values.calls.push(CallFact {
                callee: Callee::Constructors(class),
                args: Vec::new(),
                names: Vec::new(),
                trailing_lambda: false,
                line: pos.row + 1,
                offset: pos.column,
            });
        }
        let Some(name) = S::method_reference_name(n) else {
            return;
        };
        let pos = n.start_position();
        self.java.project.values.calls.push(CallFact {
            callee: Callee::Unkeyed {
                name: self.text(name).into(),
                arity: None,
            },
            args: Vec::new(),
            names: Vec::new(),
            trailing_lambda: false,
            line: pos.row + 1,
            offset: pos.column,
        });
    }

    /// Track the unresolved asset just emitted for `arg` when the argument is a
    /// parameter, field or method result that the project scan may resolve.
    pub(in crate::lang) fn record_value_sink(
        &mut self,
        arg: Node,
        class: &str,
        method: &str,
        provider: Option<String>,
    ) {
        let origin = self.origin_of(arg);
        if !origin.is_tracked() {
            return;
        }
        let Some(finding) = self.core.findings.last() else {
            return;
        };
        let sink = self.java.project.values.sinks.len();
        self.java.project.values.sinks.push(SinkFact {
            origin,
            class: class.into(),
            method: method.into(),
            provider,
            loc: finding.location.clone(),
            operations: Vec::new(),
        });
        self.java
            .scopes
            .tracked
            .insert(self.core.findings.len() - 1, sink);
    }

    /// A sink at `arg` for a factory that reports no unresolved asset (`KeyStore`), when the
    /// argument is a string of enum entry names that the project scan may resolve.
    pub(in crate::lang) fn record_text_sink(
        &mut self,
        arg: Node,
        class: &str,
        method: &str,
        provider: Option<String>,
    ) {
        let origin = self.origin_of(arg);
        if !matches!(origin, Origin::Text(_)) {
            return;
        }
        let pos = arg.start_position();
        let loc = FileLocation {
            symbol: Some(format!("{class}.{method}")),
            confidence: Confidence::Resolved,
            path: self.core.path.into(),
            line: pos.row + 1,
            offset: pos.column,
            snippet: Some(self.text(arg).into()),
        };
        self.java.project.values.sinks.push(SinkFact {
            origin,
            class: class.into(),
            method: method.into(),
            provider,
            loc,
            operations: Vec::new(),
        });
    }

    /// An operation (`cipher.init`, `md.digest`) on a tracked unresolved sink.
    pub(in crate::lang) fn track_operation(&mut self, origin: usize) {
        let Some(&sink) = self.java.scopes.tracked.get(&origin) else {
            return;
        };
        let Some(op) = self.core.findings.last() else {
            return;
        };
        let function = op
            .properties
            .as_ref()
            .and_then(|p| p.algorithm_properties.as_ref())
            .and_then(|a| a.crypto_functions.first().cloned())
            .unwrap_or_default();
        self.java.project.values.sinks[sink]
            .operations
            .push((op.location.clone(), function));
        self.java
            .scopes
            .tracked
            .insert(self.core.findings.len() - 1, sink);
    }

    /// Field declarations and single local bindings, from a declarator whose parent node is
    /// `parent`.
    pub(in crate::lang) fn track_java_declarator(&mut self, n: Node, parent: Option<Node>) {
        let (Some(variable), Some(parent)) = (S::variable_decl(n), parent) else {
            return;
        };
        let Some(name) = variable.name else {
            return;
        };
        let name = self.text(name);
        let rhs = variable.value;
        match S::variable_scope(n, parent) {
            VariableScope::Field(decl) => {
                let Some(class) = self.java.scopes.classes.last().filter(|c| c.named_class) else {
                    return;
                };
                if S::declaring_class(decl).is_none() {
                    return;
                }
                let modifiers = S::modifiers(decl, self.core.code);
                let fact = FieldDecl {
                    class: class.key.clone(),
                    field: name.into(),
                    final_: modifiers.final_,
                    final_or_private: modifiers.final_ || modifiers.private,
                    init: rhs.map(|r| self.origin_of(r)),
                };
                self.java.project.values.fields.push(fact);
            }
            VariableScope::Local => {
                let Some(rhs) = rhs else {
                    return;
                };
                let origin = self.origin_of(rhs);
                let Some(scope) = self.java.scopes.methods.last_mut() else {
                    return;
                };
                if origin.is_tracked()
                    && scope.declared.get(name) == Some(&1)
                    && !scope.assigned.contains(name)
                {
                    scope.locals.insert(name, origin);
                }
            }
            VariableScope::Other => {}
        }
    }

    /// A write to a field of the current class: `this.f = v`, `f = v`, `f += v`, `f++`.
    pub(in crate::lang) fn track_field_write(
        &mut self,
        left: Node,
        rhs: Option<Node>,
        plain: bool,
    ) {
        let Some((class, field)) = self.field_of(left) else {
            return;
        };
        let origin = match rhs {
            Some(r) if plain => self.origin_of(r),
            _ => Origin::Unknown,
        };
        let ctor = self
            .java
            .scopes
            .methods
            .last()
            .filter(|m| enclosing_function::<S>(left).is_some_and(|f| f.id() == m.node))
            .and_then(|m| m.ctor);
        self.java.project.values.field_writes.push(FieldWrite {
            class,
            field,
            ctor,
            origin,
        });
    }

    /// A `return` of the method being visited (not of a nested lambda).
    pub(in crate::lang) fn track_java_return(&mut self, n: Node) {
        let Some(scope) = self.java.scopes.methods.last() else {
            return;
        };
        if enclosing_function::<S>(n).is_none_or(|f| f.id() != scope.node) {
            return;
        }
        let origin = S::return_value(n)
            .map(|e| self.origin_of(e))
            .unwrap_or(Origin::Unknown);
        if let Some(scope) = self.java.scopes.methods.last_mut() {
            scope.returns.push(origin);
        }
    }

    pub(in crate::lang) fn finish_java_values(&mut self) {
        self.java.project.values.path = self.core.path.into();
        self.java.project.values.package = self.java.project.package_name().unwrap_or("").into();
    }
}

/// The values of one origin, each with the call sites that supply it (none when the
/// value is fixed at the sink: a field initialiser or a constant return).
#[derive(Debug, Clone, Default)]
struct Resolution {
    values: BTreeMap<String, BTreeSet<Site>>,
    /// Some caller's value is unknown, or a public method may have external callers.
    unresolved: bool,
}

impl Resolution {
    fn unresolved() -> Self {
        Self {
            values: BTreeMap::new(),
            unresolved: true,
        }
    }

    fn of<'v>(values: impl IntoIterator<Item = &'v str>, site: Option<&Site>) -> Self {
        Self {
            values: values
                .into_iter()
                .map(|v| (v.to_string(), site.into_iter().cloned().collect()))
                .collect(),
            unresolved: false,
        }
    }

    fn merge(&mut self, other: Resolution) {
        for (value, sites) in other.values {
            self.values.entry(value).or_default().extend(sites);
        }
        self.unresolved |= other.unresolved;
    }
}

/// A fact by position: the index of its file, then its index in that file's list.
type FactRef = (usize, usize);

/// Methods, parameters and fields that some sink's value may depend on: parameters by
/// method key and index, the methods whose declaration `eval` reads (for a parameter or a
/// constant return), and fields.
#[derive(Debug, Default)]
struct Needed {
    params: HashSet<(MethodKey, usize)>,
    keys: HashSet<MethodKey>,
    fields: HashSet<(String, String)>,
}

/// Parameters and fields first found in the current round, followed in the next.
#[derive(Debug, Default)]
struct Frontier {
    params: Vec<(MethodKey, usize)>,
    fields: Vec<(String, String)>,
}

impl Needed {
    /// Add what `origin` reads, putting each parameter and field not seen before on `next`.
    fn add(&mut self, origin: &Origin, next: &mut Frontier) {
        match origin {
            Origin::Param { method, index } => {
                let param = (method.clone(), *index);
                if !self.params.contains(&param) {
                    self.params.insert(param.clone());
                    next.params.push(param);
                }
                self.keys.insert(method.clone());
            }
            Origin::Return(method) => {
                self.keys.insert(method.clone());
            }
            Origin::Field { class, field } => {
                let key = (class.clone(), field.clone());
                if !self.fields.contains(&key) {
                    self.fields.insert(key.clone());
                    next.fields.push(key);
                }
            }
            Origin::Either(origins) => origins.iter().for_each(|o| self.add(o, next)),
            Origin::Literals(_) | Origin::Constant { .. } | Origin::Text(_) | Origin::Unknown => {}
        }
    }
}

/// A filter that rules out most keys without reading their strings: one bit for each pair
/// of lengths (a method key's arity and name length, a field's class and field name lengths,
/// a name's length and 0) of the wanted keys. Different pairs may share a bit.
#[derive(Debug, Default, Clone, Copy)]
struct Shapes(u64);

impl Shapes {
    fn bit(a: usize, b: usize) -> u64 {
        1 << (a.wrapping_mul(31).wrapping_add(b) % 64)
    }

    fn insert(&mut self, a: usize, b: usize) {
        self.0 |= Self::bit(a, b);
    }

    fn may_contain(self, a: usize, b: usize) -> bool {
        self.0 & Self::bit(a, b) != 0
    }
}

/// What some sink can reach: a parameter takes the argument at its index from every call of
/// its method's key, and a field its initialiser and writes (the hops of
/// `single_assignment`). Each parameter hop may pass through one field; the cap bounds the
/// hops.
fn reachable(files: &[ValueFacts], sinks: &[SinkFact]) -> Needed {
    let mut needed = Needed::default();
    let mut next = Frontier::default();
    sinks.iter().for_each(|s| needed.add(&s.origin, &mut next));
    for _ in 0..2 * (MAX_CALL_DEPTH + 1) {
        if next.params.is_empty() && next.fields.is_empty() {
            break;
        }
        let round = std::mem::take(&mut next);
        let mut params: HashMap<&MethodKey, Vec<usize>> = HashMap::new();
        let mut param_shapes = Shapes::default();
        for (key, index) in &round.params {
            params.entry(key).or_default().push(*index);
            param_shapes.insert(key.2, key.1.len());
        }
        let mut fields: HashSet<(&str, &str)> = HashSet::new();
        let mut field_shapes = Shapes::default();
        for (class, field) in &round.fields {
            fields.insert((class, field));
            field_shapes.insert(class.len(), field.len());
        }
        let is_field = |class: &str, field: &str| {
            field_shapes.may_contain(class.len(), field.len()) && fields.contains(&(class, field))
        };
        for file in files {
            let calls = if params.is_empty() {
                &[][..]
            } else {
                &file.calls
            };
            for call in calls {
                if let Callee::Keyed(key) = &call.callee
                    && param_shapes.may_contain(key.2, key.1.len())
                    && let Some(indexes) = params.get(key)
                {
                    for arg in indexes.iter().filter_map(|i| call.args.get(*i)) {
                        needed.add(arg, &mut next);
                    }
                }
            }
            if fields.is_empty() {
                continue;
            }
            for d in &file.fields {
                if let Some(init) = &d.init
                    && is_field(&d.class, &d.field)
                {
                    needed.add(init, &mut next);
                }
            }
            for w in &file.field_writes {
                if is_field(&w.class, &w.field) {
                    needed.add(&w.origin, &mut next);
                }
            }
        }
    }
    needed
}

#[derive(Debug)]
struct Caller {
    site: Site,
    args: Vec<Origin>,
}

#[derive(Debug)]
struct Declared {
    public: bool,
    private: bool,
    returns: Vec<Origin>,
    signature: Option<Signature>,
    path: Rc<str>,
    package: Rc<str>,
}

/// Project-wide index over every file's value facts, built once per scan.
///
/// Invariant: `eval` reads only what [`reachable`] found for the sinks within
/// its cap. A parameter (key, index) reads `methods[key]`, `callers[key]` (the argument at
/// index) and, as a yes/no, `unkeyed[key.1]`; a constant return reads `methods[key]`; a
/// field reads its single assignment, whose only hop is a constructor parameter (from an
/// initialiser or a constructor write), so one parameter hop of `eval` takes at most two
/// rounds: the argument, then the field it names. For those keys and fields the index
/// holds what a scan of every call by method name would: every declaration of the key,
/// the calls of exactly that key in file and call order (sorted by site, stably), and
/// under the name the calls on unknown receivers, the method references and the method
/// calls of keys no file declares. Debug builds assert the first half in `eval`.
#[derive(Debug)]
struct ValueIndex<'a> {
    constants: &'a HashMap<(String, String), Option<String>>,
    entries: &'a EnumEntries,
    /// None when the key is declared more than once (overloads or duplicate classes).
    methods: HashMap<MethodKey, Option<Declared>>,
    callers: HashMap<MethodKey, Vec<Caller>>,
    /// Calls on unknown receivers and method references, by name: (arity, path, package).
    unkeyed: HashMap<String, Vec<UnknownCaller>>,
    fields: HashMap<(String, String), Origin>,
    memo: HashMap<(MethodKey, usize, usize), Resolution>,
    /// What reachability found, to check the invariant.
    #[cfg(debug_assertions)]
    needed: Needed,
}

/// The declarations and writes of one field.
#[derive(Debug, Default)]
struct FieldFacts<'f> {
    decls: Vec<&'f FieldDecl>,
    writes: Vec<&'f FieldWrite>,
}

/// What [`ValueIndex::build`] takes out of the facts, by position.
#[derive(Debug, Default)]
struct Selection {
    /// Declarations of the needed method keys.
    methods: Vec<FactRef>,
    /// Calls of each needed parameter's key that some file declares, in file and call order.
    callers: Vec<(MethodKey, Vec<FactRef>)>,
    /// Possible callers on unknown receivers, by name: (name, arity, file).
    unkeyed: Vec<(String, Option<usize>, usize)>,
    fields: HashMap<(String, String), Origin>,
}

impl Selection {
    /// Select from `files`, in one pass, what `eval` reads for `needed`.
    fn new(files: &[ValueFacts], needed: &Needed) -> Self {
        let mut key_shapes = Shapes::default();
        needed
            .keys
            .iter()
            .for_each(|k| key_shapes.insert(k.2, k.1.len()));
        let mut param_keys: HashMap<&MethodKey, Vec<FactRef>> = HashMap::new();
        let mut param_shapes = Shapes::default();
        let mut names: HashSet<&str> = HashSet::new();
        let mut name_shapes = Shapes::default();
        for (key, _) in &needed.params {
            param_keys.entry(key).or_default();
            param_shapes.insert(key.2, key.1.len());
            names.insert(&key.1);
            name_shapes.insert(key.1.len(), 0);
        }
        let is_name = |name: &str| name_shapes.may_contain(name.len(), 0) && names.contains(name);
        let mut fields: HashMap<(&str, &str), FieldFacts> = needed
            .fields
            .iter()
            .map(|(c, f)| ((c.as_str(), f.as_str()), FieldFacts::default()))
            .collect();
        let mut field_shapes = Shapes::default();
        let mut ctors: HashMap<&str, Vec<&CtorFact>> = HashMap::new();
        let mut class_shapes = Shapes::default();
        for (class, field) in &needed.fields {
            field_shapes.insert(class.len(), field.len());
            ctors.entry(class).or_default();
            class_shapes.insert(class.len(), 0);
        }
        let mut out = Self::default();
        // Keys named like a needed parameter's method that some file declares.
        let mut declared: HashSet<&MethodKey> = HashSet::new();
        // Other calls under those names: unknown callers unless their key is declared.
        let mut others: Vec<(&MethodKey, usize)> = Vec::new();
        for (f, file) in files.iter().enumerate() {
            for (i, m) in file.methods.iter().enumerate() {
                if key_shapes.may_contain(m.key.2, m.key.1.len()) && needed.keys.contains(&m.key) {
                    out.methods.push((f, i));
                }
                if is_name(&m.key.1) {
                    declared.insert(&m.key);
                }
            }
            for (c, call) in file.calls.iter().enumerate() {
                match &call.callee {
                    Callee::Keyed(key) if is_name(&key.1) => {
                        if param_shapes.may_contain(key.2, key.1.len())
                            && let Some(refs) = param_keys.get_mut(key)
                        {
                            refs.push((f, c));
                        } else if key.1 != CONSTRUCTOR {
                            others.push((key, f));
                        }
                    }
                    Callee::Unkeyed { name, arity } if is_name(name) => {
                        out.unkeyed.push((name.clone(), *arity, f));
                    }
                    _ => {}
                }
            }
            for d in &file.fields {
                if field_shapes.may_contain(d.class.len(), d.field.len())
                    && let Some(facts) = fields.get_mut(&(d.class.as_str(), d.field.as_str()))
                {
                    facts.decls.push(d);
                }
            }
            for w in &file.field_writes {
                if field_shapes.may_contain(w.class.len(), w.field.len())
                    && let Some(facts) = fields.get_mut(&(w.class.as_str(), w.field.as_str()))
                {
                    facts.writes.push(w);
                }
            }
            for c in &file.ctors {
                if class_shapes.may_contain(c.class.len(), 0)
                    && let Some(list) = ctors.get_mut(c.class.as_str())
                {
                    list.push(c);
                }
            }
        }
        // A method call of a key that no file declares counts as a call on an unknown
        // receiver; a constructor call names its class directly, so an undeclared one
        // (`new ArrayList<>(n)`) is not an unknown caller of other constructors.
        let param_keys: BTreeMap<&MethodKey, Vec<FactRef>> = param_keys.into_iter().collect();
        for (key, refs) in param_keys {
            if declared.contains(key) {
                out.callers.push((key.clone(), refs));
            } else if key.1 != CONSTRUCTOR {
                others.extend(refs.into_iter().map(|(f, _)| (key, f)));
            }
        }
        for (key, f) in others {
            if !declared.contains(key) {
                out.unkeyed.push((key.1.clone(), Some(key.2), f));
            }
        }
        for ((class, field), facts) in fields {
            let class_ctors = ctors.get(class).map(Vec::as_slice);
            if let Some(origin) = single_assignment(&facts.decls, &facts.writes, class_ctors) {
                out.fields
                    .insert((class.to_string(), field.to_string()), origin);
            }
        }
        out
    }
}

impl<'a> ValueIndex<'a> {
    /// Merge the per-file facts that some sink can reach; returns the index and the
    /// sinks to resolve. Only the methods, calls and fields that `eval` can read for the
    /// sinks (see the invariant on [`ValueIndex`]) are taken from the facts; the rest is
    /// freed in the background.
    fn build(
        mut files: Vec<ValueFacts>,
        constants: &'a HashMap<(String, String), Option<String>>,
        entries: &'a EnumEntries,
    ) -> (Self, Vec<SinkFact>) {
        let mut sinks = Vec::new();
        for file in &mut files {
            sinks.append(&mut file.sinks);
        }
        if !sinks.is_empty() {
            bind_calls(&mut files);
        }
        let needed = reachable(&files, &sinks);
        let selection = Selection::new(&files, &needed);
        // Only debug builds keep what was reached, to check the invariant in `eval`.
        #[cfg(not(debug_assertions))]
        drop(needed);
        let paths: Vec<Rc<str>> = files.iter().map(|f| Rc::from(f.path.as_str())).collect();
        let packages: Vec<Rc<str>> = files.iter().map(|f| Rc::from(f.package.as_str())).collect();
        let mut methods: HashMap<MethodKey, Option<Declared>> = HashMap::new();
        for (f, i) in selection.methods {
            let m = &mut files[f].methods[i];
            let declared = Declared {
                public: m.public,
                private: m.private,
                returns: std::mem::take(&mut m.returns),
                signature: m.signature.take(),
                path: paths[f].clone(),
                package: packages[f].clone(),
            };
            methods
                .entry(m.key.clone())
                .and_modify(|v| *v = None)
                .or_insert(Some(declared));
        }
        let mut callers: HashMap<MethodKey, Vec<Caller>> = HashMap::new();
        for (key, refs) in selection.callers {
            let mut list: Vec<Caller> = refs
                .into_iter()
                .map(|(f, c)| {
                    let call = &mut files[f].calls[c];
                    Caller {
                        site: (paths[f].clone(), call.line, call.offset),
                        args: std::mem::take(&mut call.args),
                    }
                })
                .collect();
            list.sort_by(|a, b| a.site.cmp(&b.site));
            callers.insert(key, list);
        }
        let mut unkeyed: HashMap<String, Vec<UnknownCaller>> = HashMap::new();
        for (name, arity, f) in selection.unkeyed {
            unkeyed
                .entry(name)
                .or_default()
                .push((arity, paths[f].clone(), packages[f].clone()));
        }
        drop_in_background(files);
        (
            Self {
                constants,
                entries,
                methods,
                callers,
                unkeyed,
                fields: selection.fields,
                memo: HashMap::new(),
                #[cfg(debug_assertions)]
                needed,
            },
            sinks,
        )
    }

    fn eval(&mut self, origin: &Origin, depth: usize, site: Option<&Site>) -> Resolution {
        match origin {
            Origin::Literals(items) => Resolution::of(items.iter().map(String::as_str), site),
            Origin::Constant {
                owner,
                field,
                wildcards,
            } => match resolve_constant_value(self.constants, owner, field, wildcards) {
                Some(v) => Resolution::of([v], site),
                None => Resolution::unresolved(),
            },
            Origin::Field { class, field } => {
                #[cfg(debug_assertions)]
                debug_assert!(
                    self.needed.fields.contains(&(class.clone(), field.clone())),
                    "eval reads the unreached field {class}.{field}"
                );
                match self.fields.get(&(class.clone(), field.clone())).cloned() {
                    Some(value) => self.eval(&value, depth, site),
                    None => Resolution::unresolved(),
                }
            }
            Origin::Return(key) => self.eval_return(key, depth, site),
            Origin::Param { method, index } => self.eval_param(method, *index, depth),
            Origin::Either(origins) => {
                let mut out = Resolution::default();
                for o in origins {
                    out.merge(self.eval(o, depth, site));
                }
                out
            }
            Origin::Text(parts) => match self.text(parts) {
                Some(v) => Resolution::of([v.as_str()], site),
                None => Resolution::unresolved(),
            },
            Origin::Unknown => Resolution::unresolved(),
        }
    }

    /// The string `parts` spell, when every entry is one of the project's enum entries (and,
    /// read through `toString`, of an enum that does not override it).
    fn text(&self, parts: &[TextOrigin]) -> Option<String> {
        let mut out = String::new();
        for part in parts {
            match part {
                TextOrigin::Literal(s) => out.push_str(s),
                TextOrigin::Entry {
                    owners,
                    field,
                    wildcards,
                    to_string,
                } => {
                    let overrides = self.entry(owners, field, wildcards)?;
                    if *to_string && overrides {
                        return None;
                    }
                    out.push_str(field);
                }
            }
        }
        Some(out)
    }

    /// Whether the entry `field` of the first of `owners` the project declares, else of the
    /// one `{wildcard}.{short owner}` enum, overrides `toString`; `None` when there is none.
    fn entry(&self, owners: &[String], field: &str, wildcards: &[String]) -> Option<bool> {
        let get = |owner: &str| self.entries.get(&(owner.to_string(), field.to_string()));
        if let Some(found) = owners.iter().find_map(|o| get(o)) {
            return Some(*found);
        }
        let owner = owners.last()?;
        let short = owner.rsplit('.').next().unwrap_or(owner);
        let mut found = wildcards
            .iter()
            .filter_map(|wc| get(&format!("{wc}.{short}")));
        let first = *found.next()?;
        found.next().is_none().then_some(first)
    }

    /// A method whose every `return` is a literal or a resolvable constant.
    fn eval_return(&mut self, key: &MethodKey, depth: usize, site: Option<&Site>) -> Resolution {
        #[cfg(debug_assertions)]
        debug_assert!(
            self.needed.keys.contains(key),
            "eval reads the unreached method {key:?}"
        );
        let returns = match self.methods.get(key) {
            Some(Some(m))
                if !m.returns.is_empty() && m.returns.iter().all(Origin::is_constant_value) =>
            {
                m.returns.clone()
            }
            _ => return Resolution::unresolved(),
        };
        let mut out = Resolution::default();
        for origin in &returns {
            out.merge(self.eval(origin, depth, site));
        }
        out
    }

    /// The values a method's parameter receives from every project caller. A public or
    /// protected method may also have callers outside the project, so it stays unresolved.
    fn eval_param(&mut self, key: &MethodKey, index: usize, depth: usize) -> Resolution {
        if depth > MAX_CALL_DEPTH {
            return Resolution::unresolved();
        }
        let memo_key = (key.clone(), index, depth);
        if let Some(done) = self.memo.get(&memo_key) {
            return done.clone();
        }
        let result = self.eval_param_uncached(key, index, depth);
        self.memo.insert(memo_key, result.clone());
        result
    }

    fn eval_param_uncached(&mut self, key: &MethodKey, index: usize, depth: usize) -> Resolution {
        #[cfg(debug_assertions)]
        debug_assert!(
            self.needed.params.contains(&(key.clone(), index)),
            "eval reads the unreached parameter {index} of {key:?}"
        );
        let (path, package, private, public) = match self.methods.get(key) {
            Some(Some(m)) => (m.path.clone(), m.package.clone(), m.private, m.public),
            _ => return Resolution::unresolved(),
        };
        let mut out = Resolution {
            values: BTreeMap::new(),
            unresolved: public || self.has_unknown_caller(key, private, &path, &package),
        };
        let callers: Vec<(Site, Origin)> = match self.callers.get(key) {
            Some(list) if !list.is_empty() => list
                .iter()
                .map(|c| {
                    (
                        c.site.clone(),
                        c.args.get(index).cloned().unwrap_or(Origin::Unknown),
                    )
                })
                .collect(),
            _ => return Resolution::unresolved(),
        };
        for (site, arg) in callers {
            let r = self.eval(&arg, depth + 1, Some(&site));
            out.merge(r);
        }
        out
    }

    /// A call that may reach `key` but whose receiver is unknown: same file for a
    /// private method, same package for a package-private one.
    fn has_unknown_caller(
        &self,
        key: &MethodKey,
        private: bool,
        path: &Rc<str>,
        package: &Rc<str>,
    ) -> bool {
        let signature = match self.methods.get(key) {
            Some(Some(m)) => m.signature.as_ref(),
            _ => None,
        };
        let accepts = |a: usize| signature.map_or(a == key.2, |s| s.accepts(a));
        self.unkeyed.get(&key.1).is_some_and(|list| {
            list.iter().any(|(arity, p, pkg)| {
                arity.is_none_or(accepts) && if private { p == path } else { pkg == package }
            })
        })
    }
}

/// The value of a field assigned exactly once: in its declaration, or with the same
/// literal or constant in every constructor that does not delegate to `this(...)`. A
/// final field assigned a constructor parameter in each such constructor takes the
/// values of those parameters.
fn single_assignment(
    decls: &[&FieldDecl],
    writes: &[&FieldWrite],
    ctors: Option<&[&CtorFact]>,
) -> Option<Origin> {
    let [decl] = decls else {
        return None;
    };
    if !decl.final_or_private {
        return None;
    }
    if writes.iter().any(|w| w.ctor.is_none()) {
        return None;
    }
    let origin = match &decl.init {
        Some(init) if writes.is_empty() => init.clone(),
        Some(_) => return None,
        None => {
            let mut values: Vec<Origin> = Vec::new();
            for ctor in ctors?.iter().filter(|c| !c.delegating) {
                let mut in_ctor = writes.iter().filter(|w| w.ctor == Some(ctor.id));
                let value = in_ctor.next()?.origin.clone();
                if !in_ctor.all(|w| w.origin == value) {
                    return None;
                }
                if !values.contains(&value) {
                    values.push(value);
                }
            }
            match values.as_slice() {
                [] => return None,
                [value] => value.clone(),
                _ if decl.final_ && values.iter().all(Origin::is_constructor_param) => {
                    return Some(Origin::Either(values));
                }
                _ => return None,
            }
        }
    };
    let fits = origin.is_constant_value() || (decl.final_ && origin.is_constructor_param());
    fits.then_some(origin)
}

/// Whether a resolved algorithm's primitive fits the factory it reaches: `"AES"`
/// reaching `MessageDigest.getInstance` is not a digest. Unknown primitives fit.
fn fits_factory(class: &str, finding: &Finding) -> bool {
    let primitive = finding
        .properties
        .as_ref()
        .and_then(|p| p.algorithm_properties.as_ref())
        .and_then(|a| a.primitive.as_deref());
    let Some(primitive) = primitive.filter(|p| !matches!(*p, "unknown" | "other")) else {
        return true;
    };
    let allowed: &[&str] = match class {
        "MessageDigest" => &["hash", "xof"],
        "Mac" => &["mac"],
        "Signature" => &["signature"],
        "KeyAgreement" => &["key-agree", "kem"],
        "Cipher" => &[
            "block-cipher",
            "stream-cipher",
            "ae",
            "pke",
            "key-wrap",
            "kem",
        ],
        "KeyGenerator" => &[
            "block-cipher",
            "stream-cipher",
            "ae",
            "mac",
            "key-wrap",
            "kdf",
        ],
        "KeyPairGenerator" | "KeyFactory" => &["pke", "signature", "key-agree", "kem"],
        "SecretKeyFactory" => &["kdf", "block-cipher", "stream-cipher", "ae", "mac"],
        _ => return true,
    };
    allowed.contains(&primitive)
}

/// Whether the string `raw` built from enum entry names names an asset the scanner knows at
/// the factory `class`: an algorithm of a known primitive, a standard keystore type, a TLS or
/// SSL protocol, or a `SecureRandom` algorithm. An application's name for some other choice
/// (`DEFAULT`, or `SHA_256` that no normaliser reads) names none.
fn names_known_asset(class: &str, raw: &str, finding: &Finding) -> bool {
    let Some(props) = finding.properties.as_ref() else {
        return false;
    };
    match class {
        "KeyStore" => crate::catalog::is_keystore_type(raw),
        "SecureRandom" => crate::catalog::is_secure_random_algorithm(raw),
        _ if props.asset_type == "protocol" => {
            let upper = raw.to_ascii_uppercase();
            let version = upper
                .strip_prefix("DTLS")
                .or_else(|| upper.strip_prefix("TLS"))
                .or_else(|| upper.strip_prefix("SSL"));
            version.is_some_and(|v| {
                v.trim_start_matches('V')
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '.')
            })
        }
        _ => props
            .algorithm_properties
            .as_ref()
            .and_then(|a| a.primitive.as_deref())
            .is_some_and(|p| p != "unknown"),
    }
}

fn site_ref(site: &Site) -> String {
    format!("{}:{}", site.0, site.1)
}

/// "called from `<path>:<line>`" at the sink, naming the first supplying call site.
fn caller_context(sites: &BTreeSet<Site>) -> Option<String> {
    let first = sites.first()?;
    Some(match sites.len() {
        1 => format!("called from {}", site_ref(first)),
        n => format!("called from {} and {} more", site_ref(first), n - 1),
    })
}

/// The finding at a supplying call site, naming the sink it reaches.
fn caller_finding(finding: &Finding, site: &Site, sink: &FileLocation) -> Finding {
    let mut at_caller = finding.clone();
    at_caller.location = FileLocation {
        symbol: sink.symbol.clone(),
        confidence: Confidence::Proximity,
        path: site.0.to_string(),
        line: site.1,
        offset: site.2,
        snippet: Some(format!("reaches {}:{}", sink.path, sink.line)),
    };
    at_caller
}

/// Build the project value index once and resolve every tracked sink.
///
/// Each distinct value is emitted at every call site that supplies it. The sink
/// itself gets the value too when every caller resolves, or when the value reaches it
/// through a field or a constant return. Returns the sites whose unresolved asset must
/// stay beside a resolved finding.
pub(in crate::lang) fn resolve_values(
    facts: Vec<ValueFacts>,
    constants: &HashMap<(String, String), Option<String>>,
    entries: &EnumEntries,
    findings: &mut Vec<Finding>,
) -> KeepSites {
    let (mut index, sinks) = ValueIndex::build(facts, constants, entries);
    let index = &mut index;
    let mut keep = KeepSites::new();
    // Caller lines already reporting the asset (the static wrapper rule) get no second
    // occurrence.
    let mut reported: HashSet<(String, usize, String)> = findings
        .iter()
        .map(|f| (f.location.path.clone(), f.location.line, f.name.clone()))
        .collect();
    for sink in sinks {
        let mut resolution = index.eval(&sink.origin, 1, None);
        if resolution.values.is_empty() || resolution.values.len() > MAX_VALUES {
            continue;
        }
        let mut resolved = Vec::new();
        for (raw, sites) in &resolution.values {
            match factory_finding(
                raw,
                &sink.class,
                &sink.method,
                sink.provider.clone(),
                sink.loc.clone(),
            ) {
                Some(finding)
                    if fits_factory(&sink.class, &finding)
                        && (!matches!(sink.origin, Origin::Text(_))
                            || names_known_asset(&sink.class, raw, &finding)) =>
                {
                    resolved.push((finding, sites));
                }
                _ => resolution.unresolved = true,
            }
        }
        let at_sink = !resolution.unresolved || !matches!(sink.origin, Origin::Param { .. });
        // A string of enum entry names is as certain as a constant, and keeps its snippet.
        let text = matches!(sink.origin, Origin::Text(_));
        let confidence = if text {
            Confidence::Resolved
        } else {
            Confidence::Proximity
        };
        for (mut finding, sites) in resolved {
            finding.location.confidence = confidence;
            for site in sites {
                if reported.insert((site.0.to_string(), site.1, finding.name.clone())) {
                    findings.push(caller_finding(&finding, site, &sink.loc));
                }
            }
            if !at_sink {
                continue;
            }
            if !text {
                finding.location.snippet = caller_context(sites);
            }
            for (loc, function) in &sink.operations {
                let mut op = finding.clone();
                if !function.is_empty() {
                    op.observe(function);
                }
                op.location = loc.clone();
                op.location.confidence = confidence;
                op.description = format!(
                    "Detected use of {}",
                    loc.symbol.as_deref().unwrap_or_default()
                );
                findings.push(op);
            }
            findings.push(finding);
            if resolution.unresolved {
                for loc in std::iter::once(&sink.loc).chain(sink.operations.iter().map(|(l, _)| l))
                {
                    keep.insert((loc.path.clone(), loc.line, loc.symbol.clone()));
                }
            }
        }
    }
    keep
}
