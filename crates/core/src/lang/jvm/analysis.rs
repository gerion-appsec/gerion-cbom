// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The state of one walk over a JVM file, `JvmAnalysis`, on which the JVM handlers are `impl`
//! blocks. The Java frontend (`semantic::java_frontend`) implements the walk's hooks on
//! `JavaAnalysis`, its tree-sitter-java instance.

use super::JavaContext;
use super::call::JvmSyntax;
use super::values::JavaScopes;
use crate::lang::java::syntax::JavaGrammar;
use crate::lang::semantic::{CoreAccess, SemanticCore, Value};
use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;
use tree_sitter::{Node, Point};

/// The JVM-only state of one walk.
///
/// Every field is written only by the hooks of the JVM frontend or by a JVM handler.
#[derive(Debug)]
pub(in crate::lang) struct JvmState<'a> {
    /// The names of the enclosing types, innermost last, to qualify constants.
    pub(in crate::lang) type_stack: Vec<String>,
    /// Values of the enclosing type's fields (initialisers and `this.f = v` in constructors), by
    /// name. Saved and cleared around each type.
    pub(in crate::lang) field_defaults: HashMap<String, Value>,
    /// The algorithm a `liboqs` random generator of the enclosing method was seeded with.
    pub(in crate::lang) liboqs_rand_algo: Option<String>,
    /// The packages of `import p.*;` declarations. Only the Java `import_declaration` writes it.
    pub(in crate::lang) wildcards: HashSet<String>,
    /// The paths of the file's single-name imports (`okio.ByteString`, also static ones), for
    /// the rules that need a library imported rather than a class bound.
    pub(in crate::lang) imports: Vec<String>,
    /// The per-file project facts: package, imports, constants and calls to resolve later.
    pub(in crate::lang) project: JavaContext,
    /// Per-file method and class scopes and the unresolved-sink bookkeeping.
    pub(in crate::lang) scopes: JavaScopes<'a>,
    /// Kotlin only: what an unqualified call may reach besides a member. `None` for Java.
    pub(in crate::lang) top_level: Option<TopLevel<'a>>,
    /// Kotlin only: while the handlers run a call on an implicit receiver (`init(…)` inside
    /// `cipher.apply { … }`), the id of the node that stands for the receiver, and the value a
    /// handler rebinds the receiver to. `None` for Java and for any other call.
    pub(in crate::lang) implicit_receiver: Option<(usize, Option<Value>)>,
    /// How many Mockito or `MockK` stubs enclose the walk's node (`jvm::stubs`).
    pub(in crate::lang) stub_depth: u32,
    /// The start and end of every stub of the file, for the query findings inside one.
    pub(in crate::lang) stub_spans: Vec<(Point, Point)>,
    /// Whether the file imports Mockito and `MockK`, read at its first call.
    pub(in crate::lang) mock_libraries: Option<(bool, bool)>,
    /// The names of the types the file declares, read when a rule first needs them.
    pub(in crate::lang) own_types: Option<HashSet<String>>,
    /// The enum declaration (by node id) whose entries are being recorded, and whether it
    /// overrides `toString`, read at its first entry.
    pub(in crate::lang) enum_to_string: Option<(usize, bool)>,
}

/// What decides whether an unqualified Kotlin call reaches a top-level function (of the
/// file's package, or imported) or a member: a member of an enclosing type with the call's
/// name wins.
#[derive(Debug, Default)]
pub(in crate::lang) struct TopLevel<'a> {
    /// The function names of each enclosing type (its body and companion bodies), innermost
    /// last.
    pub(in crate::lang) members: Vec<HashSet<&'a str>>,
}

/// One walk over one file of a JVM language: the shared core plus the JVM state, read through
/// the grammar `S`.
///
/// `S` only selects the [`JvmSyntax`] (and so the node kinds) the handlers read; it holds no
/// data. Each grammar gets its own monomorphised handlers.
#[derive(Debug)]
pub(in crate::lang) struct JvmAnalysis<'a, S> {
    pub(in crate::lang) core: SemanticCore<'a>,
    pub(in crate::lang) java: JvmState<'a>,
    syntax: PhantomData<fn() -> S>,
}

/// The walk over one Java file.
pub(in crate::lang) type JavaAnalysis<'a> = JvmAnalysis<'a, JavaGrammar>;

impl<'a, S> CoreAccess<'a> for JvmAnalysis<'a, S> {
    fn core(&self) -> &SemanticCore<'a> {
        &self.core
    }
    fn core_mut(&mut self) -> &mut SemanticCore<'a> {
        &mut self.core
    }
}

impl<'a, S: JvmSyntax> JvmAnalysis<'a, S> {
    /// A fresh walk over the source `code`, reported at `path`.
    pub(in crate::lang) fn new(code: &'a str, path: &'a str) -> Self {
        Self {
            core: SemanticCore::new(code, path),
            java: JvmState {
                type_stack: Vec::new(),
                field_defaults: HashMap::new(),
                liboqs_rand_algo: None,
                wildcards: HashSet::new(),
                imports: Vec::new(),
                project: JavaContext::default(),
                scopes: JavaScopes::default(),
                top_level: None,
                implicit_receiver: None,
                stub_depth: 0,
                stub_spans: Vec::new(),
                mock_libraries: None,
                own_types: None,
                enum_to_string: None,
            },
            syntax: PhantomData,
        }
    }

    /// Whether an `import p.*;` covers the package `prefix` or a package above it.
    pub(in crate::lang) fn has_wildcard(&self, prefix: &str) -> bool {
        self.java
            .wildcards
            .iter()
            .any(|p| p == prefix || p.starts_with(&format!("{prefix}.")))
    }

    /// Whether the file of `n` declares a type named `name`, which then wins over a wildcard
    /// import.
    pub(super) fn declares_type(&mut self, n: Node, name: &str) -> bool {
        let code = self.core.code;
        self.java
            .own_types
            .get_or_insert_with(|| {
                let root = std::iter::successors(Some(n), Node::parent).last();
                let mut pending: Vec<Node> = root.into_iter().collect();
                let mut names = HashSet::new();
                while let Some(node) = pending.pop() {
                    if let Some(name) = S::class_decl(node).and_then(|class| class.name) {
                        names.insert(code[name.byte_range()].to_string());
                    }
                    let mut cursor = node.walk();
                    pending.extend(node.named_children(&mut cursor));
                }
                names
            })
            .contains(name)
    }

    /// The string literals among `nodes`, each with its node.
    pub(super) fn literals<'t>(&self, nodes: &[Node<'t>]) -> Vec<(Node<'t>, String)> {
        nodes
            .iter()
            .filter_map(|n| match self.value(*n) {
                Value::Literal(s) => Some((*n, s)),
                _ => None,
            })
            .collect()
    }

    /// Whether the class path `path` names a class of jjwt or Spring Security's JOSE support,
    /// whose algorithm enums the syntactic pass matches by their bare name: written in full,
    /// imported by name or by wildcard, or in the file's own package.
    pub(in crate::lang) fn is_jose_enum_owner(&self, path: &str) -> bool {
        [
            "io.jsonwebtoken",
            "org.springframework.security.oauth2.jose",
        ]
        .iter()
        .any(|package| {
            let head = path.split('.').next().unwrap_or(path);
            path.starts_with(&format!("{package}."))
                || self.has_wildcard(package)
                || self.java.imports.iter().any(|import| {
                    import.starts_with(&format!("{package}."))
                        && import.ends_with(&format!(".{head}"))
                })
                || self
                    .java
                    .project
                    .package_name()
                    .is_some_and(|p| p == *package || p.starts_with(&format!("{package}.")))
        })
    }

    /// Whether the file imports anything from `package` (a single name or a wildcard).
    pub(in crate::lang) fn imports_from(&self, package: &str) -> bool {
        self.has_wildcard(package)
            || self.java.imports.iter().any(|p| {
                p.strip_prefix(package)
                    .is_some_and(|rest| rest.starts_with('.'))
            })
    }

    /// Whether the class path `path` (`a.b.C`, `C.Inner` or `C`) is in `package`: written in
    /// full, or a bare class name under a wildcard import or the file's own package.
    pub(in crate::lang) fn is_class_of(&self, path: &str, package: &str) -> bool {
        if path
            .strip_prefix(package)
            .is_some_and(|rest| rest.starts_with('.'))
        {
            return true;
        }
        path.starts_with(char::is_uppercase)
            && (self.has_wildcard(package)
                || self
                    .java
                    .project
                    .package_name()
                    .is_some_and(|p| p == package || p.starts_with(&format!("{package}."))))
    }

    /// The owner and name, in a method key, of the Kotlin top-level function that the
    /// unqualified call `method(…)` invokes: an imported function (`import a.b.md`, also under
    /// an alias) or else a function of the file's package (keyed by the package, empty for the
    /// default package). `None` for Java, and when an
    /// enclosing type declares a member function named `method`.
    pub(in crate::lang) fn top_level_callee(&self, method: &str) -> Option<(String, String)> {
        let top = self.java.top_level.as_ref()?;
        if method.is_empty() || top.members.iter().any(|m| m.contains(method)) {
            return None;
        }
        if let Some(Value::Path(path)) = self.core.bindings.get(method)
            && let Some((owner, name)) = path.rsplit_once('.')
            && name.starts_with(char::is_lowercase)
        {
            return Some((owner.into(), name.into()));
        }
        let package = self.java.project.package_name().unwrap_or_default();
        Some((package.into(), method.into()))
    }

    /// Whether a handler that updates its receiver `target` rebinds it: a name, or the node
    /// that stands for a Kotlin implicit receiver.
    pub(in crate::lang) fn rebinds(&self, target: Node) -> bool {
        S::is_name(target) || self.is_implicit_receiver(target)
    }

    /// Whether `target` stands for the Kotlin implicit receiver of the call being handled.
    fn is_implicit_receiver(&self, target: Node) -> bool {
        self.java
            .implicit_receiver
            .as_ref()
            .is_some_and(|(id, _)| *id == target.id())
    }

    /// Rebinds the receiver `target` of a call to `value`: the implicit receiver it stands
    /// for, or else the name it is.
    pub(in crate::lang) fn rebind(&mut self, target: Node, value: Value) {
        if let Some((id, slot)) = self.java.implicit_receiver.as_mut()
            && *id == target.id()
        {
            *slot = Some(value);
        } else if S::is_name(target) {
            self.core.bindings.insert(self.text(target).into(), value);
        }
    }

    /// Emits the operation `function` at `n` on the asset `origin` (`SemanticCore::operation`)
    /// and tracks it when `origin` is an unresolved sink.
    pub(in crate::lang) fn operation(
        &mut self,
        n: Node,
        origin: usize,
        symbol: &str,
        function: &str,
        bits: Option<u32>,
    ) {
        self.core.operation(n, origin, symbol, function, bits);
        self.track_operation(origin);
    }
}
