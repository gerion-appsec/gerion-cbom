// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The shared walk: one template over the syntax tree of any language (Template Method), and the
//! per-grammar adapter it reads syntax through (Adapter).
//!
//! The walk never compares node kinds. A language's [`Grammar`] maps each kind it cares about to a
//! [`Role`]; every other kind is [`Role::Other`], which the walk only descends into. Language
//! policy that is not syntax (which handler runs, what state a class or function saves) is a hook
//! on the language's frontend, called at fixed points of the walk. The order of those points is
//! observable in the output, so it is an invariant of this module.

use super::value::{Value, fold_common, literal_set};
use super::{CoreAccess, Finding, call_arguments};
use crate::finding::Confidence;
use std::collections::HashSet;
use tree_sitter::Node;

/// The role of a node kind in one grammar: the only view of syntax the shared walk has.
///
/// Kinds a grammar does not list are [`Role::Other`], so a kind that two grammars share by name
/// (`import_statement` in Python and TypeScript, `import_declaration` in Java and Go) only reaches
/// the hooks of the grammar that lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::lang) enum Role {
    /// An import; the frontend's import hook handles it and the walk does not descend.
    Import,
    /// A package declaration; the frontend's package hook handles it and the walk does not
    /// descend.
    Package,
    /// A class, interface or enum: a binding scope with the frontend's enter and exit hooks.
    TypeDecl,
    /// A method, constructor or function: a binding scope with the frontend's enter and exit
    /// hooks, and parameters.
    Function,
    /// A lambda: a binding scope with parameters.
    Lambda,
    /// A statement block whose updates to outer bindings survive the block.
    Block,
    /// A branching statement: each child starts from the bindings before the statement, and a
    /// binding that any child changed is unknown afterwards.
    Branch,
    /// A for-each loop that binds its variable to a literal iterable for its body.
    ForEach,
    /// A name, looked up in the bindings.
    Identifier,
    /// A string literal, read by [`Grammar::string`].
    StringLit,
    /// An integer literal, read by [`Grammar::integer`].
    IntegerLit,
    /// A literal sequence (array initializer, list, tuple, set): a set of string literals.
    Sequence,
    /// A binary operation whose parts [`Grammar::binary_parts`] gives, folded by
    /// [`Grammar::fold`].
    Binary,
    /// A conditional expression whose branches are given by [`Grammar::conditional_branches`].
    Conditional,
    /// An argument list: with one argument it has the argument's value.
    Arguments,
    /// A parenthesized expression: it has the value of its single child, and is conditional
    /// when that child is.
    Parenthesized,
    /// A keyword argument: the value of [`Grammar::keyword_value`].
    Keyword,
    /// A cast whose value and type [`Grammar::cast_parts`] gives.
    Cast,
    /// A field or attribute access, evaluated by the frontend.
    FieldAccess,
    /// A call or object creation, evaluated by the frontend.
    Call,
    /// An assignment or declarator, evaluated by the frontend.
    Assignment,
    /// A kind only this language's frontend evaluates (`enum_constant`, `as_pattern`, …).
    Specific,
    /// Any other kind: the walk only descends into it.
    Other,
}

/// The parts of a for-each loop: the loop variable, the iterable and the body.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::lang) struct ForEachParts<'t> {
    /// The loop variable.
    pub(in crate::lang) name: Option<Node<'t>>,
    /// The iterated expression.
    pub(in crate::lang) iterable: Option<Node<'t>>,
    /// The loop body.
    pub(in crate::lang) body: Option<Node<'t>>,
}

/// Per-grammar syntax facts (Adapter), implemented by a zero-sized type per language.
///
/// Every function is associated (no `self`), so the walk calls it through the frontend's type
/// with static dispatch.
///
/// # Examples
///
/// The trait is crate-private, so its examples are unit tests rather than doctests. The
/// smallest grammar lists nothing; every kind is then [`Role::Other`], the walk only descends,
/// and no hook that evaluates or emits anything runs (the `silent_grammar_*` tests in
/// `semantic/tests.rs`):
///
/// ```text
/// struct Silent;
/// impl Grammar for Silent {
///     fn role(_kind: &str) -> Role { Role::Other }
///     fn integer(_n: Node<'_>, _code: &str) -> Option<u32> { None }
///     fn string(_n: Node<'_>, _code: &str) -> Value { Value::Unknown }
///     fn conditional_branches(_n: Node<'_>) -> [Option<Node<'_>>; 2] { [None, None] }
/// }
/// ```
pub(in crate::lang) trait Grammar {
    /// The role of node kind `kind`. A `match` on kind strings: no allocation, and kinds the
    /// grammar does not list are [`Role::Other`].
    fn role(kind: &str) -> Role;

    /// The value of the integer literal `n` ([`Role::IntegerLit`]), if it has one.
    fn integer(n: Node<'_>, code: &str) -> Option<u32>;

    /// The value of the string literal `n` ([`Role::StringLit`]): a literal, a byte length or
    /// [`Value::Unknown`].
    fn string(n: Node<'_>, code: &str) -> Value;

    /// The two branches of the conditional expression `n` ([`Role::Conditional`]).
    fn conditional_branches(n: Node<'_>) -> [Option<Node<'_>>; 2];

    /// The parts of the for-each loop `n` ([`Role::ForEach`]). By default none, for grammars
    /// without such a role.
    fn for_each(_n: Node<'_>) -> ForEachParts<'_> {
        ForEachParts::default()
    }

    /// Folds `left op right` ([`Role::Binary`]): integer `<<`, `*` and `+` and string `+` by
    /// default.
    fn fold(left: &Value, op: &str, right: &Value) -> Value {
        fold_common(left, op, right)
    }

    /// Whether a child of kind `kind` is left out of a literal sequence ([`Role::Sequence`]).
    /// By default no child is.
    fn skips_in_sequence(_kind: &str) -> bool {
        false
    }

    /// The left operand, the operator and the right operand of the binary operation `n`
    /// ([`Role::Binary`]); `None` when one is missing. By default the `left`, `operator` and
    /// `right` fields.
    fn binary_parts(n: Node<'_>) -> Option<[Node<'_>; 3]> {
        Some([
            n.child_by_field_name("left")?,
            n.child_by_field_name("operator")?,
            n.child_by_field_name("right")?,
        ])
    }

    /// The cast value and the target type of the cast `n` ([`Role::Cast`]). By default the
    /// `value` and `type` fields.
    fn cast_parts(n: Node<'_>) -> [Option<Node<'_>>; 2] {
        [
            n.child_by_field_name("value"),
            n.child_by_field_name("type"),
        ]
    }

    /// The value of the keyword argument `n` ([`Role::Keyword`]). By default the `value`
    /// field.
    fn keyword_value(n: Node<'_>) -> Option<Node<'_>> {
        n.child_by_field_name("value")
    }

    /// The object of the field or attribute access `n` ([`Role::FieldAccess`]): `a.b` in
    /// `a.b.c`. By default the `object` field.
    fn member_object(n: Node<'_>) -> Option<Node<'_>> {
        n.child_by_field_name("object")
    }

    /// The arguments of the call `call`, in source order and without comments. By default the
    /// named children of the `arguments` field, comments left out.
    fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
        call_arguments(call)
    }
}

/// A variable that an `if` statement checks against `None`: when the body binds it to a known
/// value, the walk keeps that value after the statement instead of marking it unknown.
#[derive(Clone, Debug)]
pub(super) struct NoneGuard {
    /// The checked variable.
    pub(super) var: String,
    /// The node kind of the body whose binding counts (`block` in Python).
    pub(super) body_kind: &'static str,
}

/// The hooks of one language, called by [`walk`] at fixed points (Template Method).
///
/// A frontend owns the walk's [`SemanticCore`](super::SemanticCore) (through [`CoreAccess`])
/// plus its own language state, and its handlers emit the findings. The walk calls the hooks
/// in this order for each node, after looking up its [`Role`] in [`Frontend::Grammar`]:
///
/// 1. [`import`](Frontend::import) or [`package`](Frontend::package), then nothing else;
/// 2. [`enter`](Frontend::enter) (type, method, class and function entry);
/// 3. the walk saves the bindings of a scope or branch;
/// 4. [`bind_parameters`](Frontend::bind_parameters) of a function or lambda;
/// 5. for a for-each loop: the iterable, the loop variable, the body,
///    [`exit`](Frontend::exit), the bindings restored, and nothing else;
/// 6. [`none_guard`](Frontend::none_guard);
/// 7. the children, in order;
/// 8. [`children_done`](Frontend::children_done);
/// 9. the value: [`identifier`](Frontend::identifier), [`unbound`](Frontend::unbound),
///    [`field_access`](Frontend::field_access), [`call`](Frontend::call),
///    [`assignment`](Frontend::assignment) or [`specific`](Frontend::specific) by role, or the
///    walk's own literal, sequence, arithmetic, conditional and wrapper rules;
/// 10. the value is stored unless it is unknown, then [`post_visit`](Frontend::post_visit);
/// 11. [`exit`](Frontend::exit);
/// 12. the walk restores (and merges) the saved bindings;
/// 13. [`after_scope`](Frontend::after_scope).
///
/// # Examples
///
/// The trait is crate-private, so its examples are unit tests rather than doctests. The Java
/// and Python frontends are `JavaAnalysis` and `PythonAnalysis`; the `silent_grammar_*` tests
/// in `semantic/tests.rs` wrap them with a grammar that lists nothing and check that the walk
/// then emits nothing.
pub(super) trait Frontend<'a>: CoreAccess<'a> + Sized {
    /// The grammar the walk reads the language's syntax through.
    type Grammar: Grammar;
    /// What [`enter`](Frontend::enter) saves for [`exit`](Frontend::exit).
    type Saved;
    /// The per-file project facts [`finish`](Frontend::finish) returns.
    type Facts;

    /// Whether the walk saves and restores `SemanticCore::binding_confidence` with the
    /// bindings, gives an identifier the confidence of its binding, and marks a `None`-guarded
    /// variable as a configuration default.
    const BINDING_CONFIDENCE: bool = false;

    /// Handles an import ([`Role::Import`]).
    fn import(&mut self, n: Node<'_>);

    /// Handles a package declaration ([`Role::Package`]). Nothing by default.
    fn package(&mut self, _n: Node<'_>) {}

    /// Enters node `n` of role `role` before the walk saves the bindings, and returns what
    /// [`exit`](Frontend::exit) restores.
    fn enter(&mut self, n: Node<'_>, role: Role) -> Self::Saved;

    /// Binds the parameters of a function or lambda `n` after the bindings were saved.
    /// Nothing by default.
    fn bind_parameters(&mut self, _n: Node<'_>) {}

    /// The variable the branch `n` guards against `None`, if any. None by default.
    fn none_guard(&self, _n: Node<'_>, _role: Role) -> Option<NoneGuard> {
        None
    }

    /// Runs after the children of `n` were walked, before its value. Nothing by default.
    fn children_done(&mut self, _n: Node<'_>, _role: Role) {}

    /// Notes the identifier `n` and the value its name is bound to, before the walk reads its
    /// value. Nothing by default.
    fn identifier(&mut self, _n: Node<'_>, _bound: Option<&Value>) {}

    /// The value of an unbound name, before the walk falls back to the name as a path. None by
    /// default.
    fn unbound(&self, _name: &str) -> Option<Value> {
        None
    }

    /// The value of a field or attribute access ([`Role::FieldAccess`]).
    fn field_access(&mut self, n: Node<'_>) -> Value;

    /// The value of a call or object creation ([`Role::Call`]), after its handlers ran.
    fn call(&mut self, n: Node<'_>) -> Value;

    /// The value of an assignment or declarator ([`Role::Assignment`]), after its handlers
    /// ran.
    fn assignment(&mut self, n: Node<'_>) -> Value;

    /// The value of a kind only this frontend evaluates ([`Role::Specific`]). Unknown by
    /// default.
    fn specific(&mut self, _n: Node<'_>) -> Value {
        Value::Unknown
    }

    /// Runs after the value of `n` was stored, for every node the walk evaluates. Nothing by
    /// default.
    fn post_visit(&mut self, _n: Node<'_>, _value: &Value) {}

    /// Leaves node `n` with what [`enter`](Frontend::enter) saved, before the walk restores
    /// the bindings.
    fn exit(&mut self, n: Node<'_>, role: Role, saved: Self::Saved);

    /// Runs last for node `n`, after the walk restored the bindings. Nothing by default.
    fn after_scope(&mut self, _n: Node<'_>, _role: Role) {}

    /// Ends the walk: resolves what needs the whole file, applies the walk to the file's
    /// `findings` (`SemanticCore::finish`) and returns the project facts.
    fn finish(self, findings: &mut Vec<Finding>) -> Self::Facts;
}

/// Walks the file whose tree is `root` with `frontend`, adds its findings to `findings` and
/// returns its project facts.
pub(super) fn analyse<'a, F: Frontend<'a>>(
    mut frontend: F,
    root: Node<'_>,
    findings: &mut Vec<Finding>,
) -> F::Facts {
    walk(&mut frontend, root, 0);
    frontend.finish(findings)
}

/// The single shared walk: scopes, branch merging, literal folding and conditionals, with the
/// language's hooks at fixed points (see [`Frontend`] for the order). Nodes deeper than 256
/// are skipped.
pub(super) fn walk<'a, F: Frontend<'a>>(f: &mut F, n: Node<'_>, depth: usize) {
    if depth > 256 {
        return;
    }
    let role = F::Grammar::role(n.kind());
    match role {
        Role::Import => {
            f.import(n);
            return;
        }
        Role::Package => {
            f.package(n);
            return;
        }
        _ => {}
    }
    let entered = f.enter(n, role);
    let scope = matches!(
        role,
        Role::TypeDecl | Role::Function | Role::Lambda | Role::Block | Role::ForEach
    );
    let branch = role == Role::Branch;
    // Marks, not copies: restoring undoes the writes since the mark.
    let saved = (scope || branch).then(|| f.core_mut().bindings.mark());
    let saved_conf = (F::BINDING_CONFIDENCE && (scope || branch))
        .then(|| f.core_mut().binding_confidence.mark());
    if matches!(role, Role::Function | Role::Lambda) {
        f.bind_parameters(n);
    }
    if role == Role::ForEach {
        walk_for_each(f, n, depth);
        f.exit(n, role, entered);
        let core = f.core_mut();
        if let Some(mark) = saved {
            core.bindings.restore(mark);
        }
        if let Some(mark) = saved_conf {
            core.binding_confidence.restore(mark);
        }
        return;
    }
    let guard = f.none_guard(n, role);
    let mut guard_val: Option<(String, Value)> = None;
    let mut cursor = n.walk();
    let mut conditional_changes = HashSet::new();
    for child in n.named_children(&mut cursor) {
        if branch && let Some(before) = saved.as_ref() {
            let core = f.core_mut();
            core.bindings.rewind(before);
            if let Some(before_conf) = saved_conf.as_ref() {
                core.binding_confidence.rewind(before_conf);
            }
        }
        walk(f, child, depth + 1);
        if branch && let Some(before) = saved.as_ref() {
            let bindings = &f.core().bindings;
            if let Some(guard) = guard.as_ref()
                && child.kind() == guard.body_kind
                && bindings.value_at(before, &guard.var) == Some(&Value::Unknown)
                && let Some(new_val) = bindings.get(&guard.var)
                && *new_val != Value::Unknown
            {
                guard_val = Some((guard.var.clone(), new_val.clone()));
            }
            conditional_changes
                .extend(bindings.changed_since(before).into_iter().map(String::from));
        }
    }
    f.children_done(n, role);
    let value = evaluate(f, n, role);
    if value != Value::Unknown {
        f.core_mut().values.insert(n.id(), value.clone());
    }
    f.post_visit(n, &value);
    f.exit(n, role, entered);
    if let Some(mark) = saved {
        let core = f.core_mut();
        if role == Role::Block {
            core.bindings.restore_keeping_existing(mark);
        } else {
            core.bindings.restore(mark);
        }
        if let Some(mark_conf) = saved_conf {
            core.binding_confidence.restore(mark_conf);
        }
        if branch {
            for key in conditional_changes {
                core.bindings.insert(key, Value::Unknown);
            }
            if let Some((guard_var, guard_val)) = guard_val {
                core.bindings.insert(guard_var.clone(), guard_val);
                if F::BINDING_CONFIDENCE {
                    core.binding_confidence
                        .insert(guard_var, Confidence::ConfigurationDefault);
                }
            }
        }
    }
    f.after_scope(n, role);
}

/// A for-each loop: walks the iterable, binds the loop variable to it when it is a literal or
/// a set of literals, then walks the body.
fn walk_for_each<'a, F: Frontend<'a>>(f: &mut F, n: Node<'_>, depth: usize) {
    let parts = F::Grammar::for_each(n);
    if let Some(iterable) = parts.iterable {
        walk(f, iterable, depth + 1);
        let iter_val = f.value(iterable);
        if let Some(name) = parts.name
            && matches!(iter_val, Value::LiteralSet(_) | Value::Literal(_))
        {
            let name = f.text(name);
            f.core_mut().bindings.insert(name.into(), iter_val);
        }
    }
    if let Some(body) = parts.body {
        walk(f, body, depth + 1);
    }
}

/// The value of node `n` of role `role`, after its children were walked.
fn evaluate<'a, F: Frontend<'a>>(f: &mut F, n: Node<'_>, role: Role) -> Value {
    match role {
        Role::Identifier => {
            let text = f.text(n);
            let bound = f.core().bindings.get(text).cloned();
            f.identifier(n, bound.as_ref());
            if F::BINDING_CONFIDENCE {
                let core = f.core_mut();
                if let Some(&conf) = core.binding_confidence.get(text) {
                    core.node_confidence.insert(n.id(), conf);
                }
            }
            bound
                .or_else(|| f.unbound(text))
                .unwrap_or_else(|| Value::Path(text.into()))
        }
        Role::StringLit => F::Grammar::string(n, f.core().code),
        Role::IntegerLit => F::Grammar::integer(n, f.core().code)
            .map(Value::Integer)
            .unwrap_or_default(),
        Role::Sequence => {
            let mut cursor = n.walk();
            literal_set(
                n.named_children(&mut cursor)
                    .filter(|item| !F::Grammar::skips_in_sequence(item.kind()))
                    .map(|item| f.value(item)),
            )
        }
        Role::Binary => F::Grammar::binary_parts(n).map_or(Value::Unknown, |[left, op, right]| {
            F::Grammar::fold(&f.value(left), f.text(op), &f.value(right))
        }),
        Role::Conditional => conditional(f, n),
        Role::Arguments | Role::Parenthesized if n.named_child_count() == 1 => {
            let core = f.core_mut();
            if let Some(inner) = n.named_child(0)
                && is_conditional::<F::Grammar>(inner)
                && let Some(&conf) = core.node_confidence.get(&inner.id())
            {
                core.node_confidence.insert(n.id(), conf);
            }
            n.named_child(0).map(|c| f.value(c)).unwrap_or_default()
        }
        Role::Keyword => F::Grammar::keyword_value(n)
            .map(|v| f.value(v))
            .unwrap_or_default(),
        Role::Cast => cast(f, n),
        Role::FieldAccess => f.field_access(n),
        Role::Call => f.call(n),
        Role::Assignment => f.assignment(n),
        Role::Specific => f.specific(n),
        _ => Value::Unknown,
    }
}

/// A conditional expression: the set of the string literals of its two branches, in order and
/// without repeats, with proximity confidence; unknown when neither branch has a literal.
fn conditional<'a, F: Frontend<'a>>(f: &mut F, n: Node<'_>) -> Value {
    let mut literals: Vec<String> = Vec::new();
    for value in F::Grammar::conditional_branches(n)
        .into_iter()
        .flatten()
        .map(|b| f.value(b))
    {
        let items = match value {
            Value::Literal(s) => vec![s],
            Value::LiteralSet(items) => items,
            _ => Vec::new(),
        };
        for item in items {
            if !literals.contains(&item) {
                literals.push(item);
            }
        }
    }
    if literals.is_empty() {
        Value::Unknown
    } else {
        f.core_mut()
            .node_confidence
            .insert(n.id(), Confidence::Proximity);
        Value::LiteralSet(literals)
    }
}

/// A cast keeps the value of a cryptographic object; anything else takes the value of the
/// target type.
fn cast<'a, F: Frontend<'a>>(f: &F, n: Node<'_>) -> Value {
    let [value, ty] = F::Grammar::cast_parts(n);
    let inner = value.map(|v| f.value(v)).unwrap_or_default();
    if matches!(
        inner,
        Value::Service { .. }
            | Value::Operation { .. }
            | Value::Factory { .. }
            | Value::Key(..)
            | Value::Algorithm(_)
            | Value::JoseAlg { .. }
            | Value::JoseKey { .. }
            | Value::JoseSigner { .. }
            | Value::JoseContext { .. }
    ) {
        inner
    } else {
        ty.map(|ty| f.value(ty)).unwrap_or_default()
    }
}

/// Whether `n` is a conditional expression, possibly inside parentheses.
fn is_conditional<G: Grammar>(n: Node<'_>) -> bool {
    match G::role(n.kind()) {
        Role::Conditional => true,
        Role::Parenthesized if n.named_child_count() == 1 => {
            n.named_child(0).is_some_and(is_conditional::<G>)
        }
        _ => false,
    }
}
