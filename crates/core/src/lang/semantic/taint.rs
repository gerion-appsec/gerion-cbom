// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The shared security-use flow: from a predictable draw, the bounded upward walk to the
//! expression or statement that consumes the value (Template Method).
//!
//! [`ascend`] owns the loop, the depth bound, the argument position carried up to the call, the
//! naming rules of stores, keywords and dictionary keys, and the re-encoding rule of calls. A
//! language's [`TaintSyntax`] only says what one parent does with the value ([`Step`]); its
//! frontend's [`UseSites`] decides what a call argument or a `return` means. The result and the
//! names added to the tainted set are observable in the output, so the step order is an
//! invariant of this module.

use super::security_use::{MAX_SCAN_DEPTH, security_use};
use std::collections::HashSet;
use tree_sitter::Node;

/// Where a value sits among a call's arguments.
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) enum ArgPos<'t> {
    /// The value is the positional argument at this index (keyword arguments not counted).
    Positional(usize),
    /// The value is passed by this keyword.
    Keyword(&'t str),
}

/// What one parent node does with the value that reaches it from its child.
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) enum Step<'t> {
    /// The value flows unchanged or re-encoded into this node; the ascent continues from it.
    Flow(Node<'t>),
    /// The value is this argument of the call above. A keyword that names a security use is
    /// that use; otherwise the position is kept for the next [`Step::Call`] and the ascent
    /// continues from the parent.
    Argument(ArgPos<'t>),
    /// The value is the entry stored under this dictionary key. A key that names a security use
    /// is that use; otherwise the ascent continues from the parent.
    Entry(&'t str),
    /// The value reaches `call`, as argument `at`, or at the position kept by the last
    /// [`Step::Argument`] when `at` is None. [`UseSites::argument_use`] decides the use; a call
    /// without one that re-encodes its argument ([`TaintSyntax::re_encodes`]) continues the
    /// ascent from `call`, any other call stops it.
    Call {
        /// The call node.
        call: Node<'t>,
        /// The argument position, when the step knows it.
        at: Option<ArgPos<'t>>,
    },
    /// The value is stored in `name`. A name that names a security use is that use; otherwise
    /// a `local` name is added to the tainted set, and the ascent stops.
    Store {
        /// The text of the store target.
        name: &'t str,
        /// Whether the target is a local variable that later uses can be followed through.
        local: bool,
    },
    /// The value is returned by this `return` statement: [`UseSites::return_use`] decides.
    Return(Node<'t>),
    /// The value stops here: a condition, an unrelated call or any other expression.
    Stop,
}

/// How a grammar passes a value up the tree: the syntax side of the security-use flow.
///
/// Each implementor is a unit type of one grammar (`JavaGrammar`, `PythonGrammar`) and holds the
/// language's pass-through and re-encoding tables. It reads only syntax and source text; the
/// meaning of a call argument or a `return` belongs to the frontend's [`UseSites`].
///
/// # Examples
///
/// The trait is crate-private, so its examples are the unit tests of this module:
/// `java_draw_reaches_a_token` ascends from `r.nextInt()` in
/// `String token = Integer.toString(r.nextInt());` through the argument list and the
/// re-encoding `Integer.toString` to the store in `token`, which names a token.
pub(in crate::lang) trait TaintSyntax {
    /// What `parent` does with the value that reaches it from its child `cur`, with `code` the
    /// file's source text.
    fn step<'t>(parent: Node<'t>, cur: Node<'t>, code: &'t str) -> Step<'t>;

    /// Whether `call` returns its argument or its receiver re-encoded (`String.valueOf(x)`,
    /// `x.hex()`), so that the value flows on into the call's result.
    fn re_encodes(call: Node<'_>, code: &str) -> bool;

    /// Whether an expression of `kind` passes the value of its children unchanged or
    /// re-encoded into its own value.
    fn passes_through(kind: &str) -> bool;
}

/// The frontend side of the security-use flow: what a call argument or a `return` of the value
/// means, which can depend on bindings, resolved values and project facts.
pub(in crate::lang) trait UseSites {
    /// The [`TaintSyntax`] of the frontend's grammar.
    type Syntax: TaintSyntax;

    /// The security use of the value as argument `at` of `call`, if any. It may add names to
    /// `tainted`, such as the receiver of an accumulating call (`sb.append(x)`).
    fn argument_use(
        &mut self,
        call: Node<'_>,
        at: Option<ArgPos<'_>>,
        tainted: &mut HashSet<String>,
    ) -> Option<&'static str>;

    /// The security use of the value returned by `ret`, if any.
    fn return_use(&mut self, ret: Node<'_>) -> Option<&'static str>;
}

/// The security use that the value of `start` reaches before its statement ends, following
/// the steps of `U::Syntax` for at most [`MAX_SCAN_DEPTH`] parents. A local variable it is
/// assigned to (or accumulated into) is added to `tainted`, for the caller's later-use scan.
pub(in crate::lang) fn ascend<U: UseSites>(
    uses: &mut U,
    start: Node<'_>,
    code: &str,
    tainted: &mut HashSet<String>,
) -> Option<&'static str> {
    let mut cur = start;
    let mut pending = None;
    // `Node::parent` searches from the root: bound the walk, as the scans are bounded.
    let mut steps = 0;
    while let Some(parent) = cur.parent().filter(|_| steps < MAX_SCAN_DEPTH) {
        steps += 1;
        match U::Syntax::step(parent, cur, code) {
            Step::Flow(next) => cur = next,
            Step::Argument(at) => {
                if let ArgPos::Keyword(keyword) = at
                    && let Some(use_) = security_use(keyword)
                {
                    return Some(use_);
                }
                pending = Some(at);
                cur = parent;
            }
            Step::Entry(key) => {
                if let Some(use_) = security_use(key) {
                    return Some(use_);
                }
                cur = parent;
            }
            Step::Call { call, at } => {
                let at = at.or(pending.take());
                if let Some(use_) = uses.argument_use(call, at, tainted) {
                    return Some(use_);
                }
                if !U::Syntax::re_encodes(call, code) {
                    return None;
                }
                cur = call;
            }
            Step::Store { name, local } => {
                return security_use(name).or_else(|| {
                    if local {
                        tainted.insert(name.into());
                    }
                    None
                });
            }
            Step::Return(ret) => return uses.return_use(ret),
            Step::Stop => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::engine::parse_with;
    use crate::lang::java::syntax::JavaGrammar;
    use crate::lang::python::syntax::PythonGrammar;
    use std::marker::PhantomData;

    /// Use sites that never name a use, for a grammar `S`.
    struct NoUses<S>(PhantomData<S>);

    impl<S: TaintSyntax> UseSites for NoUses<S> {
        type Syntax = S;
        fn argument_use(
            &mut self,
            _call: Node<'_>,
            _at: Option<ArgPos<'_>>,
            _tainted: &mut HashSet<String>,
        ) -> Option<&'static str> {
            None
        }
        fn return_use(&mut self, _ret: Node<'_>) -> Option<&'static str> {
            None
        }
    }

    /// The first node of `kind` whose text is `text`, in pre-order.
    fn find<'t>(n: Node<'t>, code: &str, kind: &str, text: &str) -> Option<Node<'t>> {
        if n.kind() == kind && &code[n.byte_range()] == text {
            return Some(n);
        }
        let mut c = n.walk();
        let children: Vec<Node<'t>> = n.named_children(&mut c).collect();
        children.into_iter().find_map(|c| find(c, code, kind, text))
    }

    fn ascend_from<S: TaintSyntax>(
        language: impl Into<tree_sitter::Language>,
        name: &str,
        code: &str,
        kind: &str,
        start: &str,
    ) -> (Option<&'static str>, Vec<String>) {
        let tree = parse_with(language, code, name).expect("parses");
        let start = find(tree.root_node(), code, kind, start).expect("start node");
        let mut tainted = HashSet::new();
        let use_ = ascend(&mut NoUses::<S>(PhantomData), start, code, &mut tainted);
        let mut tainted: Vec<String> = tainted.into_iter().collect();
        tainted.sort();
        (use_, tainted)
    }

    #[test]
    fn java_draw_reaches_a_token() {
        let code = "class A { void f(java.util.Random r) { String token = Integer.toString(r.nextInt()); } }";
        let (use_, tainted) = ascend_from::<JavaGrammar>(
            tree_sitter_java::LANGUAGE,
            "Java",
            code,
            "method_invocation",
            "r.nextInt()",
        );
        assert_eq!(use_, Some("a token"));
        assert!(tainted.is_empty());
    }

    #[test]
    fn java_condition_and_plain_store_do_not_reach_a_use() {
        let code = "class A { void f(java.util.Random r) { int n = r.nextInt() + 1; boolean b = r.nextInt() > 3; } }";
        let (use_, tainted) = ascend_from::<JavaGrammar>(
            tree_sitter_java::LANGUAGE,
            "Java",
            code,
            "method_invocation",
            "r.nextInt()",
        );
        assert_eq!(use_, None);
        assert_eq!(tainted, ["n"]);
        let code = "class A { void f(java.util.Random r) { boolean token = r.nextInt() > 3; } }";
        let (use_, tainted) = ascend_from::<JavaGrammar>(
            tree_sitter_java::LANGUAGE,
            "Java",
            code,
            "method_invocation",
            "r.nextInt()",
        );
        assert_eq!(use_, None);
        assert!(tainted.is_empty());
    }

    #[test]
    fn python_keyword_entry_and_re_encoding() {
        let (use_, _) = ascend_from::<PythonGrammar>(
            tree_sitter_python::LANGUAGE,
            "Python",
            "f(salt=random.random())\n",
            "call",
            "random.random()",
        );
        assert_eq!(use_, Some("a salt"));
        let (use_, _) = ascend_from::<PythonGrammar>(
            tree_sitter_python::LANGUAGE,
            "Python",
            "d = {'nonce': str(random.random())}\n",
            "call",
            "random.random()",
        );
        assert_eq!(use_, Some("a nonce"));
        let (use_, tainted) = ascend_from::<PythonGrammar>(
            tree_sitter_python::LANGUAGE,
            "Python",
            "v = str(random.random()).encode()\n",
            "call",
            "random.random()",
        );
        assert_eq!(use_, None);
        assert_eq!(tainted, ["v"]);
        let (use_, tainted) = ascend_from::<PythonGrammar>(
            tree_sitter_python::LANGUAGE,
            "Python",
            "v = sorted(random.random())\n",
            "call",
            "random.random()",
        );
        assert_eq!(use_, None);
        assert!(tainted.is_empty());
    }
}
