// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The JVM syntax adapter: how the JVM handlers read calls, constructors, field accesses and
//! declarations without naming the node kinds of one grammar.
//!
//! A JVM grammar implements [`JvmSyntax`] on its grammar unit type (`JavaGrammar` for
//! tree-sitter-java). The handlers in `jca`, `libraries`, `jose`, `project`, `values` and
//! `random` are generic over it, and dispatch is static: each grammar gets its own monomorphised
//! handlers. The declaration view's structs are in `decl`.

use super::decl::{
    Annotation, Assignment, BodyBinding, ClassDecl, Delegation, FunctionDecl, Modifiers,
    ParamExtra, PrimaryConstructor, VariableDecl, VariableScope,
};
use crate::lang::semantic::{Grammar, TaintSyntax};
use tree_sitter::Node;

/// A method call or constructor of a JVM grammar, decomposed once.
///
/// For `Cipher.getInstance("AES")` the receiver is `Cipher`, the method `getInstance` and the
/// arguments `["AES"]`. For `new SecretKeySpec(key, "AES")` the type is `SecretKeySpec`, the
/// method is empty and `constructor` is set. Every node borrows from the parsed tree and the
/// method name from the source text.
#[derive(Clone, Debug)]
pub(in crate::lang) struct CallSite<'t> {
    /// The whole call, for its location and snippet.
    pub(in crate::lang) node: Node<'t>,
    /// The receiver of a method call (`Cipher` in `Cipher.getInstance(…)`); `None` for an
    /// unqualified call or a constructor.
    pub(in crate::lang) receiver: Option<Node<'t>>,
    /// The type of a constructor (`SecretKeySpec` in `new SecretKeySpec(…)`); `None` for a
    /// method call.
    pub(in crate::lang) type_node: Option<Node<'t>>,
    /// The method-name node of a method call; `None` for a constructor.
    pub(in crate::lang) name: Option<Node<'t>>,
    /// The method name (`getInstance`); empty for a constructor.
    pub(in crate::lang) method: &'t str,
    /// The arguments in source order, without comments.
    pub(in crate::lang) args: Vec<Node<'t>>,
    /// Whether the call creates an object (`new T(…)`).
    pub(in crate::lang) constructor: bool,
}

impl<'t> CallSite<'t> {
    /// The node the handlers read the class from: the constructor's type, or the method call's
    /// receiver. `None` for an unqualified method call.
    pub(in crate::lang) fn target(&self) -> Option<Node<'t>> {
        if self.constructor {
            self.type_node
        } else {
            self.receiver
        }
    }
}

/// The receiver and method name of a method call, read without collecting its arguments
/// (for the cheap checks of ancestor and receiver chains).
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) struct MethodCall<'t> {
    /// The receiver (`a` in `a.m()`); `None` for an unqualified call.
    pub(in crate::lang) receiver: Option<Node<'t>>,
    /// The method-name node.
    pub(in crate::lang) name: Option<Node<'t>>,
}

/// A field access `owner.field`, `this.field` or `Owner.CONSTANT`.
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) struct FieldAccess<'t> {
    /// The owner expression (`this`, `Owner`, `a.b`).
    pub(in crate::lang) object: Option<Node<'t>>,
    /// The field-name node.
    pub(in crate::lang) field: Option<Node<'t>>,
}

/// How a JVM grammar spells calls, constructors, field accesses and declarations: the only place
/// the JVM handlers learn those node kinds.
///
/// It extends [`Grammar`] (the walk) and [`TaintSyntax`] (the security-use ascent of the
/// predictable-random rules), because the JVM handlers run inside both. The parts of a node
/// that a grammar lacks (a malformed tree) are `None` rather than a reason to reject the node,
/// so a handler sees the same node kinds whatever is missing.
///
/// # Examples
///
/// `JavaGrammar` is the implementation for tree-sitter-java. The unit test
/// `java_call_site_decomposes_calls_and_constructors` in `lang/java/syntax.rs` parses
/// `Cipher.getInstance("AES")` and `new SecretKeySpec(k, "AES")` and checks every field of the
/// two call sites; the trait is crate-private, so the example is a unit test, not a doctest.
pub(in crate::lang) trait JvmSyntax: Grammar + TaintSyntax {
    /// The call site of `n` when it is a method call or a constructor, with its arguments;
    /// `None` for any other node.
    fn call_site<'t>(n: Node<'t>, code: &'t str) -> Option<CallSite<'t>>;

    /// The receiver and method name of `n` when it is a method call (not a constructor);
    /// `None` for any other node. Cheaper than [`JvmSyntax::call_site`]. `code` is the file's
    /// source text: Kotlin tells a constructor from a call by the callee's name
    /// (`SecretKeySpec(…)`), where Java has a node kind of its own.
    fn method_call<'t>(n: Node<'t>, code: &str) -> Option<MethodCall<'t>>;

    /// The owner and field of `n` when it is a field access; `None` for any other node.
    fn field_access(n: Node<'_>) -> Option<FieldAccess<'_>>;

    /// Whether `n` is a simple name that refers to a variable (`key` in `cipher.init(mode,
    /// key)`), which a handler may rebind. Never true for the type of a constructor, even
    /// when the grammar spells both with one node kind.
    fn is_name(n: Node<'_>) -> bool;

    /// Whether `n` is a constant string literal written at the call (`"AES"`), as opposed to
    /// a value resolved from a name or an expression. A string with interpolation is not.
    fn is_string_literal(n: Node<'_>) -> bool;

    /// The items of the array that the expression `n` initializes (`"TLSv1.3"` in
    /// `new String[]{"TLSv1.3"}`); `None` when `n` has no array initializer. `code` is the
    /// file's source text: Kotlin builds arrays with calls (`arrayOf("TLSv1.3")`), known by
    /// name.
    fn array_items<'t>(n: Node<'t>, code: &str) -> Option<Vec<Node<'t>>>;

    /// Whether an ancestor walk that looks for an enclosing call (an assertion around an
    /// expression) stops at `n`: a statement block, a method, a lambda or a class.
    fn ends_expression_context(n: Node<'_>) -> bool;

    // The declaration view: classes, functions, variables and statements (`values`, `project`
    // and `random`). The Java mapping keeps tree-sitter-java's quirks for output identity; each
    // is named in the Java implementation.

    /// The class, interface or enum that `n` declares (a `Role::TypeDecl` node); `None` for
    /// any other node.
    fn class_decl(n: Node<'_>) -> Option<ClassDecl<'_>>;

    /// The variables declared by the field declarations written directly in the class body
    /// `body`, in source order (several per declaration in `int a, b;`). Members of nested
    /// classes are not included. Kotlin: the properties of the body; those of a companion
    /// object only if the grammar maps it onto the class (see [`ClassDecl`]).
    fn class_fields(body: Node<'_>) -> Vec<VariableDecl<'_>>;

    /// The class whose body directly declares the member `member` (a method, constructor or
    /// field declaration), when that is a class and not an interface, an enum or an anonymous
    /// class body. Kotlin: also an `object`; for a top-level member, the file facade.
    fn declaring_class(member: Node<'_>) -> Option<Node<'_>>;

    /// The method, constructor or lambda that `n` declares; `None` for any other node.
    fn function_decl(n: Node<'_>) -> Option<FunctionDecl<'_>>;

    /// The name nodes of the declared parameters of the method or constructor `function`, in
    /// order (a parameter without a name, such as Java's receiver parameter, is left out);
    /// `None` when it has no parameter list. Kotlin: the primary constructor's parameters for
    /// the class's constructor.
    fn parameter_names(function: Node<'_>) -> Option<Vec<Node<'_>>>;

    /// The modifiers of the declaration `decl` (a class, method, constructor or field
    /// declaration); none for a declaration without modifiers or any other node.
    fn modifiers(decl: Node<'_>, code: &str) -> Modifiers;

    /// The variable that the declarator `declarator` declares (`x = 1` in `int x = 1;`); `None`
    /// when `declarator` is not a declarator.
    fn variable_decl(declarator: Node<'_>) -> Option<VariableDecl<'_>>;

    /// Where the variable that `declarator` declares lives, with `declaration` the parent of
    /// that declarator, which [`JvmSyntax::variable_decl`] read (a separate call because
    /// `Node::parent` searches from the root, so the handlers ascend only after the declarator
    /// matched). Java reads the declaration (`field_declaration`, `local_variable_declaration`);
    /// Kotlin, whose `property_declaration` is both the declarator and the declaration, reads
    /// the container (a class body, the file or a block) and reports the property itself.
    fn variable_scope<'t>(declarator: Node<'t>, declaration: Node<'t>) -> VariableScope<'t>;

    /// The first variable that the local declaration statement `stmt` declares (`c` in
    /// `Cipher c = …, d;`); `None` for any other statement. Kotlin: a local `val`/`var`.
    fn local_declaration(stmt: Node<'_>) -> Option<VariableDecl<'_>>;

    /// The statements of the block `body` (a method body or a `try` block), in order and
    /// without comments. Kotlin: an expression body is one statement, which
    /// [`JvmSyntax::return_value`] then reads as returned.
    fn statements(body: Node<'_>) -> Vec<Node<'_>>;

    /// The expression that the statement `stmt` evaluates (`kg.init(256)` in
    /// `kg.init(256);`).
    fn statement_expression(stmt: Node<'_>) -> Option<Node<'_>>;

    /// The block of the `try` statement `stmt`; `None` for any other statement.
    fn try_body(stmt: Node<'_>) -> Option<Node<'_>>;

    /// Whether `n` is a `return` statement. Kotlin: also the single statement of an
    /// expression-bodied function, which has no `return`.
    fn is_return(n: Node<'_>) -> bool;

    /// The value that the `return` statement `ret` returns; `None` for a bare `return`.
    fn return_value(ret: Node<'_>) -> Option<Node<'_>>;

    /// The assignment expression `n` (`x = v`, `this.f += v`); `None` for any other node, a
    /// declarator included. Kotlin: `assignment`.
    fn assignment(n: Node<'_>) -> Option<Assignment<'_>>;

    /// Whether `n` is the receiver `this` (`this.key`, `this.init(…)`).
    fn is_this(n: Node<'_>) -> bool;

    /// Whether `n` is a class body: an enum entry's own body, or, nested in a method, an
    /// anonymous or local class, whose names belong to their own scopes.
    fn is_class_body(n: Node<'_>) -> bool;

    /// Whether `n` is an index expression (`buf[i]`).
    fn is_array_access(n: Node<'_>) -> bool;

    /// The constructor that `n` delegates to when it is an explicit constructor call (`this(…)`
    /// or `super(…)` as a constructor's statement); `None` for any other node. Kotlin: the
    /// delegation of a secondary constructor (`constructor(x) : this(x, 0)`).
    fn explicit_constructor_call(n: Node<'_>) -> Option<Delegation>;

    /// The method name of the method reference `n` (`make` in `Foo::make`); `None` for any
    /// other node, and when the reference names no method. Kotlin: `callable_reference`.
    fn method_reference_name(n: Node<'_>) -> Option<Node<'_>>;

    /// Whether `n` is the collection of a membership operator. Kotlin: `x in n`, `x !in n` and
    /// the `in n` branch of a `when`. Java has no such operator.
    fn is_membership_operand(_n: Node<'_>) -> bool {
        false
    }

    /// The name of the enum constant `n` (`AES` in `enum Alg { AES("AES") }`). Kotlin:
    /// `enum_entry`.
    fn enum_constant_name(n: Node<'_>) -> Option<Node<'_>>;

    /// Calls `bind` with each name that the node `n` itself binds in a method body (not its
    /// descendants): a declared name or an assigned simple name. Returns whether the body scan
    /// descends into `n`: false for a nested class body (as [`JvmSyntax::is_class_body`]),
    /// whose names belong to their own scopes. One call per node, so the scan reads each
    /// node's kind once.
    fn body_bindings<'t>(n: Node<'t>, bind: &mut impl FnMut(BodyBinding<'t>)) -> bool;

    /// The annotations written on the declaration `n`; empty for any other node.
    fn annotations(n: Node<'_>) -> Vec<Annotation<'_>>;

    /// The parameter name that the argument `arg` (one of [`CallSite::args`]) is passed to
    /// by name: `variant` in Kotlin's `Argon2(variant = v)`. `None` for a positional argument,
    /// and always for Java, which has no named arguments.
    fn argument_name<'t>(_arg: Node<'_>, _code: &'t str) -> Option<&'t str> {
        None
    }

    /// Whether a call may omit arguments that have a default value, so that a call without
    /// arguments may still supply values.
    const OPTIONAL_ARGUMENTS: bool = false;

    /// The default value and `vararg` of each of [`Self::parameter_names`]; empty when the
    /// language lets no caller name or omit arguments.
    fn parameter_extras(_function: Node<'_>) -> Vec<ParamExtra<'_>> {
        Vec::new()
    }

    /// The name each of the arguments of `call` is passed under (empty when none has one), and
    /// whether the last is a lambda after the parentheses, which goes to the last parameter.
    fn argument_labels<'t>(_call: Node<'_>, _code: &'t str) -> (Vec<Option<&'t str>>, bool) {
        (Vec::new(), false)
    }

    /// Whether `n` is a property accessor with a body of its own (Kotlin `get() = …`).
    fn is_accessor(_n: Node<'_>) -> bool {
        false
    }

    /// The class whose constructor the method reference `n` may name (`C::new`, Kotlin `::C`).
    fn constructor_reference<'t>(n: Node<'_>, code: &'t str) -> Option<&'t str>;

    /// The primary constructor of the class declaration `class_node`, when the language has
    /// one (Kotlin `class A(val k: Key)`). `None` for Java and for Kotlin classes without a
    /// primary constructor.
    fn primary_constructor<'t>(
        _class_node: Node<'t>,
        _code: &str,
    ) -> Option<PrimaryConstructor<'t>> {
        None
    }

    /// Whether the constructor node `function` is an initializer block (`init {}`) belonging
    /// to its class's primary constructor rather than a constructor declaration of its own.
    fn is_primary_initializer(_function: Node<'_>) -> bool {
        false
    }
}
