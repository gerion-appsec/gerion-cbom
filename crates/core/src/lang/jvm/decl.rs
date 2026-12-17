// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The declaration view of a JVM grammar: the shapes of classes, functions, variables and
//! statements that the value tracking (`values`), the project facts (`project`) and the
//! predictable-random rules (`random`) read through [`JvmSyntax`](super::JvmSyntax).
//!
//! Each struct is filled once by the grammar and borrows its nodes from the parsed tree. A part
//! that the source lacks, or that a malformed tree lost, is `None`; the handlers decide what a
//! missing part means, as they did when they read the fields themselves.
//!
//! The Java mapping is in `lang/java/syntax.rs`. The notes on Kotlin say how a Kotlin grammar is
//! expected to fill the same view; none of it is implemented yet.

use tree_sitter::Node;

/// A class, interface or enum declaration (the walk's `Role::TypeDecl`).
///
/// Kotlin: `class_declaration` (classes, interfaces and enum classes) and `object_declaration`.
/// A `companion object` is a nested declaration whose members are the outer class's static
/// members, so a Kotlin grammar maps them onto the outer class (or reports the companion as a
/// class of its own, `Outer.Companion`, as Java sees it).
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) struct ClassDecl<'t> {
    /// The declared name; `None` when the tree lost it.
    pub(in crate::lang) name: Option<Node<'t>>,
    /// The body whose members [`JvmSyntax::class_fields`](super::JvmSyntax::class_fields)
    /// reads.
    pub(in crate::lang) body: Option<Node<'t>>,
    /// The superclass type (`Base` in `class A extends Base`), the target of `super(…)`.
    /// Kotlin: the delegation specifier that calls a constructor (`: Base(x)`).
    pub(in crate::lang) superclass: Option<Node<'t>>,
    /// Whether the declaration is a class, whose methods and fields value tracking keys:
    /// false for an interface or an enum. Kotlin: true for a class and an `object`.
    pub(in crate::lang) class: bool,
}

/// What a function declaration declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::lang) enum FunctionKind {
    /// A named method. Kotlin: a `function_declaration`, also at the top level of a file (the
    /// file facade `FooKt`).
    Method,
    /// A constructor. Kotlin: a secondary constructor; the primary constructor and the `init {}`
    /// blocks together play the role of a Java constructor's body.
    Constructor,
    /// A lambda, which a `return` inside it does not leave the enclosing method through.
    /// Kotlin: `lambda_literal` and `anonymous_function`.
    Lambda,
}

/// A method, constructor or lambda.
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) struct FunctionDecl<'t> {
    /// What the declaration declares.
    pub(in crate::lang) kind: FunctionKind,
    /// The name of a method (and of a Java constructor); `None` for a lambda.
    pub(in crate::lang) name: Option<Node<'t>>,
    /// The body: a block, or the expression of an expression lambda. Kotlin: the block or the
    /// expression of an expression-bodied function (`fun f() = expr`).
    pub(in crate::lang) body: Option<Node<'t>>,
}

/// The modifiers of a declaration that value tracking and the project facts read.
///
/// Java reads them as whitespace-separated words of the `modifiers` text, so an annotation's
/// text never matches but `public` after an annotation does. Kotlin: no visibility modifier means
/// `public`; `val` is `final_`; members of an `object` or a `companion object` and top-level
/// declarations are `static_`; `const` implies both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::lang) struct Modifiers {
    /// `public`.
    pub(in crate::lang) public: bool,
    /// `protected`.
    pub(in crate::lang) protected: bool,
    /// `private`.
    pub(in crate::lang) private: bool,
    /// `static`.
    pub(in crate::lang) static_: bool,
    /// `final`.
    pub(in crate::lang) final_: bool,
}

/// Where the variables of a declaration live.
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) enum VariableScope<'t> {
    /// A field; the node is the whole field declaration, which holds the modifiers and whose
    /// class [`JvmSyntax::declaring_class`](super::JvmSyntax::declaring_class) finds. Kotlin: a
    /// `property_declaration` of a class, `object` or file.
    Field(Node<'t>),
    /// A local variable of a method body (a `for` initialiser included).
    Local,
    /// Any other declarator (an interface constant).
    Other,
}

/// One declared variable: `x = 1` in `int x = 1, y;`. Where it lives is a property of the
/// declaration around it ([`JvmSyntax::variable_scope`](super::JvmSyntax::variable_scope)).
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) struct VariableDecl<'t> {
    /// The variable name; `None` when the tree lost it.
    pub(in crate::lang) name: Option<Node<'t>>,
    /// The initialiser, if any.
    pub(in crate::lang) value: Option<Node<'t>>,
}

/// An assignment `left = right`, compound operators (`+=`) included.
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) struct Assignment<'t> {
    /// The target: a name, a field access or an array access.
    pub(in crate::lang) left: Option<Node<'t>>,
    /// The assigned value.
    pub(in crate::lang) right: Option<Node<'t>>,
}

/// The constructor an explicit constructor call (`this(…)`, `super(…)`) delegates to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::lang) enum Delegation {
    /// `this(…)`: another constructor of the same class.
    This,
    /// `super(…)` (also `outer.super(…)`): a constructor of the superclass.
    Super,
}

/// A name that a node of a method body binds, for the scan of assigned and declared names.
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) enum BodyBinding<'t> {
    /// The simple name is written after its declaration (`x = …`, `x += …`, `x++`).
    Assigned(Node<'t>),
    /// The name is declared: a local, a lambda, `catch`, `for` or resource parameter, or a
    /// pattern variable.
    Declared(Node<'t>),
}

/// An annotation written on a declaration.
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) struct Annotation<'t> {
    /// The whole annotation, whose text holds its arguments.
    pub(in crate::lang) node: Node<'t>,
    /// The annotation's type name (`SuppressWarnings`, `a.b.Suppress`).
    pub(in crate::lang) name: Option<Node<'t>>,
}

/// A parameter of a class's primary constructor (Kotlin `class A(private val alg: String, n: Int)`).
#[derive(Clone, Copy, Debug)]
pub(in crate::lang) struct PrimaryParam<'t> {
    /// The parameter name node.
    pub(in crate::lang) name: Node<'t>,
    /// When the parameter also declares a class property (`val` or `var`), its modifiers
    /// (`final_` for `val`, `private` for `private val`/`private var`); `None` for a plain
    /// parameter that is not a field.
    pub(in crate::lang) property: Option<Modifiers>,
    pub(in crate::lang) extra: ParamExtra<'t>,
}

/// What lets a caller omit or repeat the argument of a parameter (Kotlin).
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::lang) struct ParamExtra<'t> {
    /// The default value after `=`, if any.
    pub(in crate::lang) default_value: Option<Node<'t>>,
    pub(in crate::lang) vararg: bool,
}

/// A class's primary constructor (Kotlin `class A private constructor(...)`).
#[derive(Clone, Debug)]
pub(in crate::lang) struct PrimaryConstructor<'t> {
    /// The `primary_constructor` node, whose start byte identifies the constructor for `init`
    /// blocks and field writes.
    pub(in crate::lang) node: Node<'t>,
    /// Constructor visibility (`public`, `protected`, `private`), taking a `private` enclosing
    /// class into account.
    pub(in crate::lang) modifiers: Modifiers,
    /// Whether the class is a data class, whose `copy` also calls this constructor.
    pub(in crate::lang) data: bool,
    /// The declared parameters, in source order.
    pub(in crate::lang) params: Vec<PrimaryParam<'t>>,
}
