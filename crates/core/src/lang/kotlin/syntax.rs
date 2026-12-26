// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! How the shared walk and the JVM handlers read the fwcd Kotlin grammar
//! (`tree-sitter-kotlin-codanna`, fwcd `d6af96d`): the node-kind roles and literals
//! ([`Grammar`]), how a value flows up to its security use ([`TaintSyntax`]), and the call and
//! declaration views of the JVM handlers ([`JvmSyntax`]).
//!
//! The grammar has almost no fields, so calls, navigation, arguments and binary expressions are
//! read by child position. Its shapes differ from Java's in ways the view hides:
//!
//! - A call is `call_expression(callee, call_suffix)`. A constructor has no keyword: a call is a
//!   constructor when the last segment of its callee starts with an upper-case letter
//!   (`SecretKeySpec(…)`, `KeyGenParameterSpec.Builder(…)`), and the callee is then the type.
//! - Arguments sit in `value_argument` wrappers (also named `name = value`); a trailing lambda is
//!   the last argument.
//! - A member access is `navigation_expression(object, navigation_suffix(name))`, the same node
//!   for a field and for a called method; the walk's field-access hook skips the callee of a
//!   call (the Kotlin frontend tracks it), and [`JvmSyntax::field_access`] is asked only about
//!   expressions that are not callees.
//! - `property_declaration` is both the declarator and the declaration of a property. A string
//!   with `$name` or `${…}` is a template, not a literal.

use crate::lang::jvm::{
    Annotation, Assignment, BodyBinding, CallSite, ClassDecl, Delegation, FieldAccess,
    FunctionDecl, FunctionKind, JvmSyntax, MethodCall, Modifiers, ParamExtra, PrimaryConstructor,
    PrimaryParam, VariableDecl, VariableScope,
};
use crate::lang::semantic::{
    ArgPos, ForEachParts, Grammar, Role, Step, TaintSyntax, Value, fold_jvm,
};
use tree_sitter::Node;

/// The [`Grammar`] of the fwcd Kotlin grammar.
#[derive(Clone, Copy, Debug)]
pub(crate) struct KotlinGrammar;

/// Calls that build a collection from their arguments (`arrayOf("TLSv1.3")`), read as the
/// items of an array initializer.
pub(in crate::lang) const COLLECTION_BUILDERS: &[&str] = &[
    "arrayOf",
    "listOf",
    "setOf",
    "mutableListOf",
    "mutableSetOf",
    "arrayListOf",
];

impl Grammar for KotlinGrammar {
    /// `if_expression` and `when_expression` are branches (their bindings merge as Java's
    /// `if`); the Kotlin frontend gives an `if`/`when` used as a value the set of its branch
    /// literals. `string_literal` is evaluated by the frontend, which folds templates.
    fn role(kind: &str) -> Role {
        match kind {
            "import_header" => Role::Import,
            "package_header" => Role::Package,
            "class_declaration" | "object_declaration" => Role::TypeDecl,
            "function_declaration" | "secondary_constructor" | "anonymous_initializer" => {
                Role::Function
            }
            "lambda_literal" | "anonymous_function" => Role::Lambda,
            "statements" => Role::Block,
            "for_statement" => Role::ForEach,
            "if_expression" | "when_expression" | "while_statement" | "do_while_statement"
            | "try_expression" => Role::Branch,
            "simple_identifier" | "type_identifier" | "interpolated_identifier" => Role::Identifier,
            "integer_literal" => Role::IntegerLit,
            "additive_expression" | "multiplicative_expression" | "infix_expression" => {
                Role::Binary
            }
            "value_arguments" => Role::Arguments,
            // A `long_literal` (`3L`) or `unsigned_literal` (`2U`, `3UL`) wraps the integer it
            // has the value of.
            "parenthesized_expression"
            | "interpolated_expression"
            | "long_literal"
            | "unsigned_literal" => Role::Parenthesized,
            "value_argument" => Role::Keyword,
            "as_expression" => Role::Cast,
            "navigation_expression" => Role::FieldAccess,
            "call_expression" => Role::Call,
            "property_declaration" | "assignment" => Role::Assignment,
            "string_literal"
            | "jump_expression"
            | "postfix_expression"
            | "prefix_expression"
            | "parameter"
            | "class_parameter"
            | "enum_entry"
            | "callable_reference"
            | "constructor_delegation_call"
            | "delegation_specifier" => Role::Specific,
            _ => Role::Other,
        }
    }

    /// A decimal literal with its `_` separators removed (a `long_literal` wraps one). `0` is
    /// `Some(0)`; a literal above `u32::MAX` has no value.
    fn integer(n: Node<'_>, code: &str) -> Option<u32> {
        text(n, code).replace('_', "").parse().ok()
    }

    /// The text between the quotes (one or three) of a string without templates, escapes kept
    /// as written; a template is [`Value::Unknown`] here (the frontend folds it).
    fn string(n: Node<'_>, code: &str) -> Value {
        if is_template(n) {
            return Value::Unknown;
        }
        let text = text(n, code);
        if text.starts_with('"') {
            Value::Literal(text.trim_matches('"').into())
        } else {
            Value::Unknown
        }
    }

    /// The `consequence` and `alternative` of an `if_expression`.
    fn conditional_branches(n: Node<'_>) -> [Option<Node<'_>>; 2] {
        [
            n.child_by_field_name("consequence"),
            n.child_by_field_name("alternative"),
        ]
    }

    /// `for (<name> in <iterable>) <body>`; a destructuring loop variable has no name.
    fn for_each(n: Node<'_>) -> ForEachParts<'_> {
        let mut parts = ForEachParts::default();
        let mut c = n.walk();
        for child in n.named_children(&mut c) {
            match child.kind() {
                "variable_declaration" if parts.name.is_none() => {
                    parts.name = child.named_child(0);
                }
                "control_structure_body" => parts.body = Some(child),
                "annotation" | "multi_variable_declaration" | "variable_declaration" => {}
                _ if is_comment(child) => {}
                _ if parts.iterable.is_none() => parts.iterable = Some(child),
                _ => {}
            }
        }
        parts
    }

    /// Java's folding, with Kotlin's infix shift `shl` read as `<<`.
    fn fold(left: &Value, op: &str, right: &Value) -> Value {
        fold_jvm(left, if op == "shl" { "<<" } else { op }, right)
    }

    /// The operands are the first and last named children; the operator is the anonymous token
    /// between them (`+`, `*`), or the named infix function (`shl`).
    fn binary_parts(n: Node<'_>) -> Option<[Node<'_>; 3]> {
        let operands = named(n);
        let (&left, &right) = (operands.first()?, operands.last()?);
        if left == right {
            return None;
        }
        let op = if n.kind() == "infix_expression" {
            *operands.get(1)?
        } else {
            let mut c = n.walk();
            n.children(&mut c).find(|t| !t.is_named())?
        };
        Some([left, op, right])
    }

    /// `<value> as <type>` (`as?` included). A simple type is its name, which has a value.
    fn cast_parts(n: Node<'_>) -> [Option<Node<'_>>; 2] {
        let parts = named(n);
        let ty = parts.last().map(|ty| match named(*ty).as_slice() {
            [name] if ty.kind() == "user_type" => *name,
            _ => *ty,
        });
        [parts.first().copied(), ty]
    }

    /// The value of a `value_argument`: its last named child, after `name =` or `*`.
    fn keyword_value(n: Node<'_>) -> Option<Node<'_>> {
        argument_value(n)
    }

    /// The object of a `navigation_expression`: its first named child.
    fn member_object(n: Node<'_>) -> Option<Node<'_>> {
        n.named_child(0).filter(|o| !is_comment(*o))
    }

    /// The arguments of a call (`call_expression`), a delegation (`this(…)`), an enum entry or
    /// an annotation, out of their `value_argument` wrappers, then a trailing lambda.
    fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
        let holder = if call.kind() == "call_expression" {
            match child_of_kind(call, "call_suffix") {
                Some(suffix) => suffix,
                None => return Vec::new(),
            }
        } else {
            call
        };
        let mut args = Vec::new();
        let mut c = holder.walk();
        for child in holder.named_children(&mut c) {
            match child.kind() {
                "value_arguments" => {
                    let mut ac = child.walk();
                    args.extend(
                        child
                            .named_children(&mut ac)
                            .filter(|a| a.kind() == "value_argument")
                            .filter_map(argument_value),
                    );
                }
                "annotated_lambda" => args.extend(child_of_kind(child, "lambda_literal")),
                _ => {}
            }
        }
        args
    }
}

/// The text of `n`.
fn text<'t>(n: Node<'_>, code: &'t str) -> &'t str {
    &code[n.byte_range()]
}

/// Whether `n` is a `line_comment` or a `multiline_comment`.
fn is_comment(n: Node<'_>) -> bool {
    matches!(n.kind(), "line_comment" | "multiline_comment")
}

/// The named children of `n`, comments left out.
fn named(n: Node<'_>) -> Vec<Node<'_>> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|c| !is_comment(*c))
        .collect()
}

/// The first named child of `n` of kind `kind`.
pub(in crate::lang) fn child_of_kind<'t>(n: Node<'t>, kind: &str) -> Option<Node<'t>> {
    let mut c = n.walk();
    n.named_children(&mut c).find(|c| c.kind() == kind)
}

/// Whether `n` has an anonymous child token `token` (`interface`, `enum`, `this`, `=`).
pub(in crate::lang) fn has_token(n: Node<'_>, token: &str) -> bool {
    let mut c = n.walk();
    n.children(&mut c)
        .any(|t| !t.is_named() && t.kind() == token)
}

/// Whether the string literal `n` has a template part (`$name` or `${…}`).
fn is_template(n: Node<'_>) -> bool {
    let mut c = n.walk();
    n.named_children(&mut c).any(|p| {
        matches!(
            p.kind(),
            "interpolated_identifier" | "interpolated_expression"
        )
    })
}

/// The value of a `value_argument`: its last named child that is not a comment.
fn argument_value(arg: Node<'_>) -> Option<Node<'_>> {
    named(arg).last().copied()
}

/// The member name of a `navigation_expression` (`getInstance` in `Cipher.getInstance`); `None`
/// for `::class` or a missing suffix.
fn member_name(nav: Node<'_>) -> Option<Node<'_>> {
    let suffix = child_of_kind(nav, "navigation_suffix")?;
    child_of_kind(suffix, "simple_identifier")
}

/// Whether `name` names a type by Kotlin's convention: it starts with an upper-case letter.
fn is_type_name(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_uppercase)
}

/// What a `call_expression` calls.
enum Callee<'t> {
    /// A method or function: the receiver (`None` when unqualified) and the name (`None` when
    /// the callee is another expression, such as `f()()`).
    Method {
        receiver: Option<Node<'t>>,
        name: Option<Node<'t>>,
    },
    /// A constructor; the node is the whole callee, the type (`SecretKeySpec`,
    /// `KeyGenParameterSpec.Builder`, `javax.crypto.spec.SecretKeySpec`).
    Constructor(Node<'t>),
}

/// What the `call_expression` `call` calls; `None` for any other node.
fn callee<'t>(call: Node<'t>, code: &str) -> Option<Callee<'t>> {
    if call.kind() != "call_expression" {
        return None;
    }
    let Some(callee) = call.named_child(0) else {
        return Some(Callee::Method {
            receiver: None,
            name: None,
        });
    };
    Some(match callee.kind() {
        "navigation_expression" => {
            let name = member_name(callee);
            if name.is_some_and(|n| is_type_name(text(n, code))) {
                Callee::Constructor(callee)
            } else {
                Callee::Method {
                    receiver: KotlinGrammar::member_object(callee),
                    name,
                }
            }
        }
        "simple_identifier" if is_type_name(text(callee, code)) => Callee::Constructor(callee),
        "simple_identifier" => Callee::Method {
            receiver: None,
            name: Some(callee),
        },
        _ => Callee::Method {
            receiver: None,
            name: None,
        },
    })
}

/// The value of a `property_declaration`: the named child after `=` (none for a delegated
/// `by …` property or a declaration without an initializer).
pub(in crate::lang) fn property_value(n: Node<'_>) -> Option<Node<'_>> {
    let mut c = n.walk();
    let mut after_equals = false;
    for child in n.children(&mut c) {
        if after_equals && child.is_named() && !is_comment(child) {
            return Some(child);
        }
        if !child.is_named() && child.kind() == "=" {
            after_equals = true;
        }
    }
    None
}

/// The variable of a `property_declaration`; a destructuring declaration (`val (a, b) = p`)
/// has no single name.
fn property(n: Node<'_>) -> VariableDecl<'_> {
    VariableDecl {
        name: child_of_kind(n, "variable_declaration").and_then(|v| v.named_child(0)),
        value: property_value(n),
    }
}

/// The target of an `assignment`: the name of `x = …`, or the `directly_assignable_expression`
/// itself for `o.f = …` and `buf[i] = …`.
fn assignment_target(n: Node<'_>) -> Option<Node<'_>> {
    let target = n.named_child(0)?;
    if target.kind() != "directly_assignable_expression" {
        return Some(target);
    }
    match named(target).as_slice() {
        [single] => Some(*single),
        _ => Some(target),
    }
}

/// Whether the `function_body` `body` is an expression body (`= expr`).
pub(in crate::lang) fn is_expression_body(body: Node<'_>) -> bool {
    body.kind() == "function_body" && has_token(body, "=")
}

/// The outer declaration whose body directly holds the member `member`: a class, an `object`,
/// a `companion object` or an object expression; `None` at the top level.
fn container(member: Node<'_>) -> Option<Node<'_>> {
    member
        .parent()
        .filter(|b| matches!(b.kind(), "class_body" | "enum_class_body"))
        .and_then(|b| b.parent())
}

/// The variable names a destructuring or single declaration binds.
fn declared_names<'t>(decl: Node<'t>, bind: &mut impl FnMut(BodyBinding<'t>)) {
    match decl.kind() {
        "variable_declaration" => {
            if let Some(name) = decl.named_child(0) {
                bind(BodyBinding::Declared(name));
            }
        }
        "multi_variable_declaration" => {
            let mut c = decl.walk();
            for v in decl.named_children(&mut c) {
                declared_names(v, bind);
            }
        }
        _ => {}
    }
}

/// Expressions through which a value flows unchanged into its parent.
const PASS_THROUGH: &[&str] = &[
    "additive_expression",
    "multiplicative_expression",
    "infix_expression",
    "parenthesized_expression",
    "as_expression",
    "navigation_expression",
    "indexing_expression",
    "prefix_expression",
    "postfix_expression",
    "elvis_expression",
    "string_literal",
    "interpolated_expression",
    "value_argument",
    "control_structure_body",
];

/// Calls whose result is made of their trailing lambda's results: the array and list builders
/// (`CharArray(n) { … }`) and the mapping functions.
const LAMBDA_COLLECTORS: &[&str] = &[
    "map",
    "mapIndexed",
    "joinToString",
    "List",
    "MutableList",
    "Array",
    "CharArray",
    "ByteArray",
    "IntArray",
];

/// Whether the `call_expression` `call` is one of [`LAMBDA_COLLECTORS`], by its callee's
/// simple or member name.
fn collects_lambda_results(call: Node<'_>, code: &str) -> bool {
    let name = match callee(call, code) {
        Some(
            Callee::Method {
                name: Some(name), ..
            }
            | Callee::Constructor(name),
        ) => name,
        _ => return false,
    };
    let name = text(name, code);
    LAMBDA_COLLECTORS.contains(&name.rsplit('.').next().unwrap_or(name))
}

/// Methods that return their argument or receiver re-encoded or converted (`toByte()`).
const RE_ENCODINGS: &[&str] = &[
    "valueOf",
    "toString",
    "toHexString",
    "toUnsignedString",
    "toCharArray",
    "getBytes",
    "toByteArray",
    "encodeToByteArray",
    "decodeToString",
    "charAt",
    "encode",
    "encodeToString",
    "format",
    "toUpperCase",
    "toLowerCase",
    "uppercase",
    "lowercase",
    "substring",
    "joinToString",
    "toByte",
    "toChar",
    "toShort",
    "toInt",
    "toLong",
    "toUByte",
];

/// Classes whose constructor re-encodes its argument: `String(chars)`.
const RE_ENCODING_TYPES: &[&str] = &["String", "BigInteger"];

/// The store target of `left = value`: a name (local) or a member (`this.f`, `o.f`), through an
/// index (`buf[i] = value` stores in `buf`).
fn assignment_store<'t>(left: Node<'t>, code: &'t str) -> Step<'t> {
    match left.kind() {
        "simple_identifier" => Step::Store {
            name: text(left, code),
            local: true,
        },
        "directly_assignable_expression" => {
            let parts = named(left);
            match (parts.first(), parts.last()) {
                (Some(object), Some(suffix)) if suffix.kind() == "indexing_suffix" => {
                    if object.kind() == "simple_identifier" {
                        Step::Store {
                            name: text(*object, code),
                            local: true,
                        }
                    } else {
                        Step::Stop
                    }
                }
                (Some(_), Some(suffix)) if suffix.kind() == "navigation_suffix" => {
                    match child_of_kind(*suffix, "simple_identifier") {
                        Some(field) => Step::Store {
                            name: text(field, code),
                            local: false,
                        },
                        None => Step::Stop,
                    }
                }
                _ => Step::Stop,
            }
        }
        _ => Step::Stop,
    }
}

impl TaintSyntax for KotlinGrammar {
    /// A property or assignment stores the value on its value side; an argument is positional
    /// among its call's `value_argument`s; a re-encoding method passes its receiver on; an `if`
    /// passes its branches but not its condition; a comparison or logical operator stops.
    fn step<'t>(parent: Node<'t>, cur: Node<'t>, code: &'t str) -> Step<'t> {
        match parent.kind() {
            "property_declaration" => {
                let variable = property(parent);
                if variable.value != Some(cur) {
                    return Step::Stop;
                }
                match variable.name {
                    Some(name) => Step::Store {
                        name: text(name, code),
                        local: true,
                    },
                    None => Step::Stop,
                }
            }
            "assignment" => {
                if named(parent).last() != Some(&cur) {
                    return Step::Stop;
                }
                match parent.named_child(0) {
                    Some(left) => match assignment_target(parent) {
                        Some(target) if target.kind() == "simple_identifier" => {
                            assignment_store(target, code)
                        }
                        _ => assignment_store(left, code),
                    },
                    None => Step::Stop,
                }
            }
            "value_arguments" => {
                let Some(call) = parent.parent().and_then(|p| {
                    if p.kind() == "call_suffix" {
                        p.parent()
                    } else {
                        Some(p)
                    }
                }) else {
                    return Step::Stop;
                };
                let mut c = parent.walk();
                match parent.named_children(&mut c).position(|a| a == cur) {
                    Some(index) => Step::Call {
                        call,
                        at: Some(ArgPos::Positional(index)),
                    },
                    None => Step::Stop,
                }
            }
            "jump_expression" if has_token(parent, "return") || has_token(parent, "return@") => {
                Step::Return(parent)
            }
            "function_body" if is_expression_body(parent) => Step::Return(parent),
            // `List(n) { chars.random() }`, `(1..n).map { … }`: the last statement of a trailing
            // lambda flows into the result of a call that collects the lambda's results.
            "statements"
                if named(parent).last() == Some(&cur)
                    && parent
                        .parent()
                        .is_some_and(|l| l.kind() == "lambda_literal") =>
            {
                Step::Flow(parent)
            }
            "lambda_literal" if cur.kind() == "statements" => Step::Flow(parent),
            "annotated_lambda" => Step::Flow(parent),
            "call_suffix" if cur.kind() == "annotated_lambda" => match parent.parent() {
                Some(call) if collects_lambda_results(call, code) => Step::Flow(call),
                _ => Step::Stop,
            },
            // `sb.toString()`: the receiver flows into a re-encoding method's result.
            "call_expression" => {
                if parent.named_child(0) == Some(cur) && Self::re_encodes(parent, code) {
                    Step::Flow(parent)
                } else {
                    Step::Stop
                }
            }
            "if_expression" => {
                if parent.child_by_field_name("condition") == Some(cur) {
                    Step::Stop
                } else {
                    Step::Flow(parent)
                }
            }
            kind if PASS_THROUGH.contains(&kind) => Step::Flow(parent),
            _ => Step::Stop,
        }
    }

    /// A method in the re-encoding table, by name, or `String(…)`/`BigInteger(…)`, by the
    /// simple name of the type.
    fn re_encodes(call: Node<'_>, code: &str) -> bool {
        let (name, names) = match callee(call, code) {
            Some(Callee::Method {
                name: Some(name), ..
            }) => (name, RE_ENCODINGS),
            Some(Callee::Constructor(ty)) => (ty, RE_ENCODING_TYPES),
            _ => return false,
        };
        let name = text(name, code);
        names.contains(&name.rsplit('.').next().unwrap_or(name))
    }

    fn passes_through(kind: &str) -> bool {
        PASS_THROUGH.contains(&kind)
    }
}

impl JvmSyntax for KotlinGrammar {
    /// A `call_expression`: a method call (`receiver.name(…)`, `name(…)`) or, by the
    /// capitalisation rule, a constructor whose type is the whole callee.
    fn call_site<'t>(n: Node<'t>, code: &'t str) -> Option<CallSite<'t>> {
        let site = match callee(n, code)? {
            Callee::Method { receiver, name } => CallSite {
                node: n,
                receiver,
                type_node: None,
                name,
                method: name.map_or("", |m| text(m, code)),
                args: Self::arguments(n),
                constructor: false,
            },
            Callee::Constructor(ty) => CallSite {
                node: n,
                receiver: None,
                type_node: Some(ty),
                name: None,
                method: "",
                args: Self::arguments(n),
                constructor: true,
            },
        };
        Some(site)
    }

    /// A `call_expression` that is not a constructor.
    fn method_call<'t>(n: Node<'t>, code: &str) -> Option<MethodCall<'t>> {
        match callee(n, code)? {
            Callee::Method { receiver, name } => Some(MethodCall { receiver, name }),
            Callee::Constructor(_) => None,
        }
    }

    /// A `navigation_expression` (`Owner.CONSTANT`, `this.key`), or the target of an
    /// assignment to a member (`this.key = …`). The callee of a call has the same shape; the
    /// handlers never ask about one, and the frontend skips it in the walk.
    fn field_access(n: Node<'_>) -> Option<FieldAccess<'_>> {
        match n.kind() {
            "navigation_expression" => {}
            "directly_assignable_expression"
                if named(n)
                    .last()
                    .is_some_and(|s| s.kind() == "navigation_suffix") => {}
            _ => return None,
        }
        Some(FieldAccess {
            object: Self::member_object(n),
            field: member_name(n),
        })
    }

    /// A `simple_identifier` that is not the callee of a call: a constructor's type and a
    /// function name are spelled with the same kind. Reads the parent.
    fn is_name(n: Node<'_>) -> bool {
        n.kind() == "simple_identifier"
            && !n
                .parent()
                .is_some_and(|p| p.kind() == "call_expression" && p.named_child(0) == Some(n))
    }

    /// A `string_literal` without templates (raw strings included).
    fn is_string_literal(n: Node<'_>) -> bool {
        n.kind() == "string_literal" && !is_template(n)
    }

    /// The arguments of `arrayOf(…)`, `listOf(…)` and the other collection builders.
    fn array_items<'t>(n: Node<'t>, code: &str) -> Option<Vec<Node<'t>>> {
        is_collection_builder(n, code).then(|| Self::arguments(n))
    }

    fn ends_expression_context(n: Node<'_>) -> bool {
        matches!(
            n.kind(),
            "statements"
                | "function_declaration"
                | "lambda_literal"
                | "class_declaration"
                | "object_declaration"
        )
    }

    /// `class_declaration` (a class; an interface or an `enum class` is not one) and
    /// `object_declaration` (a class). A `companion object` is not a declaration of its own:
    /// its members belong to the outer class, as Java sees `const val` there. The superclass is
    /// the type of the first delegation specifier that calls a constructor (`: Base(x)`).
    fn class_decl(n: Node<'_>) -> Option<ClassDecl<'_>> {
        let class = match n.kind() {
            "class_declaration" => !has_token(n, "interface") && !has_token(n, "enum"),
            "object_declaration" => true,
            _ => return None,
        };
        let mut decl = ClassDecl {
            name: None,
            body: None,
            superclass: None,
            class,
        };
        let mut c = n.walk();
        for child in n.named_children(&mut c) {
            match child.kind() {
                "type_identifier" if decl.name.is_none() => decl.name = Some(child),
                "class_body" | "enum_class_body" => decl.body = Some(child),
                "delegation_specifier" if decl.superclass.is_none() => {
                    decl.superclass = child_of_kind(child, "constructor_invocation")
                        .and_then(|i| child_of_kind(i, "user_type"));
                }
                _ => {}
            }
        }
        Some(decl)
    }

    /// The properties of the body, then those of its `companion object` bodies, in source
    /// order. Properties of the primary constructor (`class A(val k: Key)`) are not included.
    fn class_fields(body: Node<'_>) -> Vec<VariableDecl<'_>> {
        let mut fields = Vec::new();
        let mut c = body.walk();
        for member in body.named_children(&mut c) {
            match member.kind() {
                "property_declaration" => fields.push(property(member)),
                "companion_object" => {
                    if let Some(inner) = child_of_kind(member, "class_body") {
                        fields.extend(Self::class_fields(inner));
                    }
                }
                _ => {}
            }
        }
        fields
    }

    /// The class or `object` whose body declares `member`; for a member of a `companion
    /// object`, the outer class. `None` for an interface, an `enum class`, an object expression
    /// and the top level (the file facade is not a class here).
    fn declaring_class(member: Node<'_>) -> Option<Node<'_>> {
        let mut owner = container(member)?;
        if owner.kind() == "companion_object" {
            owner = container(owner)?;
        }
        Self::class_decl(owner)
            .is_some_and(|c| c.class)
            .then_some(owner)
    }

    /// `function_declaration` (a method; its body is the `function_body`, an expression body
    /// included), `secondary_constructor` and `anonymous_initializer` (constructors; the body is
    /// the node itself, so a delegation `: this(…)` is its first statement), `lambda_literal` and
    /// `anonymous_function` (lambdas).
    fn function_decl(n: Node<'_>) -> Option<FunctionDecl<'_>> {
        let (kind, name, body) = match n.kind() {
            "function_declaration" => (
                FunctionKind::Method,
                child_of_kind(n, "simple_identifier"),
                child_of_kind(n, "function_body"),
            ),
            "secondary_constructor" | "anonymous_initializer" => {
                (FunctionKind::Constructor, None, Some(n))
            }
            "lambda_literal" => (FunctionKind::Lambda, None, Some(n)),
            "anonymous_function" => (
                FunctionKind::Lambda,
                None,
                child_of_kind(n, "function_body"),
            ),
            _ => return None,
        };
        Some(FunctionDecl { kind, name, body })
    }

    /// The names of the `parameter`s of a function or secondary constructor, of the
    /// `variable_declaration`s of a lambda, and for an `init {}` block the parameters of the
    /// primary constructor (read through the class).
    fn parameter_names(function: Node<'_>) -> Option<Vec<Node<'_>>> {
        let (list, item) = match function.kind() {
            "anonymous_initializer" => {
                let class = container(function)?;
                (
                    child_of_kind(class, "primary_constructor")?,
                    "class_parameter",
                )
            }
            "lambda_literal" => (
                child_of_kind(function, "lambda_parameters")?,
                "variable_declaration",
            ),
            _ => (
                child_of_kind(function, "function_value_parameters")?,
                "parameter",
            ),
        };
        let mut c = list.walk();
        Some(
            list.named_children(&mut c)
                .filter(|p| p.kind() == item)
                .filter_map(|p| child_of_kind(p, "simple_identifier"))
                .collect(),
        )
    }

    /// Kotlin's modifiers mapped onto Java's: no visibility (or `internal`) is `public`; a `val`
    /// or `const` property is `final`; a member of an `object` or a `companion object`, a `const`
    /// and a top-level declaration are `static` (reads the parents).
    fn modifiers(decl: Node<'_>, code: &str) -> Modifiers {
        let mut modifiers = Modifiers::default();
        let mut visibility = false;
        if let Some(list) = child_of_kind(decl, "modifiers") {
            let mut c = list.walk();
            for m in list.named_children(&mut c) {
                match (m.kind(), text(m, code)) {
                    ("visibility_modifier", "public" | "internal") => {
                        modifiers.public = true;
                        visibility = true;
                    }
                    ("visibility_modifier", "protected") => {
                        modifiers.protected = true;
                        visibility = true;
                    }
                    ("visibility_modifier", "private") => {
                        modifiers.private = true;
                        visibility = true;
                    }
                    ("property_modifier", "const") => {
                        modifiers.static_ = true;
                        modifiers.final_ = true;
                    }
                    _ => {}
                }
            }
        }
        if !visibility {
            modifiers.public = true;
        }
        if decl.kind() == "property_declaration"
            && child_of_kind(decl, "binding_pattern_kind").is_some_and(|b| text(b, code) == "val")
        {
            modifiers.final_ = true;
        }
        if !modifiers.static_ {
            modifiers.static_ = match decl.parent() {
                Some(p) if p.kind() == "source_file" => true,
                Some(p) if matches!(p.kind(), "class_body" | "enum_class_body") => p
                    .parent()
                    .is_some_and(|o| matches!(o.kind(), "object_declaration" | "companion_object")),
                _ => false,
            };
        }
        modifiers
    }

    /// A `property_declaration`: the declared name and the value after `=`.
    fn variable_decl(n: Node<'_>) -> Option<VariableDecl<'_>> {
        (n.kind() == "property_declaration").then(|| property(n))
    }

    /// By the container of the property `declarator`: a class, `object` or companion body, or
    /// the file, is a field (the property itself is the declaration); a block (`statements`) is
    /// a local; anything else (a `for` or `when` subject) is [`VariableScope::Other`].
    fn variable_scope<'t>(declarator: Node<'t>, declaration: Node<'t>) -> VariableScope<'t> {
        match declaration.kind() {
            "class_body" | "enum_class_body" | "source_file" => VariableScope::Field(declarator),
            "statements" => VariableScope::Local,
            _ => VariableScope::Other,
        }
    }

    /// A local `val`/`var` (a `property_declaration` statement).
    fn local_declaration(stmt: Node<'_>) -> Option<VariableDecl<'_>> {
        Self::variable_decl(stmt)
    }

    /// The statements of a body: of a `statements` node, of the block of a `function_body`,
    /// `try`, `init`, lambda or control body, and of a secondary constructor after its
    /// delegation `: this(…)`, which counts as its first statement. An expression body
    /// (`= expr`) is one statement, the `function_body` itself, which
    /// [`JvmSyntax::is_return`] reads as returned. Comments are left out.
    fn statements(body: Node<'_>) -> Vec<Node<'_>> {
        if body.kind() == "statements" {
            return named(body);
        }
        if is_expression_body(body) {
            return vec![body];
        }
        let mut stmts = Vec::new();
        let mut c = body.walk();
        for child in body.named_children(&mut c) {
            match child.kind() {
                "constructor_delegation_call" => stmts.push(child),
                "statements" => stmts.extend(named(child)),
                _ => {}
            }
        }
        stmts
    }

    /// A Kotlin statement is an expression: the statement itself.
    fn statement_expression(stmt: Node<'_>) -> Option<Node<'_>> {
        Some(stmt)
    }

    /// A `try_expression`, whose own `statements` child is the `try` block.
    fn try_body(stmt: Node<'_>) -> Option<Node<'_>> {
        (stmt.kind() == "try_expression").then_some(stmt)
    }

    /// A `return` (`jump_expression`, `return@label` included), or an expression body.
    fn is_return(n: Node<'_>) -> bool {
        match n.kind() {
            "jump_expression" => has_token(n, "return") || has_token(n, "return@"),
            _ => is_expression_body(n),
        }
    }

    /// The value of a `return` (after its label), or the expression of an expression body.
    fn return_value(ret: Node<'_>) -> Option<Node<'_>> {
        named(ret).into_iter().find(|n| n.kind() != "label")
    }

    /// An `assignment` (`=` and compound): the name, or the member or index target, and the
    /// value.
    fn assignment(n: Node<'_>) -> Option<Assignment<'_>> {
        (n.kind() == "assignment").then(|| Assignment {
            left: assignment_target(n),
            right: named(n)
                .last()
                .copied()
                .filter(|r| Some(*r) != n.named_child(0)),
        })
    }

    fn is_this(n: Node<'_>) -> bool {
        n.kind() == "this_expression"
    }

    fn is_class_body(n: Node<'_>) -> bool {
        n.kind() == "class_body"
    }

    /// `buf[i]`, as an expression or as an assignment target.
    fn is_array_access(n: Node<'_>) -> bool {
        match n.kind() {
            "indexing_expression" => true,
            "directly_assignable_expression" => named(n)
                .last()
                .is_some_and(|s| s.kind() == "indexing_suffix"),
            _ => false,
        }
    }

    /// A `constructor_delegation_call`: `: this(…)` or `: super(…)` of a secondary
    /// constructor.
    fn explicit_constructor_call(n: Node<'_>) -> Option<Delegation> {
        if n.kind() != "constructor_delegation_call" {
            return None;
        }
        if has_token(n, "this") {
            Some(Delegation::This)
        } else if has_token(n, "super") {
            Some(Delegation::Super)
        } else {
            None
        }
    }

    fn is_membership_operand(n: Node<'_>) -> bool {
        n.parent().is_some_and(|parent| match parent.kind() {
            "range_test" => true,
            // `x is T` has a type on its right, never an expression.
            "check_expression" => named(parent).last() == Some(&n),
            _ => false,
        })
    }

    /// The member of a `callable_reference` (`make` in `Foo::make` and `::make`); `None` for
    /// `Foo::class`.
    fn method_reference_name(n: Node<'_>) -> Option<Node<'_>> {
        if n.kind() != "callable_reference" {
            return None;
        }
        named(n)
            .last()
            .copied()
            .filter(|name| name.kind() == "simple_identifier")
    }

    const OPTIONAL_ARGUMENTS: bool = true;

    /// In `function_value_parameters`, a default value follows its `parameter` after `=`, and
    /// the `parameter_modifiers` (`vararg`) come before it.
    fn parameter_extras(function: Node<'_>) -> Vec<ParamExtra<'_>> {
        let Some(list) = child_of_kind(function, "function_value_parameters") else {
            return Vec::new();
        };
        let mut extras: Vec<ParamExtra<'_>> = Vec::new();
        let (mut vararg, mut after_equals) = (false, false);
        let mut c = list.walk();
        for child in list.children(&mut c).filter(|n| !is_comment(*n)) {
            match child.kind() {
                "parameter_modifiers" => {
                    let mut mc = child.walk();
                    vararg = child
                        .named_children(&mut mc)
                        .any(|m| has_token(m, "vararg"));
                }
                "parameter" => extras.push(ParamExtra {
                    default_value: None,
                    vararg: std::mem::take(&mut vararg),
                }),
                "=" => after_equals = true,
                _ if std::mem::take(&mut after_equals) => {
                    if let Some(last) = extras.last_mut() {
                        last.default_value = Some(child);
                    }
                }
                _ => {}
            }
        }
        extras
    }

    /// Read from the call down, as [`Grammar::arguments`] does: a parent lookup for each
    /// argument would search the tree from its root.
    fn argument_labels<'t>(call: Node<'_>, code: &'t str) -> (Vec<Option<&'t str>>, bool) {
        let holder = match call.kind() {
            "call_expression" => child_of_kind(call, "call_suffix"),
            _ => Some(call),
        };
        let mut names = Vec::new();
        let mut trailing = false;
        let Some(holder) = holder else {
            return (names, trailing);
        };
        let mut c = holder.walk();
        for child in holder.named_children(&mut c) {
            match child.kind() {
                "value_arguments" => {
                    let mut ac = child.walk();
                    for arg in child
                        .named_children(&mut ac)
                        .filter(|a| a.kind() == "value_argument")
                    {
                        let name = has_token(arg, "=")
                            .then(|| child_of_kind(arg, "simple_identifier"))
                            .flatten();
                        names.push(name.map(|n| text(n, code)));
                    }
                }
                "annotated_lambda" => {
                    names.push(None);
                    trailing = true;
                }
                _ => {}
            }
        }
        if names.iter().all(Option::is_none) {
            names.clear();
        }
        (names, trailing)
    }

    fn is_accessor(n: Node<'_>) -> bool {
        matches!(n.kind(), "getter" | "setter")
    }

    /// `::C` is written like a reference to a function: any reference whose name is a type's.
    fn constructor_reference<'t>(n: Node<'_>, code: &'t str) -> Option<&'t str> {
        let name = Self::method_reference_name(n).filter(|m| is_type_name(text(*m, code)))?;
        Some(text(name, code))
    }

    fn enum_constant_name(n: Node<'_>) -> Option<Node<'_>> {
        (n.kind() == "enum_entry")
            .then(|| child_of_kind(n, "simple_identifier"))
            .flatten()
    }

    /// A simple name on the left of an `assignment` (`=` and compound) or under `++`/`--` is
    /// assigned. The names of a `property_declaration` (destructuring included), a `for` loop
    /// variable, a `catch` parameter, the parameters of a lambda (`{ a, b -> }`) and of an
    /// anonymous function are declared. A `class_body` stops the scan. A function's own
    /// parameters (`parameter` under its `function_value_parameters`) are not declarations of
    /// its body.
    fn body_bindings<'t>(n: Node<'t>, bind: &mut impl FnMut(BodyBinding<'t>)) -> bool {
        match n.kind() {
            "class_body" => return false,
            "assignment" => {
                if let Some(left) = assignment_target(n)
                    && left.kind() == "simple_identifier"
                {
                    bind(BodyBinding::Assigned(left));
                }
            }
            "postfix_expression" | "prefix_expression"
                if has_token(n, "++") || has_token(n, "--") =>
            {
                if let Some(operand) = n.named_child(0)
                    && operand.kind() == "simple_identifier"
                {
                    bind(BodyBinding::Assigned(operand));
                }
            }
            "property_declaration" | "for_statement" | "lambda_parameters" => {
                let mut c = n.walk();
                for decl in n.named_children(&mut c) {
                    declared_names(decl, bind);
                }
            }
            "catch_block" => {
                if let Some(name) = child_of_kind(n, "simple_identifier") {
                    bind(BodyBinding::Declared(name));
                }
            }
            "anonymous_function" => {
                for name in Self::parameter_names(n).unwrap_or_default() {
                    bind(BodyBinding::Declared(name));
                }
            }
            _ => {}
        }
        true
    }

    /// The `annotation`s of the `modifiers` of `n`, with arguments (`@Suppress("…")`, a
    /// `constructor_invocation`) or without (`@MockK`, a bare `user_type`); the name is the
    /// annotation's type.
    fn annotations(n: Node<'_>) -> Vec<Annotation<'_>> {
        let Some(list) = child_of_kind(n, "modifiers") else {
            return Vec::new();
        };
        let mut c = list.walk();
        list.named_children(&mut c)
            .filter(|a| a.kind() == "annotation")
            .map(|a| Annotation {
                node: a,
                name: child_of_kind(a, "user_type").or_else(|| {
                    child_of_kind(a, "constructor_invocation")
                        .and_then(|i| child_of_kind(i, "user_type"))
                }),
            })
            .collect()
    }

    /// The `name` of the `value_argument` `name = arg` that holds `arg`.
    fn argument_name<'t>(arg: Node<'_>, code: &'t str) -> Option<&'t str> {
        let wrapper = arg.parent().filter(|p| p.kind() == "value_argument")?;
        let name = wrapper
            .named_child(0)
            .filter(|n| n.kind() == "simple_identifier" && *n != arg)?;
        has_token(wrapper, "=").then(|| text(name, code))
    }

    /// The primary constructor of a class (`class A(val k: Key)`), with its visibility (a
    /// `private` class makes its primary constructor private) and parameters (`val` and `var`
    /// parameters carry their property modifiers).
    fn primary_constructor<'t>(class_node: Node<'t>, code: &str) -> Option<PrimaryConstructor<'t>> {
        if !Self::class_decl(class_node).is_some_and(|c| c.class) {
            return None;
        }
        let pc = child_of_kind(class_node, "primary_constructor")?;
        let mut modifiers = Self::modifiers(pc, code);
        if Self::modifiers(class_node, code).private {
            modifiers.private = true;
            modifiers.public = false;
            modifiers.protected = false;
        }
        let data = child_of_kind(class_node, "modifiers")
            .is_some_and(|m| text(m, code).split_whitespace().any(|w| w == "data"));
        if data && !Self::modifiers(class_node, code).private {
            // `copy` is public even when the constructor is private.
            modifiers.public = true;
            modifiers.private = false;
        }
        let mut c = pc.walk();
        let params = pc
            .named_children(&mut c)
            .filter(|p| p.kind() == "class_parameter")
            .filter_map(|p| {
                let name = child_of_kind(p, "simple_identifier")?;
                let property = child_of_kind(p, "binding_pattern_kind").map(|b| {
                    let mut m = Self::modifiers(p, code);
                    m.final_ = text(b, code) == "val";
                    m
                });
                Some(PrimaryParam {
                    name,
                    property,
                    extra: ParamExtra {
                        default_value: property_value(p),
                        vararg: child_of_kind(p, "modifiers").is_some_and(|m| {
                            text(m, code).split_whitespace().any(|w| w == "vararg")
                        }),
                    },
                })
            })
            .collect();
        Some(PrimaryConstructor {
            node: pc,
            modifiers,
            data,
            params,
        })
    }

    fn is_primary_initializer(function: Node<'_>) -> bool {
        function.kind() == "anonymous_initializer"
    }
}

/// Whether `n` is a call of one of the [`COLLECTION_BUILDERS`] (`arrayOf("TLSv1.3")`).
pub(in crate::lang) fn is_collection_builder(n: Node<'_>, code: &str) -> bool {
    n.kind() == "call_expression"
        && n.named_child(0).is_some_and(|c| {
            c.kind() == "simple_identifier" && COLLECTION_BUILDERS.contains(&text(c, code))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(code: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_kotlin_codanna::LANGUAGE.into())
            .expect("kotlin grammar");
        let tree = parser.parse(code, None).expect("parse");
        assert!(!tree.root_node().has_error(), "{code}");
        tree
    }

    fn find_all<'t>(n: Node<'t>, kind: &str, out: &mut Vec<Node<'t>>) {
        if n.kind() == kind {
            out.push(n);
        }
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            find_all(c, kind, out);
        }
    }

    fn all<'t>(n: Node<'t>, kind: &str) -> Vec<Node<'t>> {
        let mut out = Vec::new();
        find_all(n, kind, &mut out);
        out
    }

    fn texts<'c>(code: &'c str, nodes: &[Node]) -> Vec<&'c str> {
        nodes.iter().map(|n| &code[n.byte_range()]).collect()
    }

    #[test]
    fn kotlin_call_site_decomposes_calls_and_constructors() {
        let code = "fun f(k: ByteArray) { Cipher.getInstance(/* c */ \"AES\"); SecretKeySpec(k, \"AES\"); \
                    KeyGenParameterSpec.Builder(\"k\", 3); javax.crypto.spec.IvParameterSpec(k); \
                    init(2048); p?.let { it }; Signature.getInstance(algorithm = \"SHA256withECDSA\") }";
        let tree = parse(code);
        let text = |n: Option<Node>| n.map(|n| &code[n.byte_range()]);
        let calls = all(tree.root_node(), "call_expression");
        let sites: Vec<CallSite> = calls
            .iter()
            .map(|c| KotlinGrammar::call_site(*c, code).expect("call site"))
            .collect();

        let get = &sites[0];
        assert!(!get.constructor);
        assert_eq!(get.method, "getInstance");
        assert_eq!(text(get.receiver), Some("Cipher"));
        assert_eq!(text(get.name), Some("getInstance"));
        assert_eq!(get.target(), get.receiver);
        assert_eq!(
            texts(code, &get.args),
            ["\"AES\""],
            "comments are not arguments"
        );
        let method = KotlinGrammar::method_call(calls[0], code).expect("method call");
        assert_eq!((method.receiver, method.name), (get.receiver, get.name));

        let spec = &sites[1];
        assert!(spec.constructor);
        assert_eq!((spec.method, spec.name, spec.receiver), ("", None, None));
        assert_eq!(text(spec.type_node), Some("SecretKeySpec"));
        assert_eq!(
            texts(code, &spec.args),
            ["k", "\"AES\""],
            "out of value_argument"
        );
        assert!(KotlinGrammar::method_call(calls[1], code).is_none());
        assert!(
            !KotlinGrammar::is_name(spec.target().expect("type")),
            "a type is no name"
        );
        assert!(KotlinGrammar::is_name(spec.args[0]));

        assert!(sites[2].constructor, "a nested class is a constructor");
        assert_eq!(
            text(sites[2].type_node),
            Some("KeyGenParameterSpec.Builder")
        );
        assert!(sites[3].constructor);
        assert_eq!(
            text(sites[3].type_node),
            Some("javax.crypto.spec.IvParameterSpec")
        );

        let unqualified = &sites[4];
        assert!(!unqualified.constructor);
        assert_eq!((unqualified.method, unqualified.receiver), ("init", None));

        let let_ = &sites[5];
        assert_eq!((let_.method, text(let_.receiver)), ("let", Some("p")));
        assert_eq!(
            let_.args.len(),
            1,
            "the trailing lambda is the last argument"
        );
        assert_eq!(let_.args[0].kind(), "lambda_literal");

        assert_eq!(
            texts(code, &sites[6].args),
            ["\"SHA256withECDSA\""],
            "a named argument's value"
        );
    }

    #[test]
    fn kotlin_syntax_reads_fields_names_literals_and_arrays() {
        let code = "fun f() { val m = Cipher.ENCRYPT_MODE; this.key = k; \"SHA-$x\"; \"\"\"SHA-1\"\"\"; \
                    e.setEnabledProtocols(arrayOf(\"TLSv1.3\", \"TLSv1.2\")); e.setEnabledProtocols(p) }";
        let tree = parse(code);
        let root = tree.root_node();
        let text = |n: Option<Node>| n.map(|n| &code[n.byte_range()]);

        let navs = all(root, "navigation_expression");
        let access = KotlinGrammar::field_access(navs[0]).expect("field access");
        assert_eq!(
            (text(access.object), text(access.field)),
            (Some("Cipher"), Some("ENCRYPT_MODE"))
        );
        let target = all(root, "directly_assignable_expression")[0];
        let this_key = KotlinGrammar::field_access(target).expect("member target");
        assert!(KotlinGrammar::is_this(this_key.object.expect("this")));
        assert_eq!(text(this_key.field), Some("key"));

        let strings = all(root, "string_literal");
        assert!(!KotlinGrammar::is_string_literal(strings[0]), "a template");
        assert_eq!(KotlinGrammar::string(strings[0], code), Value::Unknown);
        assert!(KotlinGrammar::is_string_literal(strings[1]));
        assert_eq!(
            KotlinGrammar::string(strings[1], code),
            Value::Literal("SHA-1".into()),
            "a raw string"
        );

        let calls = all(root, "call_expression");
        let with_array = KotlinGrammar::call_site(calls[0], code).expect("call");
        let items = KotlinGrammar::array_items(with_array.args[0], code).expect("arrayOf");
        assert_eq!(texts(code, &items), ["\"TLSv1.3\"", "\"TLSv1.2\""]);
        let plain = calls
            .iter()
            .rev()
            .find_map(|c| KotlinGrammar::call_site(*c, code))
            .expect("second call");
        assert_eq!(KotlinGrammar::array_items(plain.args[0], code), None);

        let contexts: Vec<&str> = std::iter::successors(Some(items[0]), Node::parent)
            .filter(|&n| KotlinGrammar::ends_expression_context(n))
            .map(|n| n.kind())
            .collect();
        assert_eq!(contexts, ["statements", "function_declaration"]);
    }

    #[test]
    fn kotlin_grammar_hooks_read_parts_by_position() {
        let code = "val a = \"AES/\" + MODE + \"/NoPadding\"\nval b = 1 shl 11\n\
                    val c = (x as Mac)\nval d = 2_048\nval e = 10L\n\
                    fun f() { for (s in listOf(\"a\")) { g(s) } }";
        let tree = parse(code);
        let root = tree.root_node();
        let text = |n: Node| &code[n.byte_range()];

        let add = all(root, "additive_expression")[0];
        let [left, op, right] = KotlinGrammar::binary_parts(add).expect("parts");
        assert_eq!(
            (text(left), text(op), text(right)),
            ("\"AES/\" + MODE", "+", "\"/NoPadding\"")
        );
        let shift = all(root, "infix_expression")[0];
        let [_, op, _] = KotlinGrammar::binary_parts(shift).expect("parts");
        assert_eq!(text(op), "shl");
        assert_eq!(
            KotlinGrammar::fold(&Value::Integer(1), "shl", &Value::Integer(11)),
            Value::Integer(2048)
        );
        let cast = all(root, "as_expression")[0];
        let [value, ty] = KotlinGrammar::cast_parts(cast);
        assert_eq!((value.map(text), ty.map(text)), (Some("x"), Some("Mac")));

        let ints = all(root, "integer_literal");
        assert_eq!(KotlinGrammar::integer(ints[2], code), Some(2048));

        let parts = KotlinGrammar::for_each(all(root, "for_statement")[0]);
        assert_eq!(parts.name.map(text), Some("s"));
        assert_eq!(parts.iterable.map(text), Some("listOf(\"a\")"));
        assert_eq!(parts.body.map(|b| b.kind()), Some("control_structure_body"));
    }

    #[test]
    fn kotlin_declaration_view_reads_classes_functions_and_modifiers() {
        let code = "private const val TOP = \"SHA-1\"\n\
                    class A(val k: ByteArray, n: Int) : Base(n), I {\n\
                    \x20   private val f: String = \"x\"\n    var g = 0\n\
                    \x20   init { g = n }\n\
                    \x20   constructor() : this(ByteArray(0), 1) { g = 2 }\n\
                    \x20   fun e() = Cipher.getInstance(ALG)\n\
                    \x20   val r = object : Runnable { override fun run() {} }\n\
                    \x20   companion object { const val ALG = \"AES\"; val H = 1 }\n}\n\
                    object O { val Y = \"y\"; fun h(): Int { return@h 1 } }\n\
                    interface I { fun m() }\nenum class E(val v: String) { X(\"x\") }\n";
        let tree = parse(code);
        let root = tree.root_node();
        let text = |n: Option<Node>| n.map(|n| &code[n.byte_range()]);

        let classes = all(root, "class_declaration");
        let a = KotlinGrammar::class_decl(classes[0]).expect("class");
        assert!(a.class);
        assert_eq!(text(a.name), Some("A"));
        assert_eq!(
            text(a.superclass),
            Some("Base"),
            "the specifier that calls a constructor"
        );
        let fields = KotlinGrammar::class_fields(a.body.expect("body"));
        let names: Vec<_> = fields.iter().map(|f| text(f.name)).collect();
        assert_eq!(
            names,
            [Some("f"), Some("g"), Some("r"), Some("ALG"), Some("H")],
            "companion properties belong to the class"
        );
        assert_eq!(text(fields[0].value), Some("\"x\""));
        assert!(
            !KotlinGrammar::class_decl(classes[1])
                .expect("interface")
                .class
        );
        assert!(!KotlinGrammar::class_decl(classes[2]).expect("enum").class);
        let object = all(root, "object_declaration")[0];
        assert!(KotlinGrammar::class_decl(object).expect("object").class);
        let entry = all(root, "enum_entry")[0];
        assert_eq!(text(KotlinGrammar::enum_constant_name(entry)), Some("X"));

        let props = all(root, "property_declaration");
        let by_name = |name: &str| {
            *props
                .iter()
                .find(|p| text(property(**p).name) == Some(name))
                .expect(name)
        };
        let modifiers = |name: &str| KotlinGrammar::modifiers(by_name(name), code);
        assert_eq!(
            modifiers("TOP"),
            Modifiers {
                private: true,
                static_: true,
                final_: true,
                ..Modifiers::default()
            },
            "top level and `const`"
        );
        assert_eq!(
            modifiers("f"),
            Modifiers {
                private: true,
                final_: true,
                ..Modifiers::default()
            }
        );
        assert_eq!(
            modifiers("g"),
            Modifiers {
                public: true,
                ..Modifiers::default()
            },
            "no visibility is public; `var` is not final"
        );
        assert!(modifiers("ALG").static_ && modifiers("ALG").final_);
        assert!(modifiers("H").static_, "a companion member is static");
        assert!(modifiers("Y").static_, "an object member is static");

        let member = by_name("f");
        assert_eq!(KotlinGrammar::declaring_class(member), Some(classes[0]));
        assert_eq!(
            KotlinGrammar::declaring_class(by_name("ALG")),
            Some(classes[0]),
            "a companion member is the outer class's"
        );
        assert_eq!(KotlinGrammar::declaring_class(by_name("Y")), Some(object));
        assert_eq!(KotlinGrammar::declaring_class(by_name("TOP")), None);
        let run = all(root, "function_declaration")
            .into_iter()
            .find(|f| text(child_of_kind(*f, "simple_identifier")) == Some("run"))
            .expect("run");
        assert_eq!(
            KotlinGrammar::declaring_class(run),
            None,
            "an object expression"
        );
        assert!(matches!(
            KotlinGrammar::variable_scope(member, member.parent().expect("body")),
            VariableScope::Field(decl) if decl == member
        ));
        let top = by_name("TOP");
        assert!(matches!(
            KotlinGrammar::variable_scope(top, top.parent().expect("file")),
            VariableScope::Field(_)
        ));

        let init = all(root, "anonymous_initializer")[0];
        let ctor = KotlinGrammar::function_decl(init).expect("init");
        assert_eq!(ctor.kind, FunctionKind::Constructor);
        assert!(KotlinGrammar::is_primary_initializer(init));
        let params = KotlinGrammar::parameter_names(init).expect("primary constructor");
        assert_eq!(texts(code, &params), ["k", "n"]);
        assert_eq!(KotlinGrammar::declaring_class(init), Some(classes[0]));

        let pc = KotlinGrammar::primary_constructor(classes[0], code).expect("primary ctor");
        assert!(pc.modifiers.public && !pc.modifiers.private);
        assert_eq!(pc.params.len(), 2);
        assert_eq!(text(Some(pc.params[0].name)), Some("k"));
        assert!(pc.params[0].property.expect("val property").final_);
        assert_eq!(text(Some(pc.params[1].name)), Some("n"));
        assert!(pc.params[1].property.is_none());
        assert!(
            KotlinGrammar::primary_constructor(classes[2], code).is_none(),
            "enum class has no tracked primary constructor"
        );

        let secondary = all(root, "secondary_constructor")[0];
        let ctor = KotlinGrammar::function_decl(secondary).expect("secondary");
        assert_eq!(ctor.kind, FunctionKind::Constructor);
        assert_eq!(KotlinGrammar::parameter_names(secondary), Some(Vec::new()));
        let stmts = KotlinGrammar::statements(ctor.body.expect("body"));
        assert_eq!(stmts.len(), 2, "the delegation, then the block");
        assert_eq!(
            KotlinGrammar::explicit_constructor_call(stmts[0]),
            Some(Delegation::This)
        );

        let functions = all(root, "function_declaration");
        let e = KotlinGrammar::function_decl(functions[0]).expect("e");
        assert_eq!((e.kind, text(e.name)), (FunctionKind::Method, Some("e")));
        let body = KotlinGrammar::statements(e.body.expect("expression body"));
        assert_eq!(body.len(), 1, "an expression body is one statement");
        assert!(KotlinGrammar::is_return(body[0]));
        assert_eq!(
            text(KotlinGrammar::return_value(body[0])),
            Some("Cipher.getInstance(ALG)")
        );
        assert!(KotlinGrammar::modifiers(functions[0], code).public);
        let h = KotlinGrammar::function_decl(functions[2]).expect("h");
        let ret = KotlinGrammar::statements(h.body.expect("block"));
        assert!(KotlinGrammar::is_return(ret[0]));
        assert_eq!(
            text(KotlinGrammar::return_value(ret[0])),
            Some("1"),
            "the label is not the value"
        );
        assert!(KotlinGrammar::modifiers(functions[2], code).static_);
        assert!(KotlinGrammar::function_decl(classes[0]).is_none());
    }

    #[test]
    fn kotlin_declaration_view_reads_statements_and_bindings() {
        let code = "fun g(buf: IntArray, k: Int) { var i = 0; i++; var n = k; n += 1; buf[0] = 1; \
                    this.x = n; val (a, b) = pair; for (s in list) {}; \
                    try { val c = Cipher.getInstance(alg); c.init(1) } catch (e: Exception) {}; \
                    list.forEach { v -> v }; list.map { p, q -> p }; val f = fun(y: Int) = y; \
                    val r = Foo::make; val t = Foo::class; \
                    @Suppress(\"java:S2245\") @Deprecated val z = 0; \
                    object : Runnable { val hidden = 1; override fun run() {} } }";
        let tree = parse(code);
        let root = tree.root_node();
        let text = |n: Option<Node>| n.map(|n| &code[n.byte_range()]);
        let g = all(root, "function_declaration")[0];
        let body = KotlinGrammar::function_decl(g)
            .and_then(|f| f.body)
            .expect("body");

        let mut assigned = Vec::new();
        let mut declared = Vec::new();
        let mut stack = vec![body];
        while let Some(n) = stack.pop() {
            let descend = KotlinGrammar::body_bindings(n, &mut |b| match b {
                BodyBinding::Assigned(name) => assigned.push(&code[name.byte_range()]),
                BodyBinding::Declared(name) => declared.push(&code[name.byte_range()]),
            });
            assert_eq!(descend, !KotlinGrammar::is_class_body(n));
            if descend {
                let mut c = n.walk();
                stack.extend(n.named_children(&mut c));
            }
        }
        assigned.sort_unstable();
        declared.sort_unstable();
        assert_eq!(assigned, ["i", "n"], "not `buf[0]` or `this.x`");
        assert_eq!(
            declared,
            [
                "a", "b", "c", "e", "f", "i", "n", "p", "q", "r", "s", "t", "v", "y", "z"
            ],
            "the function's own parameters are not declared by its body"
        );

        let stmts = KotlinGrammar::statements(body);
        let local = KotlinGrammar::local_declaration(stmts[0]).expect("local");
        assert_eq!(
            (text(local.name), text(local.value)),
            (Some("i"), Some("0"))
        );
        assert!(matches!(
            KotlinGrammar::variable_scope(stmts[0], stmts[0].parent().expect("block")),
            VariableScope::Local
        ));
        assert!(KotlinGrammar::local_declaration(stmts[1]).is_none());
        assert_eq!(
            KotlinGrammar::statement_expression(stmts[1]),
            Some(stmts[1])
        );

        let try_ = all(body, "try_expression")[0];
        let inner = KotlinGrammar::statements(KotlinGrammar::try_body(try_).expect("try"));
        assert_eq!(inner.len(), 2, "the try block only, not the catch block");

        let assignments: Vec<Assignment> = all(body, "assignment")
            .into_iter()
            .filter_map(KotlinGrammar::assignment)
            .collect();
        assert_eq!(
            (text(assignments[0].left), text(assignments[0].right)),
            (Some("n"), Some("1")),
            "a compound assignment"
        );
        assert!(KotlinGrammar::is_array_access(
            assignments[1].left.expect("left")
        ));
        let access =
            KotlinGrammar::field_access(assignments[2].left.expect("left")).expect("member");
        assert!(KotlinGrammar::is_this(access.object.expect("this")));
        assert!(KotlinGrammar::assignment(stmts[0]).is_none());

        let refs: Vec<_> = all(body, "callable_reference")
            .into_iter()
            .map(|r| text(KotlinGrammar::method_reference_name(r)))
            .collect();
        assert_eq!(refs, [Some("make"), None]);

        let z = all(body, "property_declaration")
            .into_iter()
            .find(|p| text(property(*p).name) == Some("z"))
            .expect("z");
        let annotations = KotlinGrammar::annotations(z);
        assert_eq!(
            texts(
                code,
                &annotations.iter().map(|a| a.node).collect::<Vec<_>>()
            ),
            ["@Suppress(\"java:S2245\")", "@Deprecated"],
            "a marker annotation counts too"
        );
        assert_eq!(text(annotations[0].name), Some("Suppress"));
        assert_eq!(text(annotations[1].name), Some("Deprecated"));
    }

    /// The parent of `n` and what it does with the value of `n`.
    fn step_up<'t>(n: Node<'t>, code: &'t str) -> (Node<'t>, Step<'t>) {
        let parent = n.parent().expect("parent");
        (parent, KotlinGrammar::step(parent, n, code))
    }

    #[test]
    fn kotlin_taint_steps_follow_arguments_stores_and_returns() {
        let code = "fun token(): String = r.nextInt().toString()\n\
                    fun f() { val pin = r.nextLong(); setIv(r.nextBytes(16)); this.key = r.nextDouble() }";
        let tree = parse(code);
        let calls = all(tree.root_node(), "call_expression");
        let draw = |text: &str| {
            *calls
                .iter()
                .find(|c| &code[c.byte_range()] == text)
                .expect(text)
        };

        // `r.nextInt().toString()`: the receiver flows through `.toString` into the body.
        let (nav, step) = step_up(draw("r.nextInt()"), code);
        assert!(matches!(step, Step::Flow(_)));
        let (call, step) = step_up(nav, code);
        assert!(matches!(step, Step::Flow(_)));
        let (_, step) = step_up(call, code);
        assert!(
            matches!(step, Step::Return(_)),
            "an expression body returns"
        );

        let (_, step) = step_up(draw("r.nextLong()"), code);
        assert!(matches!(
            step,
            Step::Store {
                name: "pin",
                local: true
            }
        ));

        let (arg, step) = step_up(draw("r.nextBytes(16)"), code);
        assert!(matches!(step, Step::Flow(_)));
        match step_up(arg, code).1 {
            Step::Call {
                call,
                at: Some(ArgPos::Positional(0)),
            } => assert_eq!(&code[call.byte_range()], "setIv(r.nextBytes(16))"),
            other => panic!("{other:?}"),
        }

        let (_, step) = step_up(draw("r.nextDouble()"), code);
        assert!(matches!(
            step,
            Step::Store {
                name: "key",
                local: false
            }
        ));
        assert!(KotlinGrammar::re_encodes(
            draw("r.nextInt().toString()"),
            code
        ));
        assert!(!KotlinGrammar::re_encodes(draw("r.nextLong()"), code));
    }
}
