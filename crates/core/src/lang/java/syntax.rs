// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! How the shared walk reads tree-sitter-java: the node-kind roles and the literal, conditional
//! and for-each syntax ([`Grammar`]), how a value flows up to its security use
//! ([`TaintSyntax`]), and how the JVM handlers read calls, field accesses and declarations
//! ([`JvmSyntax`]).

use crate::lang::jvm::{
    Annotation, Assignment, BodyBinding, CallSite, ClassDecl, Delegation, FieldAccess,
    FunctionDecl, FunctionKind, JvmSyntax, MethodCall, Modifiers, VariableDecl, VariableScope,
};
use crate::lang::semantic::{
    ArgPos, ForEachParts, Grammar, Role, Step, TaintSyntax, Value, fold_jvm,
};
use tree_sitter::Node;

/// The [`Grammar`] of tree-sitter-java.
#[derive(Clone, Copy, Debug)]
pub(crate) struct JavaGrammar;

impl Grammar for JavaGrammar {
    fn role(kind: &str) -> Role {
        match kind {
            "import_declaration" => Role::Import,
            "package_declaration" => Role::Package,
            "class_declaration" | "interface_declaration" | "enum_declaration" => Role::TypeDecl,
            "method_declaration" | "constructor_declaration" => Role::Function,
            "block" => Role::Block,
            "enhanced_for_statement" => Role::ForEach,
            "if_statement" | "for_statement" | "while_statement" | "try_statement"
            | "switch_expression" => Role::Branch,
            "identifier" | "type_identifier" => Role::Identifier,
            "string_literal" => Role::StringLit,
            "decimal_integer_literal" => Role::IntegerLit,
            "array_initializer" => Role::Sequence,
            "binary_expression" => Role::Binary,
            "ternary_expression" => Role::Conditional,
            "argument_list" => Role::Arguments,
            "parenthesized_expression" => Role::Parenthesized,
            "cast_expression" => Role::Cast,
            "field_access" => Role::FieldAccess,
            "method_invocation" | "object_creation_expression" => Role::Call,
            "variable_declarator" | "assignment_expression" => Role::Assignment,
            "array_creation_expression"
            | "resource"
            | "formal_parameter"
            | "enum_constant"
            | "return_statement"
            | "update_expression"
            | "explicit_constructor_invocation"
            | "method_reference" => Role::Specific,
            _ => Role::Other,
        }
    }

    /// A decimal literal (including `long` literals ending in `l` or `L`) with its `_`
    /// separators removed. `0` is `Some(0)`; a literal above `u32::MAX` has no value.
    fn integer(n: Node<'_>, code: &str) -> Option<u32> {
        let raw = &code[n.byte_range()];
        let digits = raw.strip_suffix(['l', 'L']).unwrap_or(raw);
        digits.replace('_', "").parse().ok()
    }

    /// The integer folds, and string concatenation with enum entries (`"Hmac" + E.X`).
    fn fold(left: &Value, op: &str, right: &Value) -> Value {
        fold_jvm(left, op, right)
    }

    /// The text between the quotes. A text block keeps its inner quotes trimmed the same way.
    fn string(n: Node<'_>, code: &str) -> Value {
        let text = &code[n.byte_range()];
        if text.starts_with(['"', '\'']) {
            Value::Literal(text.trim_matches(['"', '\'']).into())
        } else {
            Value::Unknown
        }
    }

    /// `<condition> ? <consequence> : <alternative>`.
    fn conditional_branches(n: Node<'_>) -> [Option<Node<'_>>; 2] {
        [
            n.child_by_field_name("consequence"),
            n.child_by_field_name("alternative"),
        ]
    }

    /// `for (<type> <name> : <value>) <body>`.
    fn for_each(n: Node<'_>) -> ForEachParts<'_> {
        ForEachParts {
            name: n.child_by_field_name("name"),
            iterable: n.child_by_field_name("value"),
            body: n.child_by_field_name("body"),
        }
    }
}

/// Expressions through which a value flows unchanged into its parent.
const PASS_THROUGH: &[&str] = &[
    "binary_expression",
    "parenthesized_expression",
    "cast_expression",
    "ternary_expression",
    "field_access",
    "array_access",
    "array_initializer",
    "array_creation_expression",
    "unary_expression",
];

/// Binary operators whose result is a condition rather than the operands' value.
const CONDITIONS: &[&str] = &["==", "!=", "<", ">", "<=", ">=", "&&", "||"];

/// Methods that return their argument or receiver re-encoded.
const RE_ENCODINGS: &[&str] = &[
    "valueOf",
    "toString",
    "toHexString",
    "toUnsignedString",
    "toCharArray",
    "getBytes",
    "charAt",
    "encode",
    "encodeToString",
    "format",
    "toUpperCase",
    "toLowerCase",
    "substring",
];

/// Classes whose constructor re-encodes its argument: `new String(chars)`.
const RE_ENCODING_TYPES: &[&str] = &["String", "BigInteger"];

/// The text of `n`.
fn text<'t>(n: Node<'_>, code: &'t str) -> &'t str {
    &code[n.byte_range()]
}

/// Whether `n` is a `line_comment` or a `block_comment`.
fn is_comment(n: Node<'_>) -> bool {
    n.kind().ends_with("comment")
}

/// The variable of a `variable_declarator`.
fn declarator(n: Node<'_>) -> VariableDecl<'_> {
    VariableDecl {
        name: n.child_by_field_name("name"),
        value: n.child_by_field_name("value"),
    }
}

/// The store target of `left = value`: an identifier (local) or a field (`this.f`, `o.f`),
/// through an array access (`buf[i] = value` stores in `buf`).
fn assignment_store<'t>(left: Node<'_>, code: &'t str) -> Step<'t> {
    let target = match left.kind() {
        "array_access" => match left.child_by_field_name("array") {
            Some(array) => array,
            None => return Step::Stop,
        },
        _ => left,
    };
    match target.kind() {
        "identifier" => Step::Store {
            name: text(target, code),
            local: true,
        },
        "field_access" => match target.child_by_field_name("field") {
            Some(field) => Step::Store {
                name: text(field, code),
                local: false,
            },
            None => Step::Stop,
        },
        _ => Step::Stop,
    }
}

impl TaintSyntax for JavaGrammar {
    /// A declarator or assignment stores the value on its value side; an argument is
    /// positional; a re-encoding method passes its receiver on; a ternary passes its branches
    /// but not its condition; a comparison or logical operator stops.
    fn step<'t>(parent: Node<'t>, cur: Node<'t>, code: &'t str) -> Step<'t> {
        match parent.kind() {
            "variable_declarator" => {
                if parent.child_by_field_name("value") != Some(cur) {
                    return Step::Stop;
                }
                match parent.child_by_field_name("name") {
                    Some(name) => Step::Store {
                        name: text(name, code),
                        local: true,
                    },
                    None => Step::Stop,
                }
            }
            "assignment_expression" => {
                if parent.child_by_field_name("right") != Some(cur) {
                    return Step::Stop;
                }
                match parent.child_by_field_name("left") {
                    Some(left) => assignment_store(left, code),
                    None => Step::Stop,
                }
            }
            "argument_list" => {
                let Some(call) = parent.parent() else {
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
            "return_statement" => Step::Return(parent),
            // `sb.toString()`: the receiver flows into a re-encoding method's result.
            "method_invocation" => {
                if parent.child_by_field_name("object") == Some(cur)
                    && Self::re_encodes(parent, code)
                {
                    Step::Flow(parent)
                } else {
                    Step::Stop
                }
            }
            "ternary_expression" => {
                if parent.child_by_field_name("condition") == Some(cur) {
                    Step::Stop
                } else {
                    Step::Flow(parent)
                }
            }
            // A comparison or logical result is a condition, not the drawn value.
            "binary_expression"
                if parent
                    .child_by_field_name("operator")
                    .is_some_and(|op| CONDITIONS.contains(&text(op, code))) =>
            {
                Step::Stop
            }
            kind if PASS_THROUGH.contains(&kind) => Step::Flow(parent),
            _ => Step::Stop,
        }
    }

    /// A method in the re-encoding table, by name, or `new String(…)`/`new BigInteger(…)`, by
    /// the simple name of the type.
    fn re_encodes(call: Node<'_>, code: &str) -> bool {
        let (field, names) = match call.kind() {
            "method_invocation" => ("name", RE_ENCODINGS),
            "object_creation_expression" => ("type", RE_ENCODING_TYPES),
            _ => return false,
        };
        call.child_by_field_name(field).is_some_and(|n| {
            let name = text(n, code);
            names.contains(&name.rsplit('.').next().unwrap_or(name))
        })
    }

    fn passes_through(kind: &str) -> bool {
        PASS_THROUGH.contains(&kind)
    }
}

impl JvmSyntax for JavaGrammar {
    /// `method_invocation` (`object.name(arguments)`) or `object_creation_expression`
    /// (`new type(arguments)`).
    fn call_site<'t>(n: Node<'t>, code: &'t str) -> Option<CallSite<'t>> {
        let constructor = match n.kind() {
            "object_creation_expression" => true,
            "method_invocation" => false,
            _ => return None,
        };
        let name = n.child_by_field_name("name");
        Some(CallSite {
            node: n,
            receiver: if constructor {
                None
            } else {
                n.child_by_field_name("object")
            },
            type_node: if constructor {
                n.child_by_field_name("type")
            } else {
                None
            },
            name,
            method: name.map_or("", |m| text(m, code)),
            args: Self::arguments(n),
            constructor,
        })
    }

    /// A `method_invocation`; the source text is not read.
    fn method_call<'t>(n: Node<'t>, _code: &str) -> Option<MethodCall<'t>> {
        (n.kind() == "method_invocation").then(|| MethodCall {
            receiver: n.child_by_field_name("object"),
            name: n.child_by_field_name("name"),
        })
    }

    fn field_access(n: Node<'_>) -> Option<FieldAccess<'_>> {
        (n.kind() == "field_access").then(|| FieldAccess {
            object: n.child_by_field_name("object"),
            field: n.child_by_field_name("field"),
        })
    }

    /// An `identifier`; a constructor's type is a `type_identifier`.
    fn is_name(n: Node<'_>) -> bool {
        n.kind() == "identifier"
    }

    /// A `string_literal`, text blocks included (Java strings have no interpolation).
    fn is_string_literal(n: Node<'_>) -> bool {
        n.kind() == "string_literal"
    }

    /// The named children of the `value` field: the `array_initializer` of
    /// `new T[]{…}` (`array_creation_expression`). The source text is not read.
    fn array_items<'t>(n: Node<'t>, _code: &str) -> Option<Vec<Node<'t>>> {
        let init = n.child_by_field_name("value")?;
        let mut cursor = init.walk();
        Some(init.named_children(&mut cursor).collect())
    }

    fn ends_expression_context(n: Node<'_>) -> bool {
        matches!(
            n.kind(),
            "block" | "method_declaration" | "lambda_expression" | "class_declaration"
        )
    }

    /// `class_declaration` (a class), `interface_declaration` and `enum_declaration`. The
    /// superclass is the first named child of the `superclass` field (`extends T`).
    fn class_decl(n: Node<'_>) -> Option<ClassDecl<'_>> {
        let class = match n.kind() {
            "class_declaration" => true,
            "interface_declaration" | "enum_declaration" => false,
            _ => return None,
        };
        Some(ClassDecl {
            name: n.child_by_field_name("name"),
            body: n.child_by_field_name("body"),
            superclass: n
                .child_by_field_name("superclass")
                .and_then(|s| s.named_child(0)),
            class,
        })
    }

    /// The declarators of the `field_declaration`s among the body's named children. An
    /// interface body holds `constant_declaration`s and an enum body nests its fields in
    /// `enum_body_declarations`, so both give none.
    fn class_fields(body: Node<'_>) -> Vec<VariableDecl<'_>> {
        let mut fields = Vec::new();
        let mut c = body.walk();
        for decl in body
            .named_children(&mut c)
            .filter(|d| d.kind() == "field_declaration")
        {
            let mut dc = decl.walk();
            fields.extend(
                decl.children_by_field_name("declarator", &mut dc)
                    .map(declarator),
            );
        }
        fields
    }

    /// The grandparent (through the `class_body`) when it is a `class_declaration`.
    fn declaring_class(member: Node<'_>) -> Option<Node<'_>> {
        member
            .parent()
            .and_then(|b| b.parent())
            .filter(|c| c.kind() == "class_declaration")
    }

    /// `method_declaration`, `constructor_declaration` (whose `name` is the class name) and
    /// `lambda_expression`.
    fn function_decl(n: Node<'_>) -> Option<FunctionDecl<'_>> {
        let kind = match n.kind() {
            "method_declaration" => FunctionKind::Method,
            "constructor_declaration" => FunctionKind::Constructor,
            "lambda_expression" => FunctionKind::Lambda,
            _ => return None,
        };
        Some(FunctionDecl {
            kind,
            name: n.child_by_field_name("name"),
            body: n.child_by_field_name("body"),
        })
    }

    /// The `name` of each named child of the `parameters` field that has one. A receiver
    /// parameter (`A this`) has none, and neither has a varargs `spread_parameter`, whose name
    /// sits in a nested `variable_declarator`: `f(int k, String... rest)` has one parameter
    /// name, kept for output identity (method keys count it so).
    fn parameter_names(function: Node<'_>) -> Option<Vec<Node<'_>>> {
        let params = function.child_by_field_name("parameters")?;
        let mut c = params.walk();
        Some(
            params
                .named_children(&mut c)
                .filter_map(|p| p.child_by_field_name("name"))
                .collect(),
        )
    }

    /// The whitespace-separated words of every `modifiers` child: a word must equal the
    /// keyword, so annotation text (`@Named("private")`) never sets one.
    fn modifiers(decl: Node<'_>, code: &str) -> Modifiers {
        let mut modifiers = Modifiers::default();
        let mut c = decl.walk();
        for m in decl.children(&mut c).filter(|m| m.kind() == "modifiers") {
            for word in code[m.byte_range()].split_whitespace() {
                match word {
                    "public" => modifiers.public = true,
                    "protected" => modifiers.protected = true,
                    "private" => modifiers.private = true,
                    "static" => modifiers.static_ = true,
                    "final" => modifiers.final_ = true,
                    _ => {}
                }
            }
        }
        modifiers
    }

    /// A `variable_declarator`.
    fn variable_decl(n: Node<'_>) -> Option<VariableDecl<'_>> {
        (n.kind() == "variable_declarator").then(|| declarator(n))
    }

    /// A field in a `field_declaration`, a local in a `local_variable_declaration`; any other
    /// declaration (an interface's `constant_declaration`) is [`VariableScope::Other`]. The
    /// declarator itself is not read.
    fn variable_scope<'t>(_declarator: Node<'t>, declaration: Node<'t>) -> VariableScope<'t> {
        match declaration.kind() {
            "field_declaration" => VariableScope::Field(declaration),
            "local_variable_declaration" => VariableScope::Local,
            _ => VariableScope::Other,
        }
    }

    /// The first `declarator` of a `local_variable_declaration`.
    fn local_declaration(stmt: Node<'_>) -> Option<VariableDecl<'_>> {
        if stmt.kind() != "local_variable_declaration" {
            return None;
        }
        stmt.child_by_field_name("declarator").map(declarator)
    }

    /// The named children, `line_comment` and `block_comment` left out.
    fn statements(body: Node<'_>) -> Vec<Node<'_>> {
        let mut c = body.walk();
        body.named_children(&mut c)
            .filter(|n| !is_comment(*n))
            .collect()
    }

    /// The first named child of any statement: the expression of an `expression_statement`,
    /// but also, for output identity, the first part of another statement (the expression of
    /// `throw e;`, the condition of `if`, the type of a declaration).
    fn statement_expression(stmt: Node<'_>) -> Option<Node<'_>> {
        stmt.named_child(0)
    }

    /// The `body` of a `try_statement`. A `try_with_resources_statement` is another kind and
    /// gives `None`.
    fn try_body(stmt: Node<'_>) -> Option<Node<'_>> {
        (stmt.kind() == "try_statement")
            .then(|| stmt.child_by_field_name("body"))
            .flatten()
    }

    fn is_return(n: Node<'_>) -> bool {
        n.kind() == "return_statement"
    }

    /// The first named child unless it is a comment: `return /* c */ x;` returns nothing
    /// known.
    fn return_value(ret: Node<'_>) -> Option<Node<'_>> {
        ret.named_child(0).filter(|e| !is_comment(*e))
    }

    /// An `assignment_expression`.
    fn assignment(n: Node<'_>) -> Option<Assignment<'_>> {
        (n.kind() == "assignment_expression").then(|| Assignment {
            left: n.child_by_field_name("left"),
            right: n.child_by_field_name("right"),
        })
    }

    fn is_this(n: Node<'_>) -> bool {
        n.kind() == "this"
    }

    fn is_class_body(n: Node<'_>) -> bool {
        n.kind() == "class_body"
    }

    fn is_array_access(n: Node<'_>) -> bool {
        n.kind() == "array_access"
    }

    /// An `explicit_constructor_invocation` whose `constructor` field is `this` or `super`.
    fn explicit_constructor_call(n: Node<'_>) -> Option<Delegation> {
        if n.kind() != "explicit_constructor_invocation" {
            return None;
        }
        match n.child_by_field_name("constructor")?.kind() {
            "this" => Some(Delegation::This),
            "super" => Some(Delegation::Super),
            _ => None,
        }
    }

    /// The last named child of a `method_reference` when it is an `identifier`. `new` is
    /// anonymous, so `Foo::new` and `foo::new` give `Foo` and `foo`, kept for output identity;
    /// `String[]::new` gives `None`.
    fn method_reference_name(n: Node<'_>) -> Option<Node<'_>> {
        if n.kind() != "method_reference" {
            return None;
        }
        let last = u32::try_from(n.named_child_count().saturating_sub(1)).unwrap_or_default();
        n.named_child(last)
            .filter(|name| name.kind() == "identifier")
    }

    /// The type before `::new`.
    fn constructor_reference<'t>(n: Node<'_>, code: &'t str) -> Option<&'t str> {
        let last = n.child_count().checked_sub(1)?;
        if n.kind() != "method_reference" || n.child(last)?.kind() != "new" {
            return None;
        }
        n.named_child(0).map(|ty| &code[ty.byte_range()])
    }

    fn enum_constant_name(n: Node<'_>) -> Option<Node<'_>> {
        (n.kind() == "enum_constant")
            .then(|| n.child_by_field_name("name"))
            .flatten()
    }

    /// An `identifier` on the left of an `assignment_expression` (`=` and compound) or as the
    /// first named child of an `update_expression` is assigned. The `name` of a
    /// `variable_declarator`, `catch_formal_parameter`, `enhanced_for_statement`, `resource`,
    /// `formal_parameter` or `instanceof_expression` pattern, each named child of
    /// `inferred_parameters` (`(a, b) ->`, comments included), and the single `identifier`
    /// parameter of a `lambda_expression` (`a ->`) are declared. A `class_body` stops the scan.
    fn body_bindings<'t>(n: Node<'t>, bind: &mut impl FnMut(BodyBinding<'t>)) -> bool {
        match n.kind() {
            "class_body" => return false,
            "assignment_expression" => {
                if let Some(left) = n.child_by_field_name("left")
                    && left.kind() == "identifier"
                {
                    bind(BodyBinding::Assigned(left));
                }
            }
            "update_expression" => {
                if let Some(operand) = n.named_child(0)
                    && operand.kind() == "identifier"
                {
                    bind(BodyBinding::Assigned(operand));
                }
            }
            "variable_declarator"
            | "catch_formal_parameter"
            | "enhanced_for_statement"
            | "resource"
            | "formal_parameter"
            | "instanceof_expression" => {
                if let Some(name) = n.child_by_field_name("name") {
                    bind(BodyBinding::Declared(name));
                }
            }
            "inferred_parameters" => {
                let mut c = n.walk();
                for id in n.named_children(&mut c) {
                    bind(BodyBinding::Declared(id));
                }
            }
            "lambda_expression" => {
                if let Some(p) = n.child_by_field_name("parameters")
                    && p.kind() == "identifier"
                {
                    bind(BodyBinding::Declared(p));
                }
            }
            _ => {}
        }
        true
    }

    /// The `annotation` children (with arguments; a `marker_annotation` has none) of every
    /// `modifiers` child.
    fn annotations(n: Node<'_>) -> Vec<Annotation<'_>> {
        let mut annotations = Vec::new();
        let mut c = n.walk();
        for m in n.children(&mut c).filter(|m| m.kind() == "modifiers") {
            let mut mc = m.walk();
            annotations.extend(
                m.named_children(&mut mc)
                    .filter(|a| a.kind() == "annotation")
                    .map(|a| Annotation {
                        node: a,
                        name: a.child_by_field_name("name"),
                    }),
            );
        }
        annotations
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(code: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .expect("java grammar");
        parser.parse(code, None).expect("parse")
    }

    fn find<'t>(n: Node<'t>, kind: &str) -> Option<Node<'t>> {
        if n.kind() == kind {
            return Some(n);
        }
        let mut cursor = n.walk();
        n.named_children(&mut cursor).find_map(|c| find(c, kind))
    }

    #[test]
    fn java_call_site_decomposes_calls_and_constructors() {
        let code = "class T { void f(byte[] k) { Cipher.getInstance(/* c */ \"AES\"); \
                    new SecretKeySpec(k, \"AES\"); this.mode = Mode.GCM; } }";
        let tree = parse(code);
        let text = |n: Option<Node>| n.map(|n| &code[n.byte_range()]);

        let call = find(tree.root_node(), "method_invocation").expect("call");
        let site = JavaGrammar::call_site(call, code).expect("call site");
        assert!(!site.constructor);
        assert_eq!(site.node, call);
        assert_eq!(site.method, "getInstance");
        assert_eq!(text(site.name), Some("getInstance"));
        assert_eq!(text(site.receiver), Some("Cipher"));
        assert_eq!(site.type_node, None);
        assert_eq!(site.target(), site.receiver);
        let args: Vec<_> = site.args.iter().map(|a| &code[a.byte_range()]).collect();
        assert_eq!(args, ["\"AES\""], "comments are not arguments");
        let method = JavaGrammar::method_call(call, code).expect("method call");
        assert_eq!((method.receiver, method.name), (site.receiver, site.name));

        let new = find(tree.root_node(), "object_creation_expression").expect("constructor");
        let site = JavaGrammar::call_site(new, code).expect("call site");
        assert!(site.constructor);
        assert_eq!(site.method, "");
        assert_eq!(site.name, None);
        assert_eq!(site.receiver, None);
        assert_eq!(text(site.type_node), Some("SecretKeySpec"));
        assert_eq!(site.target(), site.type_node);
        assert_eq!(site.args.len(), 2);
        assert!(JavaGrammar::method_call(new, code).is_none());

        let field = find(tree.root_node(), "field_access").expect("field access");
        let access = JavaGrammar::field_access(field).expect("field access");
        assert_eq!(text(access.object), Some("this"));
        assert_eq!(text(access.field), Some("mode"));
        assert!(JavaGrammar::field_access(call).is_none());
        assert!(JavaGrammar::call_site(field, code).is_none());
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

    #[test]
    fn java_declaration_view_reads_classes_functions_and_modifiers() {
        let code = "class A extends Base { @Named(\"private\") public static final int a = 1, b; \
                    protected A(int x) { /* c */ this(x, 0); } \
                    static int f(A this, int k, String... rest) { return k; } \
                    Runnable r = new Runnable() { public void run() {} }; } \
                    interface I { int C = 1; void g(); } \
                    enum E { X(\"x\"); private int n; }";
        let tree = parse(code);
        let root = tree.root_node();
        let text = |n: Option<Node>| n.map(|n| &code[n.byte_range()]);
        let texts = |nodes: Vec<Node>| -> Vec<String> {
            nodes.iter().map(|n| code[n.byte_range()].into()).collect()
        };

        let class = find(root, "class_declaration").expect("class");
        let decl = JavaGrammar::class_decl(class).expect("class decl");
        assert!(decl.class);
        assert_eq!(text(decl.name), Some("A"));
        assert_eq!(text(decl.superclass), Some("Base"));
        let fields = JavaGrammar::class_fields(decl.body.expect("body"));
        let names: Vec<_> = fields.iter().map(|f| text(f.name)).collect();
        assert_eq!(names, [Some("a"), Some("b"), Some("r")]);
        assert_eq!(text(fields[0].value), Some("1"));
        assert_eq!(fields[1].value, None);

        let interface = find(root, "interface_declaration").expect("interface");
        let decl = JavaGrammar::class_decl(interface).expect("interface decl");
        assert!(!decl.class);
        assert!(JavaGrammar::class_fields(decl.body.expect("body")).is_empty());
        let enum_ = find(root, "enum_declaration").expect("enum");
        let decl = JavaGrammar::class_decl(enum_).expect("enum decl");
        assert!(!decl.class);
        assert!(
            JavaGrammar::class_fields(decl.body.expect("body")).is_empty(),
            "enum fields sit in enum_body_declarations"
        );
        let constant = find(root, "enum_constant").expect("enum constant");
        assert_eq!(text(JavaGrammar::enum_constant_name(constant)), Some("X"));
        assert!(JavaGrammar::class_decl(constant).is_none());

        let field = find(root, "field_declaration").expect("field");
        let modifiers = JavaGrammar::modifiers(field, code);
        assert_eq!(
            modifiers,
            Modifiers {
                public: true,
                static_: true,
                final_: true,
                ..Modifiers::default()
            },
            "annotation text is not a modifier word"
        );
        assert_eq!(JavaGrammar::declaring_class(field), Some(class));

        let ctor = find(root, "constructor_declaration").expect("constructor");
        let function = JavaGrammar::function_decl(ctor).expect("constructor decl");
        assert_eq!(function.kind, FunctionKind::Constructor);
        assert_eq!(text(function.name), Some("A"));
        assert!(JavaGrammar::modifiers(ctor, code).protected);
        assert_eq!(JavaGrammar::declaring_class(ctor), Some(class));
        let first = JavaGrammar::statements(function.body.expect("body"));
        assert_eq!(first.len(), 1, "comments are not statements");
        assert_eq!(
            JavaGrammar::explicit_constructor_call(first[0]),
            Some(Delegation::This)
        );

        let methods = all(root, "method_declaration");
        let f = JavaGrammar::function_decl(methods[0]).expect("method decl");
        assert_eq!(f.kind, FunctionKind::Method);
        assert_eq!(text(f.name), Some("f"));
        let params = JavaGrammar::parameter_names(methods[0]).expect("parameters");
        assert_eq!(
            texts(params),
            ["k"],
            "the receiver parameter has no name, nor has a varargs parameter (its name sits in \
             a declarator)"
        );
        assert_eq!(
            JavaGrammar::declaring_class(methods[1]),
            None,
            "a method of an anonymous class"
        );
        assert_eq!(
            JavaGrammar::declaring_class(methods[2]),
            None,
            "an interface method"
        );
        assert!(JavaGrammar::function_decl(class).is_none());
        assert!(JavaGrammar::is_class_body(
            find(root, "object_creation_expression")
                .and_then(|n| find(n, "class_body"))
                .expect("anonymous body")
        ));

        let declarators = all(root, "variable_declarator");
        let constant = find(interface, "constant_declaration").expect("interface constant");
        assert!(
            JavaGrammar::variable_decl(find(constant, "variable_declarator").expect("C")).is_some()
        );
        assert!(matches!(
            JavaGrammar::variable_scope(
                find(constant, "variable_declarator").expect("C"),
                constant
            ),
            VariableScope::Other
        ));
        let a = JavaGrammar::variable_decl(declarators[0]).expect("declarator");
        assert_eq!(text(a.name), Some("a"));
        assert!(matches!(
            JavaGrammar::variable_scope(declarators[0], field),
            VariableScope::Field(decl) if decl == field
        ));
        assert!(JavaGrammar::variable_decl(field).is_none());
    }

    #[test]
    fn java_declaration_view_reads_statements_and_bindings() {
        let code = "class W extends B { W() { super(1); } W(int a) { o.super(); } \
                    static Cipher f(String alg) { try { Cipher c = Cipher.getInstance(alg), d; \
                    c.init(1); return /* c */ c; } catch (Exception e) { return null; } } \
                    void g(int[] buf, int k) { int i = 0; i++; k += 1; buf[0] = 1; this.x = k; \
                    for (String s : list) {} try (InputStream in = open()) { return; } \
                    list.forEach(v -> {}); list.forEach((p, q) -> {}); \
                    Runnable r = Foo::make; r = Foo::new; r = foo::new; \
                    @SuppressWarnings(\"java:S2245\") @Deprecated int z = 0; \
                    new Object() { int hidden = 1; }; } }";
        let tree = parse(code);
        let root = tree.root_node();
        let text = |n: Option<Node>| n.map(|n| &code[n.byte_range()]);
        let texts = |nodes: Vec<Node>| -> Vec<String> {
            nodes.iter().map(|n| code[n.byte_range()].into()).collect()
        };

        let calls = all(root, "explicit_constructor_invocation");
        assert_eq!(
            JavaGrammar::explicit_constructor_call(calls[0]),
            Some(Delegation::Super)
        );
        assert_eq!(
            JavaGrammar::explicit_constructor_call(calls[1]),
            Some(Delegation::Super),
            "`o.super()` delegates to the superclass"
        );

        let methods = all(root, "method_declaration");
        let body = JavaGrammar::function_decl(methods[0])
            .and_then(|f| f.body)
            .expect("body");
        let stmts = JavaGrammar::statements(body);
        let try_body = JavaGrammar::try_body(stmts[0]).expect("try block");
        let inner = JavaGrammar::statements(try_body);
        assert_eq!(inner.len(), 3);
        let local = JavaGrammar::local_declaration(inner[0]).expect("local");
        assert_eq!(text(local.name), Some("c"), "the first declarator");
        assert_eq!(text(local.value), Some("Cipher.getInstance(alg)"));
        assert!(JavaGrammar::local_declaration(inner[1]).is_none());
        let init = JavaGrammar::statement_expression(inner[1]).expect("expression");
        assert_eq!(text(Some(init)), Some("c.init(1)"));
        assert!(JavaGrammar::is_return(inner[2]));
        assert_eq!(
            JavaGrammar::return_value(inner[2]),
            None,
            "a comment before the value reads as no value"
        );
        assert!(!JavaGrammar::is_return(inner[1]));

        let g = JavaGrammar::function_decl(methods[1])
            .and_then(|f| f.body)
            .expect("body");
        let with_resources = find(g, "try_with_resources_statement").expect("resources");
        assert_eq!(JavaGrammar::try_body(with_resources), None);
        let bare = find(with_resources, "return_statement").expect("return");
        assert_eq!(JavaGrammar::return_value(bare), None);

        let mut assigned = Vec::new();
        let mut declared = Vec::new();
        let mut stack = vec![g];
        while let Some(n) = stack.pop() {
            let descend = JavaGrammar::body_bindings(n, &mut |b| match b {
                BodyBinding::Assigned(name) => assigned.push(&code[name.byte_range()]),
                BodyBinding::Declared(name) => declared.push(&code[name.byte_range()]),
            });
            assert_eq!(descend, !JavaGrammar::is_class_body(n));
            if !descend {
                continue;
            }
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c));
        }
        assigned.sort_unstable();
        declared.sort_unstable();
        assert_eq!(assigned, ["i", "k", "r", "r"], "not `buf[0]` or `this.x`");
        assert_eq!(declared, ["i", "in", "p", "q", "r", "s", "v", "z"]);

        let assignments = all(g, "assignment_expression");
        let first = JavaGrammar::assignment(assignments[0]).expect("assignment");
        assert_eq!(
            (text(first.left), text(first.right)),
            (Some("k"), Some("1"))
        );
        let array = JavaGrammar::assignment(assignments[1]).expect("assignment");
        assert!(JavaGrammar::is_array_access(array.left.expect("left")));
        let field = JavaGrammar::assignment(assignments[2]).expect("assignment");
        let access = JavaGrammar::field_access(field.left.expect("left")).expect("access");
        assert!(JavaGrammar::is_this(access.object.expect("this")));
        assert!(JavaGrammar::assignment(all(g, "variable_declarator")[0]).is_none());

        let refs: Vec<_> = all(g, "method_reference")
            .into_iter()
            .map(|r| text(JavaGrammar::method_reference_name(r)))
            .collect();
        assert_eq!(refs, [Some("make"), Some("Foo"), Some("foo")]);

        let decls = all(g, "local_variable_declaration");
        let z = decls.last().expect("annotated local");
        let annotations = JavaGrammar::annotations(*z);
        assert_eq!(
            texts(annotations.iter().map(|a| a.node).collect()),
            ["@SuppressWarnings(\"java:S2245\")"],
            "a marker annotation has no arguments to read"
        );
        assert_eq!(text(annotations[0].name), Some("SuppressWarnings"));
        assert!(JavaGrammar::annotations(g).is_empty());
    }

    #[test]
    fn java_syntax_reads_names_literals_arrays_and_contexts() {
        let code = "class T { void f(String alg) { new SecretKeySpec(k, alg); \
                    p.setProtocols(new String[]{\"TLSv1.3\", /* c */ \"TLSv1.2\"}); \
                    p.setProtocols(protocols); } }";
        let tree = parse(code);
        let root = tree.root_node();
        let texts = |nodes: Vec<Node>| -> Vec<String> {
            nodes.iter().map(|n| code[n.byte_range()].into()).collect()
        };

        let new = find(root, "object_creation_expression").expect("constructor");
        let site = JavaGrammar::call_site(new, code).expect("call site");
        assert!(!JavaGrammar::is_name(site.target().expect("type")));
        assert!(JavaGrammar::is_name(site.args[1]));
        assert!(!JavaGrammar::is_string_literal(site.args[1]));

        let call = find(root, "method_invocation").expect("call");
        let site = JavaGrammar::call_site(call, code).expect("call site");
        assert!(JavaGrammar::is_name(site.target().expect("receiver")));
        let items = JavaGrammar::array_items(site.args[0], code).expect("array initializer");
        assert_eq!(
            texts(items.clone()),
            ["\"TLSv1.3\"", "/* c */", "\"TLSv1.2\""]
        );
        assert!(JavaGrammar::is_string_literal(items[0]));
        let statement = call.parent().and_then(|s| s.next_named_sibling());
        let plain = statement.and_then(|s| find(s, "method_invocation"));
        let plain = JavaGrammar::call_site(plain.expect("second call"), code).expect("site");
        assert_eq!(JavaGrammar::array_items(plain.args[0], code), None);

        let contexts: Vec<&str> = std::iter::successors(Some(site.args[0]), Node::parent)
            .filter(|&n| JavaGrammar::ends_expression_context(n))
            .map(|n| n.kind())
            .collect();
        assert_eq!(
            contexts,
            ["block", "method_declaration", "class_declaration"]
        );
    }
}
