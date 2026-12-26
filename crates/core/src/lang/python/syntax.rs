// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! How the shared walk reads tree-sitter-python: the node-kind roles and the literal,
//! conditional and arithmetic syntax ([`Grammar`]), and how a value flows up to its security
//! use ([`TaintSyntax`]).

use super::integer_literal;
use crate::lang::semantic::{ArgPos, Grammar, Role, Step, TaintSyntax, Value, fold_python};
use tree_sitter::Node;

/// The [`Grammar`] of tree-sitter-python.
///
/// Python's `block` is [`Role::Other`]: a suite is not a binding scope, and updates inside it
/// stay without a merge step. `return_statement` is [`Role::Other`] too.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PythonGrammar;

impl Grammar for PythonGrammar {
    fn role(kind: &str) -> Role {
        match kind {
            "import_statement" | "import_from_statement" => Role::Import,
            "class_definition" => Role::TypeDecl,
            "function_definition" => Role::Function,
            "lambda" => Role::Lambda,
            "if_statement" | "for_statement" | "while_statement" | "try_statement"
            | "match_statement" => Role::Branch,
            "identifier" => Role::Identifier,
            "string" => Role::StringLit,
            "integer" => Role::IntegerLit,
            "list" | "tuple" | "set" => Role::Sequence,
            "binary_operator" => Role::Binary,
            "conditional_expression" => Role::Conditional,
            "argument_list" => Role::Arguments,
            "parenthesized_expression" => Role::Parenthesized,
            "keyword_argument" => Role::Keyword,
            "attribute" => Role::FieldAccess,
            "call" => Role::Call,
            "assignment" => Role::Assignment,
            "boolean_operator" | "default_parameter" | "typed_default_parameter" | "as_pattern" => {
                Role::Specific
            }
            _ => Role::Other,
        }
    }

    /// Reads the `0x`, `0o` and `0b` prefixes and `_` separators; `0` has no value.
    fn integer(n: Node<'_>, code: &str) -> Option<u32> {
        integer_literal(n, code)
    }

    /// A `b`/`B` prefix gives the byte length of a plain ASCII literal without escapes or
    /// quotes inside; a quoted string without prefix gives its text. Other prefixes (`f`, `r`,
    /// `u`) are [`Value::Unknown`].
    fn string(n: Node<'_>, code: &str) -> Value {
        let text = &code[n.byte_range()];
        if text.starts_with(['b', 'B']) {
            bytes_text(text)
                .and_then(|v| u32::try_from(v.len()).ok())
                .map(Value::Bytes)
                .unwrap_or_default()
        } else if text.starts_with(['"', '\'']) {
            Value::Literal(text.trim_matches(['"', '\'']).into())
        } else {
            Value::Unknown
        }
    }

    /// `<consequence> if <condition> else <alternative>`.
    fn conditional_branches(n: Node<'_>) -> [Option<Node<'_>>; 2] {
        [n.named_child(0), n.named_child(2)]
    }

    /// Adds `**` for exponents up to 30.
    fn fold(left: &Value, op: &str, right: &Value) -> Value {
        fold_python(left, op, right)
    }

    /// Comments are named children in tree-sitter-python and are not items.
    fn skips_in_sequence(kind: &str) -> bool {
        kind == "comment"
    }
}

/// Calls that return their argument or receiver re-encoded: `"".join(...)`, `str(x)`, `x.hex()`.
const RE_ENCODINGS: &[&str] = &[
    "str",
    "bytes",
    "bytearray",
    "int",
    "hex",
    "format",
    "join",
    "encode",
    "decode",
    "to_bytes",
    "b64encode",
    "urlsafe_b64encode",
    "b32encode",
    "b16encode",
    "hexlify",
    "zfill",
    "upper",
    "lower",
    "list",
    "tuple",
];

/// Expressions through which a value flows unchanged or re-encoded into its parent.
const PASS_THROUGH: &[&str] = &[
    "binary_operator",
    "parenthesized_expression",
    "generator_expression",
    "list_comprehension",
    "interpolation",
    "string",
    "concatenated_string",
    "list",
    "tuple",
    "dictionary",
    "expression_list",
    "subscript",
    "await",
];

/// The text of the bytes literal `literal` (`b"…"`), when it is plain ASCII without escapes or
/// quotes inside.
pub(in crate::lang) fn bytes_text(literal: &str) -> Option<&str> {
    let quoted = literal.strip_prefix(['b', 'B'])?;
    let quote = quoted.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let text = quoted.trim_matches(quote);
    (text.is_ascii() && !text.contains(['\\', '"', '\''])).then_some(text)
}

/// The text of `n`.
fn text<'t>(n: Node<'_>, code: &'t str) -> &'t str {
    &code[n.byte_range()]
}

/// The position of `arg` among the positional arguments of `args`.
fn positional_index(args: Node, arg: Node) -> Option<usize> {
    let mut c = args.walk();
    args.named_children(&mut c)
        .filter(|a| a.kind() != "keyword_argument")
        .position(|a| a == arg)
}

/// The name a call is made by: the attribute of `obj.f(...)` or `f` itself.
fn callee_name<'t>(func: Node<'_>, code: &'t str) -> &'t str {
    func.child_by_field_name("attribute")
        .map_or_else(|| text(func, code), |a| text(a, code))
}

impl TaintSyntax for PythonGrammar {
    /// An assignment stores the value on its right side; an argument list and a keyword
    /// argument record the position for the call above them; a dictionary entry passes its key;
    /// a re-encoding method passes its receiver on; a conditional expression passes its
    /// branches but not its condition.
    fn step<'t>(parent: Node<'t>, cur: Node<'t>, code: &'t str) -> Step<'t> {
        match parent.kind() {
            "assignment" | "augmented_assignment" => match parent.child_by_field_name("left") {
                Some(lhs) if lhs != cur => Step::Store {
                    name: text(lhs, code),
                    local: lhs.kind() == "identifier",
                },
                _ => Step::Stop,
            },
            "argument_list" => match positional_index(parent, cur) {
                Some(index) => Step::Argument(ArgPos::Positional(index)),
                None => Step::Flow(parent),
            },
            "keyword_argument" => match parent.child_by_field_name("name") {
                Some(name) => Step::Argument(ArgPos::Keyword(text(name, code))),
                None => Step::Stop,
            },
            "pair" => {
                if parent.child_by_field_name("value") != Some(cur) {
                    return Step::Stop;
                }
                match parent.child_by_field_name("key") {
                    Some(key) => Step::Entry(text(key, code).trim_matches(['"', '\''])),
                    None => Step::Stop,
                }
            }
            "call" => {
                if parent.child_by_field_name("function").is_none() {
                    return Step::Stop;
                }
                Step::Call {
                    call: parent,
                    at: None,
                }
            }
            // `x.hex()`: the receiver flows into a re-encoding method's result.
            "attribute" => {
                let Some(attr) = parent.child_by_field_name("attribute") else {
                    return Step::Stop;
                };
                let Some(call) = parent.parent().filter(|c| c.kind() == "call") else {
                    return Step::Stop;
                };
                if parent.child_by_field_name("object") != Some(cur)
                    || !RE_ENCODINGS.contains(&text(attr, code))
                {
                    return Step::Stop;
                }
                Step::Flow(call)
            }
            "conditional_expression" if parent.named_child(1) == Some(cur) => Step::Stop,
            "conditional_expression" => Step::Flow(parent),
            "return_statement" => Step::Return(parent),
            kind if PASS_THROUGH.contains(&kind) => Step::Flow(parent),
            _ => Step::Stop,
        }
    }

    /// A call whose callee name (`str`, the attribute of `x.hex`) is in the re-encoding table.
    fn re_encodes(call: Node<'_>, code: &str) -> bool {
        call.child_by_field_name("function")
            .is_some_and(|func| RE_ENCODINGS.contains(&callee_name(func, code)))
    }

    fn passes_through(kind: &str) -> bool {
        PASS_THROUGH.contains(&kind)
    }
}
