// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tests of the role tables: each grammar lists exactly the kinds that the walk dispatches on
//! for that language, with their role.

use super::{Grammar, Role};
use crate::lang::java::syntax::JavaGrammar;
use crate::lang::kotlin::syntax::KotlinGrammar;
use crate::lang::python::syntax::PythonGrammar;
use std::collections::{BTreeMap, BTreeSet};

/// Every node kind that the walk dispatches on, as a value, type, method, scope, branch or
/// for-each. Kinds that a handler only compares a child against (`this`,
/// `modifiers`, `comment`) are not dispatch and are not listed.
const VISITED_KINDS: &[&str] = &[
    "import_statement",
    "import_from_statement",
    "package_declaration",
    "import_declaration",
    "class_declaration",
    "interface_declaration",
    "enum_declaration",
    "method_declaration",
    "constructor_declaration",
    "class_definition",
    "function_definition",
    "lambda",
    "block",
    "enhanced_for_statement",
    "if_statement",
    "for_statement",
    "while_statement",
    "try_statement",
    "switch_expression",
    "match_statement",
    "identifier",
    "type_identifier",
    "string",
    "string_literal",
    "array_initializer",
    "array_creation_expression",
    "list",
    "tuple",
    "set",
    "binary_operator",
    "boolean_operator",
    "default_parameter",
    "typed_default_parameter",
    "binary_expression",
    "integer",
    "decimal_integer_literal",
    "argument_list",
    "parenthesized_expression",
    "ternary_expression",
    "conditional_expression",
    "keyword_argument",
    "cast_expression",
    "resource",
    "formal_parameter",
    "attribute",
    "field_access",
    "as_pattern",
    "enum_constant",
    "return_statement",
    "update_expression",
    "explicit_constructor_invocation",
    "method_reference",
    "call",
    "method_invocation",
    "object_creation_expression",
    "variable_declarator",
    "assignment",
    "assignment_expression",
];

/// The Java kinds of the old `visit` and their roles.
const JAVA_ROLES: &[(&str, Role)] = &[
    ("import_declaration", Role::Import),
    ("package_declaration", Role::Package),
    ("class_declaration", Role::TypeDecl),
    ("interface_declaration", Role::TypeDecl),
    ("enum_declaration", Role::TypeDecl),
    ("method_declaration", Role::Function),
    ("constructor_declaration", Role::Function),
    ("block", Role::Block),
    ("enhanced_for_statement", Role::ForEach),
    ("if_statement", Role::Branch),
    ("for_statement", Role::Branch),
    ("while_statement", Role::Branch),
    ("try_statement", Role::Branch),
    ("switch_expression", Role::Branch),
    ("identifier", Role::Identifier),
    ("type_identifier", Role::Identifier),
    ("string_literal", Role::StringLit),
    ("decimal_integer_literal", Role::IntegerLit),
    ("array_initializer", Role::Sequence),
    ("binary_expression", Role::Binary),
    ("ternary_expression", Role::Conditional),
    ("argument_list", Role::Arguments),
    ("parenthesized_expression", Role::Parenthesized),
    ("cast_expression", Role::Cast),
    ("field_access", Role::FieldAccess),
    ("method_invocation", Role::Call),
    ("object_creation_expression", Role::Call),
    ("variable_declarator", Role::Assignment),
    ("assignment_expression", Role::Assignment),
    ("array_creation_expression", Role::Specific),
    ("resource", Role::Specific),
    ("formal_parameter", Role::Specific),
    ("enum_constant", Role::Specific),
    ("return_statement", Role::Specific),
    ("update_expression", Role::Specific),
    ("explicit_constructor_invocation", Role::Specific),
    ("method_reference", Role::Specific),
];

/// The Python kinds of the old `visit` and their roles.
const PYTHON_ROLES: &[(&str, Role)] = &[
    ("import_statement", Role::Import),
    ("import_from_statement", Role::Import),
    ("class_definition", Role::TypeDecl),
    ("function_definition", Role::Function),
    ("lambda", Role::Lambda),
    ("if_statement", Role::Branch),
    ("for_statement", Role::Branch),
    ("while_statement", Role::Branch),
    ("try_statement", Role::Branch),
    ("match_statement", Role::Branch),
    ("identifier", Role::Identifier),
    ("string", Role::StringLit),
    ("integer", Role::IntegerLit),
    ("list", Role::Sequence),
    ("tuple", Role::Sequence),
    ("set", Role::Sequence),
    ("binary_operator", Role::Binary),
    ("conditional_expression", Role::Conditional),
    ("argument_list", Role::Arguments),
    ("parenthesized_expression", Role::Parenthesized),
    ("keyword_argument", Role::Keyword),
    ("attribute", Role::FieldAccess),
    ("call", Role::Call),
    ("assignment", Role::Assignment),
    ("boolean_operator", Role::Specific),
    ("default_parameter", Role::Specific),
    ("typed_default_parameter", Role::Specific),
    ("as_pattern", Role::Specific),
];

/// The Kotlin role table, checked against the grammar only.
const KOTLIN_ROLES: &[(&str, Role)] = &[
    ("import_header", Role::Import),
    ("package_header", Role::Package),
    ("class_declaration", Role::TypeDecl),
    ("object_declaration", Role::TypeDecl),
    ("function_declaration", Role::Function),
    ("secondary_constructor", Role::Function),
    ("anonymous_initializer", Role::Function),
    ("lambda_literal", Role::Lambda),
    ("anonymous_function", Role::Lambda),
    ("statements", Role::Block),
    ("for_statement", Role::ForEach),
    ("if_expression", Role::Branch),
    ("when_expression", Role::Branch),
    ("while_statement", Role::Branch),
    ("do_while_statement", Role::Branch),
    ("try_expression", Role::Branch),
    ("simple_identifier", Role::Identifier),
    ("type_identifier", Role::Identifier),
    ("interpolated_identifier", Role::Identifier),
    ("integer_literal", Role::IntegerLit),
    ("additive_expression", Role::Binary),
    ("multiplicative_expression", Role::Binary),
    ("infix_expression", Role::Binary),
    ("value_arguments", Role::Arguments),
    ("parenthesized_expression", Role::Parenthesized),
    ("interpolated_expression", Role::Parenthesized),
    ("long_literal", Role::Parenthesized),
    ("unsigned_literal", Role::Parenthesized),
    ("value_argument", Role::Keyword),
    ("as_expression", Role::Cast),
    ("navigation_expression", Role::FieldAccess),
    ("call_expression", Role::Call),
    ("property_declaration", Role::Assignment),
    ("assignment", Role::Assignment),
    ("string_literal", Role::Specific),
    ("jump_expression", Role::Specific),
    ("postfix_expression", Role::Specific),
    ("prefix_expression", Role::Specific),
    ("parameter", Role::Specific),
    ("class_parameter", Role::Specific),
    ("enum_entry", Role::Specific),
    ("callable_reference", Role::Specific),
    ("constructor_delegation_call", Role::Specific),
    ("delegation_specifier", Role::Specific),
];

/// The named, visible node kinds of a tree-sitter grammar.
fn named_kinds(language: &tree_sitter::Language) -> BTreeSet<String> {
    let count = u16::try_from(language.node_kind_count()).expect("fewer than 65536 kinds");
    (0..count)
        .filter(|id| language.node_kind_is_named(*id) && language.node_kind_is_visible(*id))
        .filter_map(|id| language.node_kind_for_id(id))
        .map(str::to_owned)
        .collect()
}

/// Checks a role table against the grammar's own kinds: every listed kind is a named kind of
/// the grammar, and the grammar's `role` gives the listed role for every named kind and `Other`
/// for every kind not listed. Returns the grammar's kinds and the table.
fn assert_roles<'t, G: Grammar>(
    language: &tree_sitter::Language,
    table: &[(&'t str, Role)],
) -> (BTreeSet<String>, BTreeMap<&'t str, Role>) {
    let kinds = named_kinds(language);
    let listed: BTreeMap<&str, Role> = table.iter().copied().collect();
    assert_eq!(listed.len(), table.len(), "a kind is listed twice");
    for kind in listed.keys() {
        assert!(
            kinds.contains(*kind),
            "`{kind}` is not a kind of the grammar"
        );
    }
    for kind in &kinds {
        let expected = listed.get(kind.as_str()).copied().unwrap_or(Role::Other);
        assert_eq!(G::role(kind), expected, "role of `{kind}`");
    }
    (kinds, listed)
}

/// Checks a role table against the grammar's own kinds and the old `visit`:
/// - every listed kind is a named kind of the grammar;
/// - the grammar's `role` gives the listed role for every named kind, and `Other` for every
///   kind not listed;
/// - the listed kinds are exactly the old `visit` kinds that exist in the grammar, minus
///   `guarded_out`, the kinds the old `visit` only handled under the other language's check.
fn assert_table<G: Grammar>(
    language: &tree_sitter::Language,
    table: &[(&str, Role)],
    guarded_out: &[&str],
) {
    let (kinds, listed) = assert_roles::<G>(language, table);
    let old: BTreeSet<&str> = VISITED_KINDS
        .iter()
        .copied()
        .filter(|kind| kinds.contains(*kind) && !guarded_out.contains(kind))
        .collect();
    let listed: BTreeSet<&str> = listed.keys().copied().collect();
    assert_eq!(listed, old);
}

#[test]
fn java_roles_cover_exactly_the_old_java_dispatch() {
    assert_table::<JavaGrammar>(&tree_sitter_java::LANGUAGE.into(), JAVA_ROLES, &[]);
}

#[test]
fn python_roles_cover_exactly_the_old_python_dispatch() {
    // `block` (scope and merge) and `return_statement` were handled only for Java.
    assert_table::<PythonGrammar>(
        &tree_sitter_python::LANGUAGE.into(),
        PYTHON_ROLES,
        &["block", "return_statement"],
    );
}

#[test]
fn kotlin_roles_list_named_kinds_of_the_grammar() {
    assert_roles::<KotlinGrammar>(&tree_sitter_kotlin_codanna::LANGUAGE.into(), KOTLIN_ROLES);
}

#[test]
fn every_old_visit_kind_belongs_to_one_of_the_grammars() {
    let java = named_kinds(&tree_sitter_java::LANGUAGE.into());
    let python = named_kinds(&tree_sitter_python::LANGUAGE.into());
    for kind in VISITED_KINDS {
        assert!(
            java.contains(*kind) || python.contains(*kind),
            "`{kind}` is in neither grammar"
        );
    }
}

/// The old `visit` dispatched these kinds without a language check, to a handler of one
/// language. They do not exist in the other grammar, so a frontend never meets them and its
/// walk has no arm for them.
#[test]
fn unguarded_old_arms_never_meet_the_other_grammar() {
    let java = named_kinds(&tree_sitter_java::LANGUAGE.into());
    for kind in ["import_statement", "import_from_statement", "call"] {
        assert!(!java.contains(kind), "`{kind}` is a Java kind");
    }
    let python = named_kinds(&tree_sitter_python::LANGUAGE.into());
    for kind in [
        "package_declaration",
        "import_declaration",
        "method_declaration",
        "method_invocation",
        "object_creation_expression",
    ] {
        assert!(!python.contains(kind), "`{kind}` is a Python kind");
    }
}
