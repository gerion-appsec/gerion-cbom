// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Kotlin plugin (`.kt` files): runs the crypto query on a file parsed with the fwcd
//! grammar (`tree-sitter-kotlin-codanna`), then the semantic pass (`semantic::enrich_kotlin`),
//! which reuses the JVM handlers through [`KotlinGrammar`](syntax::KotlinGrammar), then the
//! import query.
//!
//! Kotlin is a JVM language of the Maven ecosystem: its facts are `JavaContext`s, its imports
//! match the Maven library rules, and its `package` joins Java's declared packages for
//! self-import suppression. Its facts join Java's project pass: one `JavaContext::resolve` over the Java and Kotlin
//! files resolves constants, fields, wrappers and values across both languages. Kotlin records
//! its declarations under the names Java sees: a top-level declaration under the file facade
//! (`FooKt`, or the `@file:JvmName`), a companion member under the outer class (and
//! `Outer.Companion`), an `object` member under the object. Build scripts (`.kts`) are not
//! scanned.

mod queries;
pub(crate) mod syntax;

use crate::ecosystem::EcosystemId;
use crate::ecosystem::maven;
use crate::finding::{Finding, FindingKind, KeepSites};
use anyhow::Result;
use std::sync::OnceLock;
use tree_sitter::{Node, Point, Query};

use super::engine::{CaptureRouter, cached_query, library_finding, parse_with, run_routers};
use super::java::{Java, constructed_class_finding, declared_type_finding, enum_constant_finding};
use super::jvm::{JavaContext, JvmSyntax};
use super::semantic::enrich_kotlin;
use super::{FileOutput, LanguagePlugin, ProjectEnv, is_same_or_sub_package};
use queries::kotlin_crypto_query;
use syntax::KotlinGrammar;

static SCAN_QUERY: OnceLock<Query> = OnceLock::new();
static SCAN_QUERY_TEXT: OnceLock<String> = OnceLock::new();

/// The crypto patterns and the import patterns (`imports.scm`) in one query, so that a
/// file's tree is traversed once; `run_routers` splits the captures.
fn scan_query() -> &'static Query {
    cached_query(
        &SCAN_QUERY,
        tree_sitter_kotlin_codanna::LANGUAGE,
        || {
            SCAN_QUERY_TEXT.get_or_init(|| {
                format!("{}\n{}", kotlin_crypto_query(), include_str!("imports.scm"))
            })
        },
        "kotlin scan query",
    )
}

/// The Kotlin language plugin.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Kotlin;

/// The JVM crypto patterns, routed to the findings of the Java plugin. The symbol of an enum
/// constant is the whole `navigation_expression`, the grandparent of the constant's name.
fn build_crypto_router() -> CaptureRouter {
    CaptureRouter::new()
        .on_node("algo_name", |node, code, file_path| {
            let access = node.parent().and_then(|suffix| suffix.parent());
            enum_constant_finding(node, access, code, file_path)
        })
        .on("class_name", constructed_class_finding)
        .on("type_name", declared_type_finding)
}

fn build_import_router() -> CaptureRouter {
    CaptureRouter::new().on("import_path", library_finding(&maven::Maven))
}

/// The property whose declared type contains the node at `node`, if any.
fn declaration_of_type(node: Node) -> Option<Node> {
    let mut cur = node;
    while matches!(
        cur.kind(),
        "type_identifier" | "user_type" | "nullable_type"
    ) {
        cur = cur.parent()?;
    }
    (cur.kind() == "variable_declaration")
        .then(|| cur.parent())
        .flatten()
        .filter(|p| p.kind() == "property_declaration")
}

/// Test-double factories of Mockito, mockito-kotlin and `MockK`, as in Java's mock filter.
const MOCK_FACTORIES: &[&str] = &["mock", "spy", "mockStatic", "mockk", "spyk"];

/// Annotations that turn a property into a test double (Mockito, Spring, `MockK`).
const MOCK_ANNOTATIONS: &[&str] = &[
    "Mock",
    "Spy",
    "MockBean",
    "SpyBean",
    "InjectMocks",
    "MockK",
    "RelaxedMockK",
    "SpyK",
];

/// Whether the property `decl` is a test double: annotated as one (`@MockK`, `@Mock(…)`) or
/// initialised by a mock factory (`mockk()`, `mock<SecretKey>()`, `io.mockk.mockk(…)`).
fn is_mock_property(decl: Node, code: &str) -> bool {
    let annotated = KotlinGrammar::annotations(decl)
        .iter()
        .filter_map(|a| a.name)
        .any(|t| {
            let name = &code[t.byte_range()];
            MOCK_ANNOTATIONS.contains(&name.rsplit('.').next().unwrap_or(name))
        });
    annotated
        || syntax::property_value(decl)
            .and_then(|v| KotlinGrammar::method_call(v, code))
            .and_then(|call| call.name)
            .is_some_and(|name| MOCK_FACTORIES.contains(&&code[name.byte_range()]))
}

/// A property declared without a value (`lateinit var key: SecretKey`, an abstract `val`)
/// declares a type only, as a Java field without an initializer, and a test double is no use
/// (Java's rules 1 and 2): the finding at `line`, `col` on its type is not an asset.
fn is_non_use_type(root: Node, code: &str, line: usize, col: usize) -> bool {
    let Some(row) = line.checked_sub(1) else {
        return false;
    };
    let point = Point { row, column: col };
    root.descendant_for_point_range(point, point)
        .and_then(declaration_of_type)
        .is_some_and(|decl| syntax::property_value(decl).is_none() || is_mock_property(decl, code))
}

impl LanguagePlugin for Kotlin {
    type Facts = JavaContext;

    const NAME: &'static str = "Kotlin";
    const EXTENSIONS: &'static [&'static str] = &["kt"];
    const ECOSYSTEM: EcosystemId = EcosystemId::Maven;
    const PROJECT: &'static str = <Java as LanguagePlugin>::NAME;

    fn scan_file(&self, file_path: &str, code: &str) -> Result<FileOutput<JavaContext>> {
        let tree = parse_with(tree_sitter_kotlin_codanna::LANGUAGE, code, Self::NAME)?;

        let [mut findings, imports] = run_routers(
            [&build_crypto_router(), &build_import_router()],
            &tree,
            code,
            scan_query(),
            file_path,
        );

        let root = tree.root_node();
        let context = enrich_kotlin(root, code, file_path, &mut findings);
        findings.retain(|f| {
            f.kind == FindingKind::Library
                || !is_non_use_type(root, code, f.location.line, f.location.offset)
        });
        let file_pkg = context.package_name();
        findings.extend(imports.into_iter().filter(|f| {
            match (file_pkg, f.location.snippet.as_deref()) {
                (Some(pkg), Some(import_path)) => !is_same_or_sub_package(import_path, pkg),
                _ => true,
            }
        }));

        Ok(FileOutput {
            findings,
            facts: Some(context),
            syntax_errors: root.has_error(),
        })
    }

    /// Resolves constants, fields, wrappers and values with the JVM resolution. In a scan of a
    /// tree, Java's pass resolves the Kotlin facts together with Java's ([`Self::PROJECT`]);
    /// this runs only for a single-file scan.
    fn resolve_project(
        &self,
        facts: Vec<JavaContext>,
        _env: &ProjectEnv<'_>,
        findings: &mut Vec<Finding>,
    ) -> KeepSites {
        JavaContext::resolve(facts, findings)
    }

    /// The file's `package` header.
    fn declared_package<'f>(&self, facts: &'f JavaContext) -> Option<&'f str> {
        facts.package_name()
    }

    /// `*Test`, `*Tests`, `*IT` (`JUnit` and Failsafe) and `*Spec` (Kotest).
    fn is_test_file_name(&self, stem: &str) -> bool {
        ["Test", "Tests", "IT", "Spec"]
            .iter()
            .any(|s| stem.ends_with(s))
    }
}
