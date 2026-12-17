// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A test-only toy language: the proof that a language plugs into the pipeline through
//! [`LanguagePlugin`] and an injected registry, without entering [`super::REGISTRY`].
//!
//! The toy scans `.toyj` files with the tree-sitter-java grammar and three rules: one
//! constructor and one factory from `config.toml`, and one import rule in the test ecosystem
//! [`ToyEcosystem`]. Its typed facts carry string constants and factory calls whose argument
//! is a constant; the project pass resolves them across the toy files of the scan. The tests
//! in `tests.rs` inject `Toy` through `pipeline::collect_with` beside Java and Python.
//!
//! Position: compiled only with `cfg(test)`; nothing in the production path names it.

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use anyhow::Result;
use serde::Deserialize;
use tree_sitter::{Node, Query, QueryCursor, StreamingIterator, Tree};

use super::engine::{
    CaptureRouter, asset_finding, cached_query, library_finding, parse_with, run_routers,
};
use super::jvm::names::parse_jca_string;
use super::{FileOutput, LanguagePlugin, ProjectEnv};
use crate::ecosystem::{Ecosystem, EcosystemId, LibraryRule, Versions, lookup_library_in};
use crate::finding::{Finding, FindingKind, KeepSites};

/// PURL of the toy crypto library (a `generic` PURL: no real ecosystem has it).
pub(super) const TOY_CRYPTO: &str = "pkg:generic/toy-crypto";

/// The import rule of the toy ecosystem: `org.toy.crypto` and its sub-packages.
static LIBRARIES: &[LibraryRule] = &[LibraryRule::package(
    &["org.toy.crypto"],
    "Toy Crypto",
    TOY_CRYPTO,
)];

/// The test ecosystem of the toy language. It has no manifests; it is searched only by the
/// toy plugin, never through [`crate::ecosystem::ECOSYSTEMS`].
#[derive(Clone, Copy, Debug)]
pub(super) struct ToyEcosystem;

impl Ecosystem for ToyEcosystem {
    fn id(&self) -> EcosystemId {
        EcosystemId::Toy
    }

    fn purl_type(&self) -> &'static str {
        "generic"
    }

    fn separator(&self) -> char {
        '.'
    }

    fn libraries(&self) -> &'static [LibraryRule] {
        LIBRARIES
    }

    fn is_manifest(&self, _file_name: &str) -> bool {
        false
    }

    fn read_versions(&self, _manifests: &[(String, String)], _versions: &mut Versions) {}
}

/// The toy detection rules (`config.toml`).
#[derive(Debug, Deserialize)]
struct ToyConfig {
    constructors: Vec<ConstructorRule>,
    factories: Vec<FactoryRule>,
}

/// `new <type>()` is `algorithm`.
#[derive(Debug, Deserialize)]
struct ConstructorRule {
    #[serde(rename = "type")]
    type_: String,
    algorithm: String,
}

/// `<receiver>.<method>(<algorithm>)`, with a string literal or a constant name.
#[derive(Debug, Deserialize)]
struct FactoryRule {
    receiver: String,
    method: String,
}

/// The embedded toy configuration, parsed once per process.
///
/// # Panics
///
/// Panics when the embedded `config.toml` is invalid, a programmer error.
fn config() -> &'static ToyConfig {
    static CONFIG: OnceLock<ToyConfig> = OnceLock::new();
    CONFIG.get_or_init(|| toml::from_str(include_str!("config.toml")).expect("toy config"))
}

/// The pattern of a factory call of `rule` whose first argument is a `node` captured as
/// `capture`.
fn factory_pattern(rule: &FactoryRule, node: &str, capture: &str) -> String {
    format!(
        r#"(method_invocation
  object: (identifier) @toy_receiver
  name: (identifier) @toy_method
  arguments: (argument_list . ({node}) @{capture})
  (#eq? @toy_receiver "{}")
  (#eq? @toy_method "{}"))"#,
        rule.receiver, rule.method
    )
}

/// Query text of the asset rules: constructors and factories with a string literal.
fn crypto_query_text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| {
        let cfg = config();
        let constructors = cfg.constructors.iter().map(|rule| {
            format!(
                r#"(object_creation_expression
  type: (type_identifier) @toy_constructor
  (#eq? @toy_constructor "{}"))"#,
                rule.type_
            )
        });
        let factories = cfg
            .factories
            .iter()
            .map(|rule| factory_pattern(rule, "string_literal", "toy_algorithm"));
        constructors.chain(factories).collect::<Vec<_>>().join("\n")
    })
}

/// Query text of the facts: string fields and factories whose argument is a name.
fn facts_query_text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| {
        let constants = r"(field_declaration
  declarator: (variable_declarator
    name: (identifier) @toy_constant
    value: (string_literal) @toy_constant_value))";
        std::iter::once(constants.to_string())
            .chain(
                config()
                    .factories
                    .iter()
                    .map(|rule| factory_pattern(rule, "identifier", "toy_constant_use")),
            )
            .collect::<Vec<_>>()
            .join("\n")
    })
}

/// The crypto and import patterns in one query, as the real plugins compile them.
fn scan_query() -> &'static Query {
    static QUERY: OnceLock<Query> = OnceLock::new();
    static TEXT: OnceLock<String> = OnceLock::new();
    cached_query(
        &QUERY,
        tree_sitter_java::LANGUAGE,
        || {
            TEXT.get_or_init(|| {
                format!(
                    "{}\n(import_declaration (scoped_identifier) @toy_import)",
                    crypto_query_text()
                )
            })
        },
        "toy scan query",
    )
}

fn facts_query() -> &'static Query {
    static QUERY: OnceLock<Query> = OnceLock::new();
    cached_query(
        &QUERY,
        tree_sitter_java::LANGUAGE,
        facts_query_text,
        "toy facts query",
    )
}

/// An algorithm asset for `name`, as the catalog normalises it, at `path:line:col`.
fn algorithm(name: &str, snippet: &str, path: &str, line: usize, col: usize) -> Option<Finding> {
    let (canonical, props) = parse_jca_string(name)?;
    Some(asset_finding(
        canonical,
        format!("Detected toy algorithm: {name}"),
        props,
        snippet,
        path,
        line,
        col,
    ))
}

fn crypto_router() -> CaptureRouter {
    CaptureRouter::new()
        .on("toy_constructor", |text, line, col, path| {
            let rule = config().constructors.iter().find(|r| r.type_ == text)?;
            algorithm(&rule.algorithm, text, path, line, col)
        })
        .on("toy_algorithm", |text, line, col, path| {
            algorithm(text.trim_matches('"'), text, path, line, col)
        })
}

fn import_router() -> CaptureRouter {
    CaptureRouter::new().on("toy_import", library_finding(&ToyEcosystem))
}

/// A factory call whose algorithm is a constant name, resolved by the project pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingFactory {
    constant: String,
    path: String,
    line: usize,
    col: usize,
}

/// Per-file facts of the toy language.
#[derive(Debug, Default)]
pub(super) struct ToyFacts {
    /// String fields of the file: (name, value without quotes), in source order.
    constants: Vec<(String, String)>,
    /// Factory calls with a constant argument, in source order.
    pending: Vec<PendingFactory>,
}

fn node_text<'c>(node: Node<'_>, code: &'c str) -> &'c str {
    &code[node.byte_range()]
}

fn collect_facts(tree: &Tree, code: &str, path: &str) -> ToyFacts {
    let query = facts_query();
    let names = query.capture_names();
    let mut facts = ToyFacts::default();
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(query, tree.root_node(), code.as_bytes());
    while let Some(found) = matches.next() {
        let capture = |wanted: &str| {
            found
                .captures()
                .iter()
                .find(|c| names[c.index as usize] == wanted)
                .map(|c| c.node)
        };
        if let (Some(name), Some(value)) = (capture("toy_constant"), capture("toy_constant_value"))
        {
            facts.constants.push((
                node_text(name, code).to_string(),
                node_text(value, code).trim_matches('"').to_string(),
            ));
        } else if let Some(used) = capture("toy_constant_use") {
            let pos = used.start_position();
            facts.pending.push(PendingFactory {
                constant: node_text(used, code).to_string(),
                path: path.to_string(),
                line: pos.row + 1,
                col: pos.column,
            });
        }
    }
    facts
}

/// The toy language plugin. Never in [`super::REGISTRY`]; the tests inject it.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Toy;

impl LanguagePlugin for Toy {
    type Facts = ToyFacts;
    const NAME: &'static str = "Toy";
    const EXTENSIONS: &'static [&'static str] = &["toyj"];
    const ECOSYSTEM: EcosystemId = EcosystemId::Toy;

    fn scan_file(&self, path: &str, code: &str) -> Result<FileOutput<ToyFacts>> {
        let tree = parse_with(tree_sitter_java::LANGUAGE, code, Self::NAME)?;
        let [mut findings, imports] = run_routers(
            [&crypto_router(), &import_router()],
            &tree,
            code,
            scan_query(),
            path,
        );
        findings.extend(imports);
        Ok(FileOutput {
            findings,
            facts: Some(collect_facts(&tree, code, path)),
            syntax_errors: tree.root_node().has_error(),
        })
    }

    /// Resolves factory calls with a constant argument against the string fields of every
    /// toy file of the scan; the first definition in path order wins.
    fn resolve_project(
        &self,
        facts: Vec<ToyFacts>,
        _env: &ProjectEnv<'_>,
        findings: &mut Vec<Finding>,
    ) -> KeepSites {
        let mut constants: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in facts.iter().flat_map(|f| &f.constants) {
            constants
                .entry(name.clone())
                .or_insert_with(|| value.clone());
        }
        for site in facts.iter().flat_map(|f| &f.pending) {
            if let Some(value) = constants.get(&site.constant) {
                findings.extend(algorithm(
                    value,
                    &site.constant,
                    &site.path,
                    site.line,
                    site.col,
                ));
            }
        }
        KeepSites::default()
    }
}
