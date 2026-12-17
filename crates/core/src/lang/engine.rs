// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Building blocks shared by the language plugins: parsing, query caching, capture routing,
//! the common finding builders and the single-file `scan_code`.
//!
//! `CaptureRouter` dispatches the captures of a tree-sitter query to per-capture handler
//! closures and collects the findings they return, in match order. The first handler registered
//! for a capture name serves it. Nothing here holds language knowledge: each plugin passes its
//! grammar, its query text and its handlers. Position: called by every plugin's `scan_file`.

use std::fmt;
use std::sync::OnceLock;

use anyhow::Result;
use tree_sitter::{Language, Node, Parser, Query, QueryCursor, StreamingIterator, Tree};

use super::{DynLanguage, ProjectEnv};
use crate::ecosystem::{Ecosystem, lookup_library_in};
use crate::finding::{Confidence, FileLocation, Finding, FindingKind, drop_superseded_unresolved};
use crate::model::CryptoProperties;

/// Joins query alternatives into a regular-expression alternation (`a|b|c`).
pub(crate) fn alternation(items: &[String]) -> String {
    items.join("|")
}

/// Parses `code` with `grammar`. One parser per call.
///
/// # Errors
///
/// Returns an error when the grammar cannot be loaded or tree-sitter returns no tree;
/// `language` names the language in that message.
pub(crate) fn parse_with(grammar: impl Into<Language>, code: &str, language: &str) -> Result<Tree> {
    let grammar: Language = grammar.into();
    let mut parser = Parser::new();
    parser.set_language(&grammar)?;
    parser
        .parse(code, None)
        .ok_or_else(|| anyhow::anyhow!("Failed to parse {language} code"))
}

/// The query compiled from `source` for `grammar`, compiled once per process into `cell`.
///
/// # Panics
///
/// Panics when the query text is invalid, which is a programmer error in embedded data;
/// `what` names the query in the message. Every plugin's scanner tests compile its queries.
pub(crate) fn cached_query(
    cell: &'static OnceLock<Query>,
    grammar: impl Into<Language>,
    source: impl FnOnce() -> &'static str,
    what: &str,
) -> &'static Query {
    cell.get_or_init(|| {
        Query::new(&grammar.into(), source())
            .unwrap_or_else(|error| panic!("{what} is invalid: {error:?}"))
    })
}

/// A directly detected cryptographic asset: `snippet` is the matched source text at
/// `path:line:col`, with `Confidence::Direct` and no symbol.
pub(crate) fn asset_finding(
    name: String,
    description: String,
    props: CryptoProperties,
    snippet: &str,
    path: &str,
    line: usize,
    col: usize,
) -> Finding {
    Finding {
        direct_algorithm: None,
        provider_purl: None,
        kind: FindingKind::Asset,
        name,
        description,
        properties: Some(props),
        purl: None,
        location: FileLocation {
            symbol: None,
            confidence: Confidence::Direct,
            path: path.to_string(),
            line,
            offset: col,
            snippet: Some(snippet.to_string()),
        },
    }
}

/// A capture handler that returns the library finding of an import path that a rule of
/// `ecosystem` names, the importing language's ecosystem.
pub(crate) fn library_finding(
    ecosystem: &'static dyn Ecosystem,
) -> impl Fn(&str, usize, usize, &str) -> Option<Finding> + Send + Sync + 'static {
    move |import_path, line, col, path| library_finding_in(ecosystem, import_path, line, col, path)
}

/// The library finding of `import_path` in the rules of `ecosystem`, if one names it.
fn library_finding_in(
    ecosystem: &dyn Ecosystem,
    import_path: &str,
    line: usize,
    col: usize,
    path: &str,
) -> Option<Finding> {
    let (lib_name, purl) = lookup_library_in([ecosystem], import_path)?;
    Some(Finding {
        direct_algorithm: None,
        provider_purl: None,
        kind: FindingKind::Library,
        name: lib_name.to_string(),
        purl: Some(purl.to_string()),
        description: format!("Detected library import: {import_path}"),
        properties: None,
        location: FileLocation {
            symbol: None,
            confidence: Confidence::Direct,
            path: path.to_string(),
            line,
            offset: col,
            snippet: Some(import_path.to_string()),
        },
    })
}

/// Scans one file on its own (`scan_code_str`): the file's findings after its language's
/// project pass over this file alone, without a scan root, and after dropping superseded
/// unresolved assets.
///
/// # Errors
///
/// Returns the error of the plugin's `scan_file`.
pub(crate) fn scan_code(
    language: &dyn DynLanguage,
    path: &str,
    code: &str,
) -> Result<Vec<Finding>> {
    let scan = language.scan_file(path, code)?;
    let mut findings = scan.findings;
    let keep = language.resolve_project(
        scan.context.into_iter().collect(),
        &ProjectEnv::DETACHED,
        &mut findings,
    );
    drop_superseded_unresolved(&mut findings, &keep);
    Ok(findings)
}

type Handler = Box<dyn Fn(Node, &str, &str) -> Option<Finding> + Send + Sync>;

/// Routes the captures of a query to handlers by capture name.
pub(crate) struct CaptureRouter {
    handlers: Vec<(String, Handler)>,
}

impl fmt::Debug for CaptureRouter {
    // The handlers are closures, which have no `Debug`; show the capture names they serve.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureRouter")
            .field(
                "captures",
                &self
                    .handlers
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Default for CaptureRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl CaptureRouter {
    /// A router without handlers.
    pub(crate) fn new() -> Self {
        Self {
            handlers: Vec::new(),
        }
    }

    /// Serves `capture` with `handler(text, line, column, path)`, where `line` is 1-based.
    #[must_use]
    pub(crate) fn on(
        self,
        capture: impl Into<String>,
        handler: impl Fn(&str, usize, usize, &str) -> Option<Finding> + Send + Sync + 'static,
    ) -> Self {
        self.on_node(capture, move |node, code, path| {
            let pos = node.start_position();
            handler(&code[node.byte_range()], pos.row + 1, pos.column, path)
        })
    }

    /// Serves `capture` with `handler(node, code, path)`.
    #[must_use]
    pub(crate) fn on_node(
        mut self,
        capture: impl Into<String>,
        handler: impl Fn(Node, &str, &str) -> Option<Finding> + Send + Sync + 'static,
    ) -> Self {
        self.handlers.push((capture.into(), Box::new(handler)));
        self
    }

    /// The handler that serves `capture`, if any.
    fn handler(&self, capture: &str) -> Option<&Handler> {
        self.handlers
            .iter()
            .find(|(name, _)| name == capture)
            .map(|(_, handler)| handler)
    }
}

/// Runs `query` over `tree` once and routes each capture to the router that serves its
/// name, returning each router's findings in match order.
///
/// A plugin compiles its crypto and import patterns into one query, so the tree is
/// traversed once. The routers must serve disjoint capture names; debug builds check it.
pub(crate) fn run_routers<const N: usize>(
    routers: [&CaptureRouter; N],
    tree: &Tree,
    code: &str,
    query: &Query,
    file_path: &str,
) -> [Vec<Finding>; N] {
    debug_assert!(
        routers.iter().enumerate().all(|(i, router)| {
            router.handlers.iter().all(|(name, _)| {
                routers[i + 1..]
                    .iter()
                    .all(|other| other.handler(name).is_none())
            })
        }),
        "routers sharing one query must serve disjoint capture names"
    );
    let mut findings: [Vec<Finding>; N] = std::array::from_fn(|_| Vec::new());
    let mut cursor = QueryCursor::new();

    let mut matches = cursor.matches(query, tree.root_node(), code.as_bytes());
    while let Some(match_) = matches.next() {
        for capture in match_.captures() {
            let name = &query.capture_names()[capture.index as usize];
            let routed = routers
                .iter()
                .enumerate()
                .find_map(|(i, router)| Some((i, router.handler(name)?)));
            if let Some((i, handler)) = routed
                && let Some(f) = handler(capture.node, code, file_path)
            {
                findings[i].push(f);
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A library finding named after the captured text.
    fn named(text: &str, line: usize, col: usize, path: &str) -> Finding {
        Finding {
            direct_algorithm: None,
            provider_purl: None,
            kind: FindingKind::Library,
            name: text.to_string(),
            purl: None,
            description: String::new(),
            properties: None,
            location: FileLocation {
                symbol: None,
                confidence: Confidence::Direct,
                path: path.to_string(),
                line,
                offset: col,
                snippet: None,
            },
        }
    }

    fn java_query(source: &str) -> Query {
        Query::new(&tree_sitter_java::LANGUAGE.into(), source).expect("valid query")
    }

    #[test]
    fn one_pass_routes_each_capture_to_the_router_that_serves_it() {
        let code = "import a.B;\nclass C { String s = \"x\"; }\nimport d.E;\n";
        let tree = parse_with(tree_sitter_java::LANGUAGE, code, "Java").expect("parses");
        let query =
            java_query("(string_literal) @lit\n(import_declaration (scoped_identifier) @import)");
        let literals = CaptureRouter::new().on("lit", |t, l, c, p| Some(named(t, l, c, p)));
        let imports = CaptureRouter::new().on("import", |t, l, c, p| Some(named(t, l, c, p)));

        let [found_literals, found_imports] =
            run_routers([&literals, &imports], &tree, code, &query, "C.java");

        let names = |findings: &[Finding]| -> Vec<String> {
            findings.iter().map(|f| f.name.clone()).collect()
        };
        assert_eq!(names(&found_literals), ["\"x\""]);
        assert_eq!(names(&found_imports), ["a.B", "d.E"]);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "disjoint capture names")]
    fn routers_sharing_a_capture_name_are_rejected() {
        let code = "import a.B;";
        let tree = parse_with(tree_sitter_java::LANGUAGE, code, "Java").expect("parses");
        let query = java_query("(import_declaration (scoped_identifier) @import)");
        let first = CaptureRouter::new().on("import", |t, l, c, p| Some(named(t, l, c, p)));
        let second = CaptureRouter::new().on("import", |t, l, c, p| Some(named(t, l, c, p)));
        let _ = run_routers([&first, &second], &tree, code, &query, "C.java");
    }
}
