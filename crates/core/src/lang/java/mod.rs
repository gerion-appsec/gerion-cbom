// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Java plugin: runs the crypto query on a parsed file, then the semantic pass
//! (`semantic::enrich_java`) that resolves values and handler-specific calls, then the import
//! query.
//!
//! `scan_file` returns the findings plus the file's `JavaContext` for the cross-file passes.
//! Static-analysis rules that discard non-use sites (mocks, constants only compared) live
//! here. The project pass resolves constants and values across files; `finish` settles the
//! commons-lang3 version of `RandomStringUtils` findings from the build files.

pub(crate) mod config;
mod queries;
pub(crate) mod syntax;

use crate::catalog::{CryptoType, lookup_algorithm};
use crate::ecosystem::EcosystemId;
use crate::ecosystem::maven::{
    self, LANG3_QUALIFIER, commons_lang3_versions, settle_commons_lang3,
};
use crate::finding::{Finding, FindingKind, KeepSites};
use crate::utils::parse_jca_string;
use anyhow::Result;
use std::sync::OnceLock;
use tree_sitter::{Node, Point, Query};

use super::engine::{
    CaptureRouter, asset_finding, cached_query, library_finding, parse_with, run_routers,
};
use super::jvm::JavaContext;
use super::semantic::enrich_java;
use super::{FileOutput, LanguagePlugin, ProjectEnv, is_same_or_sub_package};
use queries::java_crypto_query;

static SCAN_QUERY: OnceLock<Query> = OnceLock::new();
static SCAN_QUERY_TEXT: OnceLock<String> = OnceLock::new();

/// The crypto patterns and the import patterns (`imports.scm`) in one query, so that a
/// file's tree is traversed once; `run_routers` splits the captures.
fn scan_query() -> &'static Query {
    cached_query(
        &SCAN_QUERY,
        tree_sitter_java::LANGUAGE,
        || {
            SCAN_QUERY_TEXT
                .get_or_init(|| format!("{}\n{}", java_crypto_query(), include_str!("imports.scm")))
        },
        "java scan query",
    )
}

/// Methods whose string-literal argument or receiver only selects a branch.
const DISPATCH_METHODS: &[&str] = &[
    "equals",
    "equalsIgnoreCase",
    "compareTo",
    "compareToIgnoreCase",
];

/// Test-double factories whose class-literal argument is not a cryptographic use.
const MOCK_METHODS: &[&str] = &["mock", "spy", "mockStatic"];

/// Annotations that turn a field into a test double.
const MOCK_ANNOTATIONS: &[&str] = &["Mock", "Spy", "MockBean", "SpyBean", "InjectMocks"];

/// True when the crypto finding at `loc` does not denote a cryptographic asset: a bare type,
/// a test double, or a string literal that only selects a branch.
fn is_non_use_site(root: Node, code: &str, line: usize, col: usize) -> bool {
    let Some(row) = line.checked_sub(1) else {
        return false;
    };
    let point = Point { row, column: col };
    let Some(node) = root.descendant_for_point_range(point, point) else {
        return false;
    };
    is_bare_type(node) || is_mock_site(node, code) || is_dispatch_literal(node, code)
}

fn method_name<'a>(call: Node, code: &'a str) -> Option<&'a str> {
    (call.kind() == "method_invocation")
        .then(|| call.child_by_field_name("name"))
        .flatten()
        .map(|n| &code[n.byte_range()])
}

/// The enclosing declaration when `node` is (part of) its declared type.
fn declaration_of_type(node: Node) -> Option<Node> {
    let mut cur = node;
    while matches!(
        cur.kind(),
        "type_identifier" | "scoped_type_identifier" | "generic_type" | "identifier"
    ) {
        let parent = cur.parent()?;
        if matches!(
            parent.kind(),
            "field_declaration" | "local_variable_declaration"
        ) && parent.child_by_field_name("type") == Some(cur)
        {
            return Some(parent);
        }
        if !matches!(parent.kind(), "scoped_type_identifier" | "generic_type") {
            return None;
        }
        cur = parent;
    }
    None
}

fn declarator_values(decl: Node) -> Vec<Option<Node>> {
    let mut c = decl.walk();
    decl.children_by_field_name("declarator", &mut c)
        .map(|d| d.child_by_field_name("value"))
        .collect()
}

/// Rule 1: a field or local declaration without an initializer declares a type only.
fn is_bare_type(node: Node) -> bool {
    declaration_of_type(node)
        .is_some_and(|decl| declarator_values(decl).iter().all(Option::is_none))
}

fn is_mock_call(call: Node, code: &str) -> bool {
    if !method_name(call, code).is_some_and(|m| MOCK_METHODS.contains(&m)) {
        return false;
    }
    call.child_by_field_name("arguments")
        .and_then(|a| a.named_child(0))
        .is_some_and(|a| a.kind() == "class_literal")
}

fn has_mock_annotation(decl: Node, code: &str) -> bool {
    let mut c = decl.walk();
    decl.children(&mut c)
        .filter(|m| m.kind() == "modifiers")
        .any(|m| {
            let mut mc = m.walk();
            m.children(&mut mc)
                .filter(|a| matches!(a.kind(), "marker_annotation" | "annotation"))
                .filter_map(|a| a.child_by_field_name("name"))
                .any(|n| {
                    let name = &code[n.byte_range()];
                    MOCK_ANNOTATIONS.contains(&name.rsplit('.').next().unwrap_or(name))
                })
        })
}

/// Rule 2: `mock(X.class)`, `spy(X.class)`, a declaration initialised by one, or a `@Mock` field.
fn is_mock_site(node: Node, code: &str) -> bool {
    if let Some(decl) = declaration_of_type(node) {
        if has_mock_annotation(decl, code) {
            return true;
        }
        let values = declarator_values(decl);
        return !values.is_empty()
            && values
                .iter()
                .all(|v| v.is_some_and(|v| is_mock_call(v, code)));
    }
    let mut cur = node;
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            "class_literal" | "argument_list" => {}
            "method_invocation" => return is_mock_call(parent, code),
            _ => return false,
        }
        cur = parent;
    }
    false
}

/// Rule 3: a string literal that is only compared (`"RS256".equals(alg)`) or used as a
/// `case` label is not a use.
fn is_dispatch_literal(node: Node, code: &str) -> bool {
    let mut lit = node;
    while lit.kind() != "string_literal" {
        match lit.parent() {
            Some(p) => lit = p,
            None => return false,
        }
    }
    let Some(parent) = lit.parent() else {
        return false;
    };
    match parent.kind() {
        "switch_label" => true,
        "method_invocation" => {
            parent.child_by_field_name("object") == Some(lit)
                && method_name(parent, code).is_some_and(|m| DISPATCH_METHODS.contains(&m))
        }
        "argument_list" => parent.parent().is_some_and(|call| {
            parent.named_child_count() == 1
                && method_name(call, code).is_some_and(|m| DISPATCH_METHODS.contains(&m))
        }),
        _ => false,
    }
}

/// The Java language plugin.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Java;

fn algo_finding(
    name: &str,
    canonical: String,
    props: crate::model::CryptoProperties,
    file_path: &str,
    line: usize,
    col: usize,
) -> Finding {
    asset_finding(
        canonical,
        format!("Detected usage of algorithm: {name}"),
        props,
        name,
        file_path,
        line,
        col,
    )
}

fn material_finding(
    name: &str,
    mat_type: &str,
    file_path: &str,
    line: usize,
    col: usize,
) -> Finding {
    asset_finding(
        name.to_string(),
        format!("Detected cryptographic material: {name}"),
        crate::model::CryptoProperties::from_material(mat_type),
        name,
        file_path,
        line,
        col,
    )
}

/// The algorithm named by the enum constant `node` (`HS256` in `SignatureAlgorithm.HS256`),
/// whose symbol is the text of `access`, the whole constant access. Shared with the Kotlin
/// plugin, whose access is the grandparent of the name.
pub(in crate::lang) fn enum_constant_finding(
    node: Node,
    access: Option<Node>,
    code: &str,
    file_path: &str,
) -> Option<Finding> {
    let text = &code[node.byte_range()];
    let (name, props) = parse_jca_string(text)?;
    let pos = node.start_position();
    let mut finding = algo_finding(text, name, props, file_path, pos.row + 1, pos.column);
    finding.location.symbol = access.map(|field| code[field.byte_range()].into());
    Some(finding)
}

/// The asset a constructed class names: a secure random generator, key material or a
/// Bouncy Castle engine whose class name is the algorithm (`SHA256Digest`, `AESEngine`).
/// Shared with the Kotlin plugin.
pub(in crate::lang) fn constructed_class_finding(
    text: &str,
    line: usize,
    col: usize,
    file_path: &str,
) -> Option<Finding> {
    let upper = text.to_uppercase();

    // Cryptographic randomness generator (SecureRandom and its subclasses).
    if upper.contains("SECURERANDOM") {
        let (canonical, crypto_type) = lookup_algorithm("SECURERANDOM")?;
        return Some(asset_finding(
            canonical,
            "Detected strong randomness generator".to_string(),
            crypto_type.into_properties(),
            text,
            file_path,
            line,
            col,
        ));
    }

    match lookup_algorithm(&upper) {
        Some((_, CryptoType::Material { type_: mat_type })) => {
            Some(material_finding(text, mat_type, file_path, line, col))
        }
        // BC-style engines: class name itself is the algorithm (e.g. SHA256Digest, AESEngine)
        Some((canonical, crypto_type @ CryptoType::Algorithm { .. })) => Some(asset_finding(
            canonical,
            format!("Detected algorithm via constructor: {text}"),
            crypto_type.into_properties(),
            text,
            file_path,
            line,
            col,
        )),
        None => None,
    }
}

/// The key material a declared type names (`PrivateKey k = …`). Shared with the Kotlin plugin.
pub(in crate::lang) fn declared_type_finding(
    text: &str,
    line: usize,
    col: usize,
    file_path: &str,
) -> Option<Finding> {
    let (_, CryptoType::Material { type_: mat_type }) = lookup_algorithm(&text.to_uppercase())?
    else {
        return None;
    };
    Some(material_finding(text, mat_type, file_path, line, col))
}

fn build_crypto_router() -> CaptureRouter {
    CaptureRouter::new()
        .on_node("algo_name", |node, code, file_path| {
            enum_constant_finding(node, node.parent(), code, file_path)
        })
        .on("class_name", constructed_class_finding)
        .on("type_name", declared_type_finding)
}

fn build_import_router() -> CaptureRouter {
    CaptureRouter::new().on("import_path", library_finding(&maven::Maven))
}

impl LanguagePlugin for Java {
    type Facts = JavaContext;

    const NAME: &'static str = "Java";
    const EXTENSIONS: &'static [&'static str] = &["java"];
    const ECOSYSTEM: EcosystemId = EcosystemId::Maven;

    fn scan_file(&self, file_path: &str, code: &str) -> Result<FileOutput<JavaContext>> {
        let tree = parse_with(tree_sitter_java::LANGUAGE, code, Self::NAME)?;

        let [mut findings, imports] = run_routers(
            [&build_crypto_router(), &build_import_router()],
            &tree,
            code,
            scan_query(),
            file_path,
        );

        let context = enrich_java(tree.root_node(), code, file_path, &mut findings);
        let root = tree.root_node();
        findings.retain(|f| {
            f.kind == FindingKind::Library
                || !is_non_use_site(root, code, f.location.line, f.location.offset)
        });
        let file_pkg = context.package_name();
        let imports = imports.into_iter().filter(|f| {
            let Some(pkg) = file_pkg else {
                return true;
            };
            let Some(import_path) = f.location.snippet.as_deref() else {
                return true;
            };
            !is_same_or_sub_package(import_path, pkg)
        });
        findings.extend(imports);

        Ok(FileOutput {
            findings,
            facts: Some(context),
            syntax_errors: tree.root_node().has_error(),
        })
    }

    /// Resolves constants, wrappers, values and predictable random across Java files.
    fn resolve_project(
        &self,
        facts: Vec<JavaContext>,
        _env: &ProjectEnv<'_>,
        findings: &mut Vec<Finding>,
    ) -> KeepSites {
        JavaContext::resolve(facts, findings)
    }

    /// The file's `package` declaration.
    fn declared_package<'f>(&self, facts: &'f JavaContext) -> Option<&'f str> {
        facts.package_name()
    }

    /// Settles the commons-lang3 version of qualified `RandomStringUtils` findings from the
    /// build files, read only when such a finding exists.
    fn finish(&self, findings: &mut Vec<Finding>, env: &ProjectEnv<'_>) {
        if !findings.iter().any(|f| {
            f.location
                .snippet
                .as_deref()
                .is_some_and(|s| s.ends_with(LANG3_QUALIFIER))
        }) {
            return;
        }
        let texts: Vec<(String, String)> = env
            .build_files
            .iter()
            .filter_map(|(path, rel)| Some((rel.clone(), std::fs::read_to_string(path).ok()?)))
            .collect();
        settle_commons_lang3(findings, commons_lang3_versions(&texts));
    }

    /// `*Test`, `*Tests` and `*IT` (`JUnit` and Failsafe conventions).
    fn is_test_file_name(&self, stem: &str) -> bool {
        ["Test", "Tests", "IT"].iter().any(|s| stem.ends_with(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::engine::scan_code;
    use tree_sitter::Parser;

    #[test]
    fn test_java_scanner_crypto() {
        let code = r#"
        class Test {
            void clean() {
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                Cipher.getInstance("RSA");
                MessageDigest.getInstance("SHA-256");
                MessageDigest.getInstance("MD5");
            }
        }
        "#;

        let results = scan_code(&Java, "dummy.java", code).unwrap();

        let aes = results
            .iter()
            .find(|c| c.name.contains("AES"))
            .expect("AES not found");
        let props = aes.properties.as_ref().expect("No props for AES");
        assert_eq!(props.oid.as_deref(), Some("2.16.840.1.101.3.4.1"));
        assert_eq!(props.asset_type, "algorithm");
        assert_eq!(
            props
                .algorithm_properties
                .as_ref()
                .unwrap()
                .primitive
                .as_deref(),
            Some("ae")
        );

        let rsa = results
            .iter()
            .find(|c| c.name.contains("RSA"))
            .expect("RSA not found");
        assert_eq!(
            rsa.properties.as_ref().unwrap().oid.as_deref(),
            Some("1.2.840.113549.1.1.1")
        );
    }

    #[test]
    fn test_java_scanner_blowfish_and_twofish_oids() {
        let code = r#"
        import javax.crypto.Cipher;
        public class Legacy {
            void ciphers() throws Exception {
                Cipher.getInstance("Blowfish");
                Cipher.getInstance("Twofish");
            }
        }
        "#;

        let results = scan_code(&Java, "Legacy.java", code).unwrap();
        let oid = |name: &str| {
            results
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(name))
                .unwrap_or_else(|| panic!("{name} not found"))
                .properties
                .as_ref()
                .and_then(|p| p.oid.clone())
        };

        // The cryptlib arc for Blowfish; its modes sit under it.
        assert_eq!(oid("BLOWFISH").as_deref(), Some("1.3.6.1.4.1.3029.1.1"));
        // Twofish has no registered OID: `1.3.6.1.4.1.3029.1.2.1` is cryptlib's ElGamal.
        assert_eq!(oid("TWOFISH"), None);
    }

    #[test]
    fn test_java_scanner_tls_protocol() {
        let code = r#"
        class Tls {
            void connect() throws Exception {
                SSLContext ctx = SSLContext.getInstance("TLSv1.3");
                SSLContext ctx2 = SSLContext.getInstance("TLS");
            }
        }
        "#;

        let results = scan_code(&Java, "Tls.java", code).unwrap();

        let tls13 = results
            .iter()
            .find(|c| c.name == "TLSv1.3")
            .expect("TLSv1.3 not found");
        let props = tls13.properties.as_ref().unwrap();
        assert_eq!(props.asset_type, "protocol");
        let proto = props.protocol_properties.as_ref().unwrap();
        assert_eq!(proto.type_, "tls");
        assert_eq!(proto.version.as_deref(), Some("1.3"));

        let tls = results
            .iter()
            .find(|c| c.name == "TLS")
            .expect("TLS not found");
        let proto2 = tls
            .properties
            .as_ref()
            .unwrap()
            .protocol_properties
            .as_ref()
            .unwrap();
        assert_eq!(proto2.type_, "tls");
        assert!(proto2.version.is_none());
    }

    fn literal_sites(code: &str) -> Vec<(String, bool)> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(code, None).unwrap();
        let mut out = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "string_literal" {
                let pos = n.start_position();
                out.push((
                    code[n.byte_range()].to_string(),
                    is_non_use_site(tree.root_node(), code, pos.row + 1, pos.column),
                ));
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
        out.sort();
        out
    }

    #[test]
    fn test_dispatch_literals_are_non_use_sites() {
        let code = r#"
        class D {
            void run(String alg) throws Exception {
                if ("RS256".equals(alg) || alg.equalsIgnoreCase("HS512")) {}
                int c = "RSA".compareTo(alg);
                switch (alg) { case "ES256": break; default: break; }
                Cipher.getInstance("AES");
                JWSAlgorithm.parse("PS256");
                Objects.equals(alg, "EdDSA");
            }
        }
        "#;
        let sites = literal_sites(code);
        let expected = [
            ("\"AES\"", false),
            ("\"ES256\"", true),
            ("\"EdDSA\"", false),
            ("\"HS512\"", true),
            ("\"PS256\"", false),
            ("\"RS256\"", true),
            ("\"RSA\"", true),
        ];
        let expected: Vec<_> = expected.iter().map(|(s, b)| (s.to_string(), *b)).collect();
        assert_eq!(sites, expected);
    }

    #[test]
    fn test_java_scanner_sca_imports() {
        let code = r"
        import org.bouncycastle.crypto.BlockCipher;
        import javax.crypto.Cipher;
        import java.util.List;
        ";

        let results = scan_code(&Java, "Sca.java", code).unwrap();

        let bc = results
            .iter()
            .find(|c| c.name.contains("Bouncy Castle"))
            .expect("Bouncy Castle lib not found");
        assert_eq!(bc.kind, FindingKind::Library);
        assert_eq!(
            bc.purl.as_deref(),
            Some("pkg:maven/org.bouncycastle/bcprov-jdk15on")
        );

        let jce = results
            .iter()
            .find(|c| c.name.contains("Java Cryptography Extension"))
            .expect("JCE lib not found");
        assert_eq!(jce.purl.as_deref(), Some("pkg:maven/java/jce"));
    }
}
