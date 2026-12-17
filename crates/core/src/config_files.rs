// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! TLS settings and keystore types in deployment configuration.
//!
//! Only the listed keys are read: Spring Boot `server.ssl.*` in `application*` and `bootstrap*`
//! properties or YAML files, nginx `ssl_protocols` / `ssl_ciphers`, and Apache httpd
//! `SSLProtocol` / `SSLCipherSuite`. Templates are not expanded: a value with a `${...}` or
//! `{{ ... }}` placeholder is reported as unresolved. Runs in the pipeline, beside the
//! source scanners, on non-source files.

use std::path::Path;

use crate::finding::{Confidence, FileLocation, Finding, FindingKind, UNRESOLVED_PREFIX};
use crate::lang::REGISTRY;
use crate::material::{UNRESOLVED_KEYSTORE, keystore_name, keystore_properties};
use crate::model::{AlgorithmProperties, CipherSuite, CryptoProperties};

/// Largest configuration file that is read.
pub const MAX_CONFIG_BYTES: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    SpringProperties,
    SpringYaml,
    Server,
}

/// Final extensions of source files that no language plugin scans, but that are never
/// configuration either (Python stubs, Kotlin scripts, JavaScript, TypeScript).
const NEVER_CONFIGURATION: &[&str] = &["pyi", "kts", "js", "ts"];

/// Final extensions of source files, never parsed as server configuration: those of the
/// registered languages plus [`NEVER_CONFIGURATION`].
fn source_extensions() -> impl Iterator<Item = &'static str> {
    REGISTRY
        .iter()
        .flat_map(|language| language.extensions().iter().copied())
        .chain(NEVER_CONFIGURATION.iter().copied())
}

fn kind_of(path: &Path) -> Option<Kind> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    let spring = name.starts_with("application") || name.starts_with("bootstrap");
    if spring && name.ends_with(".properties") {
        return Some(Kind::SpringProperties);
    }
    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "the name is lowercased above, so the comparison is already case-insensitive"
    )]
    if spring && (name.ends_with(".yml") || name.ends_with(".yaml")) {
        return Some(Kind::SpringYaml);
    }
    // nginx and Apache httpd configuration, and templates of it (`*.conf.j2`), but not
    // source files such as `gunicorn.conf.py`, which the language scanners read.
    let source = name
        .rsplit_once('.')
        .is_some_and(|(_, last)| source_extensions().any(|ext| last == ext));
    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "the name is lowercased above, so the comparison is already case-insensitive"
    )]
    if !source && (name.ends_with(".conf") || name.contains(".conf.")) {
        return Some(Kind::Server);
    }
    None
}

/// Whether a file may hold TLS settings this scanner reads.
pub fn is_config_file(path: &Path) -> bool {
    kind_of(path).is_some()
}

/// Whether a configuration value is a template placeholder.
pub fn is_placeholder(value: &str) -> bool {
    value.contains("${") || value.contains("{{")
}

#[derive(Debug)]
struct Emitter<'a> {
    path: &'a str,
    symbol: &'a str,
    findings: Vec<Finding>,
}

impl Emitter<'_> {
    fn push(&mut self, line: usize, name: String, props: CryptoProperties, context: &str) {
        self.findings.push(Finding {
            direct_algorithm: None,
            provider_purl: None,
            kind: FindingKind::Asset,
            name,
            description: format!("Detected {} in configuration", self.symbol),
            properties: Some(props),
            purl: None,
            location: FileLocation {
                symbol: Some(self.symbol.into()),
                confidence: Confidence::Direct,
                path: self.path.into(),
                line,
                offset: 0,
                snippet: Some(context.into()),
            },
        });
    }

    /// One protocol per enabled version, or the unresolved protocol for a placeholder.
    fn protocols(&mut self, line: usize, versions: &[String], context: &str) {
        if versions.iter().any(|v| is_placeholder(v)) {
            self.unresolved_protocol(line, context);
            return;
        }
        for version in versions {
            if let Some(name) = protocol_name(version) {
                self.push(line, name.clone(), protocol_properties(&name, &[]), context);
            }
        }
    }

    /// A `TLS` protocol with the enabled cipher suites.
    fn ciphers(&mut self, line: usize, entries: &[String], context: &str) {
        if entries.iter().any(|s| is_placeholder(s)) {
            self.unresolved_protocol(line, context);
            return;
        }
        if enabled_entries(entries).is_empty() {
            return;
        }
        self.push(
            line,
            "TLS".into(),
            protocol_properties("TLS", entries),
            context,
        );
    }

    fn keystore(&mut self, line: usize, store: &str, context: &str) {
        if is_placeholder(store) {
            self.push(
                line,
                UNRESOLVED_KEYSTORE.into(),
                keystore_properties(None),
                context,
            );
        } else if !store.is_empty() {
            let props = keystore_properties(Some(store));
            let format = props
                .related_crypto_material_properties
                .as_ref()
                .and_then(|m| m.format.clone());
            self.push(line, keystore_name(format.as_deref()), props, context);
        }
    }

    fn unresolved_protocol(&mut self, line: usize, context: &str) {
        let props = CryptoProperties {
            asset_type: "algorithm".into(),
            oid: None,
            algorithm_properties: Some(AlgorithmProperties {
                primitive: Some("unknown".into()),
                ..Default::default()
            }),
            related_crypto_material_properties: None,
            protocol_properties: None,
            certificate_properties: None,
        };
        let name = format!("{UNRESOLVED_PREFIX}protocol");
        self.push(line, name, props, context);
        if let Some(f) = self.findings.last_mut() {
            f.location.confidence = Confidence::Proximity;
        }
    }
}

/// `TLSv1` → `TLSv1.0`, `SSLv3` → `SSLv3.0`, `TLSv1.2` and `TLS` unchanged. None for
/// words that are not protocol versions (`all`, `ALL`).
pub fn protocol_name(raw: &str) -> Option<String> {
    crate::utils::normalize_protocol(raw).map(|(name, _, _)| name)
}

/// Longest `gerion:cbom:cipher-string` value kept, in characters.
pub const MAX_CIPHER_STRING: usize = 256;

/// The entries of a cipher list that enable something: OpenSSL exclusions (`!x`, `-x`)
/// are dropped and `+x` (move to the end) keeps `x`.
pub fn enabled_entries(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .map(|e| e.trim())
        .filter(|e| !e.is_empty() && !e.starts_with(['!', '-']))
        .map(|e| e.trim_start_matches('+'))
        .filter(|e| !e.is_empty())
        .map(String::from)
        .collect()
}

/// A cipher string as written, cut to [`MAX_CIPHER_STRING`] characters with a `…` marker.
fn capped_cipher_string(entries: &[String]) -> String {
    let joined = entries
        .iter()
        .map(|e| e.trim())
        .filter(|e| !e.is_empty())
        .collect::<Vec<_>>()
        .join(":");
    if joined.chars().count() <= MAX_CIPHER_STRING {
        return joined;
    }
    let mut cut: String = joined.chars().take(MAX_CIPHER_STRING - 1).collect();
    cut.push('…');
    cut
}

/// Protocol properties of a TLS (or SSL) protocol name with an optional cipher list, given
/// entry by entry as written. Enabled suite names become `cipherSuites`; a list with any
/// other entry (a keyword, an expression or an exclusion) is also kept whole as the cipher
/// string.
pub fn protocol_properties(name: &str, entries: &[String]) -> CryptoProperties {
    let enabled = enabled_entries(entries);
    let suites = enabled.iter().filter(|e| is_suite_name(e));
    let mut cipher_suites: Vec<CipherSuite> = suites
        .map(|s| {
            let (name, identifiers) = crate::cipher_suites::canonical_suite(s);
            CipherSuite { name, identifiers }
        })
        .collect();
    cipher_suites.sort();
    cipher_suites.dedup();
    let plain = entries
        .iter()
        .map(|e| e.trim())
        .filter(|e| !e.is_empty())
        .all(is_suite_name);
    let cipher_string = (!plain).then(|| capped_cipher_string(entries));
    let (_, mut props) = crate::utils::protocol_properties(name);
    if let Some(proto) = props.protocol_properties.as_mut() {
        proto.cipher_suites = cipher_suites;
        proto.cipher_string = cipher_string;
    }
    props
}

/// Whether a cipher list entry names one suite (`TLS_AES_128_GCM_SHA256`,
/// `ECDHE-RSA-AES128-GCM-SHA256`, `RC4-SHA`) rather than an OpenSSL cipher-string
/// keyword or expression (`HIGH`, `aNULL`, `ECDHE+AESGCM`, `@STRENGTH`).
pub fn is_suite_name(entry: &str) -> bool {
    entry.contains(['_', '-']) && !entry.contains(['+', '@', '='])
}

/// Findings for one configuration file.
pub fn scan_config_file(path: &str, text: &str) -> Vec<Finding> {
    let Some(kind) = kind_of(Path::new(path)) else {
        return Vec::new();
    };
    match kind {
        Kind::SpringProperties => spring(path, properties_entries(text)),
        Kind::SpringYaml => spring(path, yaml_entries(text)),
        Kind::Server => server(path, text),
    }
}

/// A Spring key in canonical form: lower case, without `-`, `_` and list indexes.
fn canonical_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    let mut in_index = false;
    for c in key.chars() {
        match c {
            '[' => in_index = true,
            ']' => in_index = false,
            '-' | '_' => {}
            _ if !in_index => out.push(c.to_ascii_lowercase()),
            _ => {}
        }
    }
    out
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(value)
}

/// A Spring list value: comma-separated, or a YAML flow sequence.
fn list(value: &str) -> Vec<String> {
    let value = value.trim();
    let value = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(value);
    if is_placeholder(value) {
        return vec![value.to_string()];
    }
    value
        .split(',')
        .map(|v| unquote(v).to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

fn spring(path: &str, entries: Vec<(String, String, usize)>) -> Vec<Finding> {
    let mut emit = Emitter {
        path,
        symbol: "server.ssl",
        findings: Vec::new(),
    };
    for (key, value, line) in entries {
        let context = format!("{key}={value}");
        let value = unquote(&value);
        match canonical_key(&key).as_str() {
            "server.ssl.protocol" => emit.protocols(line, &[value.to_string()], &context),
            "server.ssl.enabledprotocols" => emit.protocols(line, &list(value), &context),
            "server.ssl.ciphers" => emit.ciphers(line, &list(value), &context),
            "server.ssl.keystoretype" | "server.ssl.truststoretype" => {
                emit.keystore(line, value, &context);
            }
            _ => {}
        }
    }
    emit.findings
}

/// `key=value`, `key: value` and `key value` entries of a properties file, with the
/// line of each key. Continuation lines are joined.
fn properties_entries(text: &str) -> Vec<(String, String, usize)> {
    let mut out = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((index, raw)) = lines.next() {
        let trimmed = raw.trim_start();
        if trimmed.is_empty() || trimmed.starts_with(['#', '!']) {
            continue;
        }
        let mut logical = trimmed.to_string();
        while logical.ends_with('\\') {
            logical.pop();
            match lines.next() {
                Some((_, next)) => logical.push_str(next.trim_start()),
                None => break,
            }
        }
        let split = logical
            .find(['=', ':'])
            .or_else(|| logical.find(char::is_whitespace));
        let Some(at) = split else { continue };
        let key = logical[..at].trim().to_string();
        let value = logical[at + 1..].trim().to_string();
        out.push((key, value, index + 1));
    }
    out
}

/// Dotted keys of the scalar and sequence values in a YAML file, with their lines.
/// Block sequences become one comma-separated value at the line of the key.
fn yaml_entries(text: &str) -> Vec<(String, String, usize)> {
    let mut out: Vec<(String, String, usize)> = Vec::new();
    let mut stack: Vec<(usize, String)> = Vec::new();
    // The key whose block sequence is being read: (indent, entry index).
    let mut sequence: Option<(usize, usize)> = None;
    for (index, raw) in text.lines().enumerate() {
        let without_comment = strip_yaml_comment(raw);
        let trimmed = without_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---" || trimmed == "..." {
            stack.clear();
            sequence = None;
            continue;
        }
        let indent = without_comment.len() - without_comment.trim_start().len();
        if let Some(item) = trimmed
            .strip_prefix("- ")
            .or((trimmed == "-").then_some(""))
        {
            if let Some((key_indent, entry)) = sequence
                && indent >= key_indent
            {
                let value = unquote(item).to_string();
                let current = &mut out[entry].1;
                if !current.is_empty() {
                    current.push(',');
                }
                current.push_str(&value);
            }
            continue;
        }
        sequence = None;
        let Some((key, value)) = trimmed.split_once(':') else {
            continue;
        };
        if !value.is_empty() && !value.starts_with(char::is_whitespace) {
            continue;
        }
        while stack.last().is_some_and(|(i, _)| *i >= indent) {
            stack.pop();
        }
        let key = unquote(key).to_string();
        let full = stack
            .iter()
            .map(|(_, k)| k.as_str())
            .chain(std::iter::once(key.as_str()))
            .collect::<Vec<_>>()
            .join(".");
        let value = value.trim();
        if value.is_empty() {
            out.push((full, String::new(), index + 1));
            sequence = Some((indent, out.len() - 1));
            stack.push((indent, key));
        } else {
            out.push((full, value.to_string(), index + 1));
        }
    }
    out.retain(|(_, v, _)| !v.is_empty());
    out
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut quote = None;
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), _) if c == q => quote = None,
            (None, '#') if i == 0 || line[..i].ends_with(char::is_whitespace) => {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

/// Protocol versions that Apache httpd `all` enables.
const APACHE_ALL: [&str; 4] = ["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

fn server(path: &str, text: &str) -> Vec<Finding> {
    let mut nginx = Emitter {
        path,
        symbol: "nginx",
        findings: Vec::new(),
    };
    let mut apache = Emitter {
        path,
        symbol: "Apache httpd",
        findings: Vec::new(),
    };
    for (index, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        let Some((directive, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let rest = rest.trim();
        let line_no = index + 1;
        match directive {
            "ssl_protocols" => {
                let value = rest.trim_end_matches(';').trim();
                let versions: Vec<String> = value.split_whitespace().map(String::from).collect();
                nginx.protocols(line_no, &versions, line);
            }
            "ssl_ciphers" => {
                let value = unquote(rest.trim_end_matches(';').trim());
                let suites: Vec<String> = value.split(':').map(String::from).collect();
                nginx.ciphers(line_no, &suites, line);
            }
            _ if directive.eq_ignore_ascii_case("SSLProtocol") => {
                let versions = apache_protocols(rest);
                apache.protocols(line_no, &versions, line);
            }
            _ if directive.eq_ignore_ascii_case("SSLCipherSuite") => {
                // An optional first argument names the protocol (`TLSv1.3`, `SSL`).
                let mut args = rest.split_whitespace();
                let first = args.next().unwrap_or("");
                let value = match args.next() {
                    Some(second) if protocol_name(first).is_some() => second,
                    _ => first,
                };
                let suites: Vec<String> = unquote(value).split(':').map(String::from).collect();
                apache.ciphers(line_no, &suites, line);
            }
            _ => {}
        }
    }
    let mut findings = nginx.findings;
    findings.extend(apache.findings);
    findings
}

/// Versions enabled by an Apache `SSLProtocol` value such as `all -SSLv3 -TLSv1`.
fn apache_protocols(value: &str) -> Vec<String> {
    if is_placeholder(value) {
        return vec![value.to_string()];
    }
    // A value that starts with `+` or `-` changes the inherited setting. At the top
    // level that is httpd's default, `all -SSLv3`, which is the `all` modelled here.
    let relative = value.trim_start().starts_with(['+', '-']);
    let mut enabled: Vec<String> = if relative {
        APACHE_ALL
            .iter()
            .map(std::string::ToString::to_string)
            .collect()
    } else {
        Vec::new()
    };
    for token in value.split_whitespace() {
        let (sign, word) = match token.as_bytes().first() {
            Some(b'+') => (Some(true), &token[1..]),
            Some(b'-') => (Some(false), &token[1..]),
            _ => (None, token),
        };
        let versions: Vec<String> = if word.eq_ignore_ascii_case("all") {
            APACHE_ALL
                .iter()
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            protocol_name(word).into_iter().collect()
        };
        match sign {
            Some(false) => enabled.retain(|v| !versions.contains(v)),
            _ => {
                for v in versions {
                    if !enabled.contains(&v) {
                        enabled.push(v);
                    }
                }
            }
        }
    }
    enabled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_extensions_are_the_registered_languages_and_the_literal_list() {
        let mut extensions: Vec<&str> = source_extensions().collect();
        extensions.sort_unstable();
        assert_eq!(extensions, ["java", "js", "kt", "kts", "py", "pyi", "ts"]);
        assert!(!is_config_file(Path::new("deploy/gunicorn.conf.py")));
        assert!(!is_config_file(Path::new("deploy/server.conf.java")));
        assert!(is_config_file(Path::new("deploy/nginx.conf.j2")));
    }

    fn names(findings: &[Finding]) -> Vec<(String, usize)> {
        findings
            .iter()
            .map(|f| (f.name.clone(), f.location.line))
            .collect()
    }

    #[test]
    fn configuration_file_names_exclude_source_files() {
        for name in [
            "nginx.conf",
            "ssl.conf.j2",
            "application-prod.yml",
            "bootstrap.properties",
        ] {
            assert!(is_config_file(Path::new(name)), "{name}");
        }
        for name in [
            "gunicorn.conf.py",
            "site.conf.js",
            "Conf.java",
            "app.conf.kt",
        ] {
            assert!(!is_config_file(Path::new(name)), "{name}");
        }
    }

    #[test]
    fn protocol_names_are_normalized() {
        assert_eq!(protocol_name("TLSv1").as_deref(), Some("TLSv1.0"));
        assert_eq!(protocol_name("TLSv1.2").as_deref(), Some("TLSv1.2"));
        assert_eq!(protocol_name("SSLv3").as_deref(), Some("SSLv3"));
        assert_eq!(protocol_name("TLS").as_deref(), Some("TLS"));
        assert_eq!(protocol_name("all"), None);
        assert_eq!(protocol_name("TLSvX"), None);
    }

    #[test]
    fn apache_all_minus_old_versions() {
        assert_eq!(
            apache_protocols("all -SSLv3 -TLSv1 -TLSv1.1"),
            ["TLSv1.2", "TLSv1.3"]
        );
        assert_eq!(apache_protocols("-all +TLSv1.2"), ["TLSv1.2"]);
        assert_eq!(apache_protocols("TLSv1.2 TLSv1.3"), ["TLSv1.2", "TLSv1.3"]);
    }

    #[test]
    fn spring_properties_and_yaml() {
        let props = "server.ssl.enabled-protocols=TLSv1.2,TLSv1.3\n\
            server.ssl.key-store-type=pkcs12\n\
            server.ssl.ciphers=${CIPHERS}\n\
            other.key=TLSv1\n";
        let found = scan_config_file("src/main/resources/application.properties", props);
        assert_eq!(
            names(&found),
            [
                ("TLSv1.2".into(), 1),
                ("TLSv1.3".into(), 1),
                ("PKCS12".into(), 2),
                ("unresolved-protocol".into(), 3)
            ]
        );
        let yaml = "server:\n  port: 8443\n  ssl:\n    enabled-protocols:\n      - TLSv1.1\n      - TLSv1.2\n    \
            ciphers: TLS_RSA_WITH_RC4_128_SHA, TLS_AES_128_GCM_SHA256\n    \
            key-store-type: \"{{ store }}\"\nspring:\n  ssl: x\n";
        let found = scan_config_file("application-prod.yml", yaml);
        assert_eq!(
            names(&found),
            [
                ("TLSv1.1".into(), 4),
                ("TLSv1.2".into(), 4),
                ("TLS".into(), 7),
                ("unresolved-keystore".into(), 8)
            ]
        );
        let suites = &found[2]
            .properties
            .as_ref()
            .unwrap()
            .protocol_properties
            .as_ref()
            .unwrap()
            .cipher_suites;
        assert_eq!(suites.len(), 2);
    }

    #[test]
    fn nginx_and_apache_directives() {
        let conf = "server {\n  ssl_protocols TLSv1 TLSv1.2; # old\n  \
            ssl_ciphers 'HIGH:!aNULL:!MD5';\n}\n\
            SSLProtocol all -SSLv3\nSSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384\n\
            # ssl_protocols TLSv1.1;\n";
        let found = scan_config_file("etc/nginx/nginx.conf", conf);
        assert_eq!(
            names(&found),
            [
                ("TLSv1.0".into(), 2),
                ("TLSv1.2".into(), 2),
                ("TLS".into(), 3),
                ("TLSv1.0".into(), 5),
                ("TLSv1.1".into(), 5),
                ("TLSv1.2".into(), 5),
                ("TLSv1.3".into(), 5),
                ("TLS".into(), 6)
            ]
        );
        let template = "ssl_protocols {{ tls_versions }};\n";
        let found = scan_config_file("nginx.conf.j2", template);
        assert_eq!(names(&found), [("unresolved-protocol".into(), 1)]);
    }

    #[test]
    fn apache_relative_values_start_from_the_default() {
        assert_eq!(apache_protocols("+TLSv1.2"), APACHE_ALL);
        assert_eq!(apache_protocols("-TLSv1 -TLSv1.1"), ["TLSv1.2", "TLSv1.3"]);
        assert_eq!(apache_protocols("TLSv1.2 +TLSv1.3"), ["TLSv1.2", "TLSv1.3"]);
    }

    #[test]
    fn cipher_string_keywords_are_not_suites() {
        let props = protocol_properties(
            "TLS",
            &[
                "HIGH".into(),
                "ECDHE+AESGCM".into(),
                "RC4-SHA".into(),
                "TLS_AES_128_GCM_SHA256".into(),
                "HIGH".into(),
            ],
        );
        let proto = props.protocol_properties.expect("protocol");
        let suites: Vec<&str> = proto
            .cipher_suites
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(
            suites,
            ["TLS_AES_128_GCM_SHA256", "TLS_RSA_WITH_RC4_128_SHA"]
        );
        assert_eq!(
            proto.cipher_string.as_deref(),
            Some("HIGH:ECDHE+AESGCM:RC4-SHA:TLS_AES_128_GCM_SHA256:HIGH")
        );
        let negated = protocol_properties("TLS", &["ECDHE-RSA-AES128-SHA".into(), "!RC4".into()]);
        let proto = negated.protocol_properties.expect("protocol");
        assert_eq!(proto.cipher_suites.len(), 1);
        assert_eq!(
            proto.cipher_string.as_deref(),
            Some("ECDHE-RSA-AES128-SHA:!RC4")
        );
        let long: Vec<String> = (0..100).map(|i| format!("KW{i}")).collect();
        let props = protocol_properties("TLS", &long);
        let cut = props.protocol_properties.and_then(|p| p.cipher_string);
        let cut = cut.expect("cipher string");
        assert_eq!(cut.chars().count(), MAX_CIPHER_STRING);
        assert!(cut.ends_with('…'));
        let plain = protocol_properties("TLS", &["TLS_AES_128_GCM_SHA256".into()]);
        assert!(
            plain
                .protocol_properties
                .and_then(|p| p.cipher_string)
                .is_none()
        );
    }
}
