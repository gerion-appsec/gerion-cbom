// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The `OkHttp` TLS and Okio hashing handlers.
//!
//! - `OkHttp` `TlsVersion.TLS_1_x` constants are TLS protocol versions; `CipherSuite.TLS_…`
//!   constants are TLS with that suite, and the suites of one `cipherSuites(…)` call form one
//!   TLS configuration, as `setEnabledCipherSuites` does. `ConnectionSpec.MODERN_TLS` and
//!   `RESTRICTED_TLS` stand for TLS 1.2 and 1.3, `COMPATIBLE_TLS` for TLS 1.0 to 1.3 (`OkHttp` 4
//!   and 5), as configuration defaults.
//! - A certificate pin (`"sha256/…"`, `"sha1/…"`) names the hash of the pinned public key: the
//!   hash is reported at the pin, and at the `CertificatePinner.Builder` the pin is added to.
//! - Okio `ByteString`/`Buffer` `md5`, `sha1`, `sha256`, `sha512` and `hmacSha1`/`256`/`512`,
//!   and the `HashingSink`/`HashingSource` factories of those names, are the digest or HMAC of
//!   that name, in files that import Okio.

use super::names::parse_jca_string;
use super::{CallSite, JvmAnalysis, JvmSyntax};
use crate::ecosystem::maven;
use crate::finding::Confidence;
use crate::lang::semantic::{CoreAccess, Emission, Value};
use tree_sitter::Node;

/// The package of `OkHttp` 3 and later.
const OKHTTP: &str = "okhttp3";
/// The package of Okio.
const OKIO: &str = "okio";

/// The protocol versions of an `OkHttp` `ConnectionSpec` constant (`OkHttp` 4 and 5).
fn connection_spec_versions(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "MODERN_TLS" | "RESTRICTED_TLS" => Some(&["TLSv1.2", "TLSv1.3"]),
        "COMPATIBLE_TLS" => Some(&["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]),
        _ => None,
    }
}

/// The protocol of an `OkHttp` `TlsVersion` constant.
fn tls_version(name: &str) -> Option<&'static str> {
    match name {
        "TLS_1_3" => Some("TLSv1.3"),
        "TLS_1_2" => Some("TLSv1.2"),
        "TLS_1_1" => Some("TLSv1.1"),
        "TLS_1_0" => Some("TLSv1"),
        "SSL_3_0" => Some("SSLv3"),
        _ => None,
    }
}

/// The JCA name of an Okio hash or HMAC method, with whether it is an HMAC.
pub(super) fn okio_hash(method: &str) -> Option<(&'static str, bool)> {
    match method {
        "md5" => Some(("MD5", false)),
        "sha1" => Some(("SHA-1", false)),
        "sha256" => Some(("SHA-256", false)),
        "sha512" => Some(("SHA-512", false)),
        "hmacSha1" => Some(("HmacSHA1", true)),
        "hmacSha256" => Some(("HmacSHA256", true)),
        "hmacSha512" => Some(("HmacSHA512", true)),
        _ => None,
    }
}

/// The hash a certificate pin names by its prefix (`sha256/…`, `sha1/…`).
pub(super) fn pin_hash(pin: &str) -> Option<&'static str> {
    if pin.starts_with("sha256/") {
        Some("SHA-256")
    } else if pin.starts_with("sha1/") {
        Some("SHA-1")
    } else {
        None
    }
}

impl<S: JvmSyntax> JvmAnalysis<'_, S> {
    /// An `OkHttp` `TlsVersion`, `CipherSuite` or `ConnectionSpec` constant, emitted at `n`.
    /// `None` for any other constant.
    pub(super) fn okhttp_constant(
        &mut self,
        n: Node,
        path: &str,
        short_class: &str,
        name: &str,
    ) -> Option<Value> {
        if !matches!(short_class, "TlsVersion" | "CipherSuite" | "ConnectionSpec")
            || !self.is_class_of(path, OKHTTP)
        {
            return None;
        }
        let symbol = format!("{short_class}.{name}");
        let provider = Some(maven::OKHTTP.to_string());
        match short_class {
            "TlsVersion" => {
                let version = tls_version(name)?;
                if !self.is_inside_java_assertion(n) {
                    self.core.emit_protocol(n, version, &symbol, provider);
                }
                Some(Value::Literal(version.into()))
            }
            "CipherSuite" => {
                if !(name.starts_with("TLS_") || name.starts_with("SSL_")) {
                    return None;
                }
                if !self.is_inside_java_assertion(n) {
                    self.cipher_suites(&[(n, name.to_string())], &symbol, provider.as_deref());
                    let index = self.core.findings.len() - 1;
                    self.record_ref_finding(n, index);
                }
                Some(Value::Literal(name.into()))
            }
            _ => {
                let versions = connection_spec_versions(name)?;
                if !self.is_inside_java_assertion(n) {
                    for version in versions {
                        self.core
                            .emit_protocol(n, version, &symbol, provider.clone());
                        if let Some(finding) = self.core.findings.last_mut() {
                            finding.location.confidence = Confidence::ConfigurationDefault;
                        }
                    }
                }
                Some(Value::Unknown)
            }
        }
    }

    /// One TLS configuration with all `suites`, recorded at each suite's node so every line
    /// keeps its occurrence.
    pub(super) fn cipher_suites(
        &mut self,
        suites: &[(Node, String)],
        symbol: &str,
        provider: Option<&str>,
    ) {
        let names: Vec<String> = suites.iter().map(|(_, s)| s.clone()).collect();
        for (node, _) in suites {
            let props = crate::config_files::protocol_properties("TLS", &names);
            self.emit(
                *node,
                Emission {
                    symbol,
                    name: "TLS".into(),
                    props,
                    parent: None,
                    provider: provider.map(str::to_string),
                },
            );
        }
    }

    /// `OkHttp` calls: `CertificatePinner.Builder()`, a pin added with `add(host, pin…)` (on a
    /// pinner builder, or on any receiver in a file that imports `OkHttp` when the argument is
    /// a pin), and the suites of `cipherSuites(…)` and the versions of `tlsVersions(…)` as
    /// strings. `None` when the call is none of these.
    pub(super) fn handle_okhttp_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        class_path: &str,
    ) -> Option<Value> {
        if call.constructor {
            if class_path.ends_with("CertificatePinner.Builder")
                && self.is_class_of(class_path, OKHTTP)
            {
                let anchor = self.placeholder_finding(target, "CertificatePinner.Builder");
                return Some(Value::PinnerBuilder {
                    anchor,
                    hashes: Vec::new(),
                });
            }
            return None;
        }
        if !self.imports_from(OKHTTP) {
            return None;
        }
        match call.method {
            "add" if call.args.len() >= 2 => {
                let hashes = self.pins(call);
                (!hashes.is_empty()).then_some(Value::Unknown)
            }
            "cipherSuites" => {
                for arg in &call.args {
                    self.consume_refs_in(*arg);
                }
                let suites: Vec<(Node, String)> = call
                    .args
                    .iter()
                    .filter_map(|a| match self.value(*a) {
                        Value::Literal(s) if s.starts_with("TLS_") || s.starts_with("SSL_") => {
                            Some((*a, s))
                        }
                        _ => None,
                    })
                    .collect();
                if suites.is_empty() {
                    return None;
                }
                self.cipher_suites(
                    &suites,
                    "ConnectionSpec.Builder.cipherSuites",
                    Some(maven::OKHTTP),
                );
                Some(Value::Unknown)
            }
            "tlsVersions" => {
                let mut found = false;
                for arg in &call.args {
                    if let Value::Literal(version) = self.value(*arg)
                        && S::is_string_literal(*arg)
                    {
                        self.core.emit_protocol(
                            *arg,
                            &version,
                            "ConnectionSpec.Builder.tlsVersions",
                            Some(maven::OKHTTP.into()),
                        );
                        found = true;
                    }
                }
                found.then_some(Value::Unknown)
            }
            _ => None,
        }
    }

    /// The pins among the arguments after the host of an `add(host, pin…)` call, each
    /// reported as its hash at the pin. Returns the hashes, in order.
    pub(super) fn pins(&mut self, call: &CallSite<'_>) -> Vec<&'static str> {
        let mut hashes = Vec::new();
        for arg in call.args.iter().skip(1) {
            let (hash, literal) = match self.value(*arg) {
                Value::Literal(pin) => (pin_hash(&pin), S::is_string_literal(*arg)),
                _ => (
                    pin_hash(self.text(*arg).trim_start_matches(['"', '\''])),
                    false,
                ),
            };
            let Some(hash) = hash else {
                continue;
            };
            let Some((name, props)) = parse_jca_string(hash) else {
                continue;
            };
            let finding = self.emit(
                *arg,
                Emission {
                    symbol: "CertificatePinner.Builder.add",
                    name,
                    props,
                    parent: None,
                    provider: Some(maven::OKHTTP.into()),
                },
            );
            finding.observe("digest");
            if !literal {
                finding.location.confidence = Confidence::Resolved;
            }
            hashes.push(hash);
        }
        hashes
    }

    /// A call on a `CertificatePinner.Builder`: `add` reports its pins and, for each hash not
    /// yet seen, the builder's finding as that hash (the first rewrites it, later ones copy
    /// it). Every call returns the builder, and the receiver name is rebound to it.
    pub(super) fn pinner_builder_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        anchor: usize,
        mut hashes: Vec<String>,
    ) -> Value {
        if call.method == "add" {
            for hash in self.pins(call) {
                if hashes.iter().any(|h| h == hash) {
                    continue;
                }
                let Some((name, props)) = parse_jca_string(hash) else {
                    continue;
                };
                let mut finding = self.core.findings[anchor].clone();
                finding.name = name;
                finding.properties = Some(props);
                finding.observe("digest");
                finding.provider_purl = Some(maven::OKHTTP.into());
                if hashes.is_empty() {
                    self.core.findings[anchor] = finding;
                    self.core.suppressed_findings.remove(&anchor);
                } else {
                    self.core.findings.push(finding);
                }
                hashes.push(hash.into());
            }
        }
        let value = Value::PinnerBuilder { anchor, hashes };
        if call.method != "build" && self.rebinds(target) {
            self.rebind(target, value.clone());
        }
        if call.method == "build" {
            return Value::Unknown;
        }
        value
    }

    /// An Okio hash or HMAC: `x.sha256()`, `x.hmacSha256(key)`, `HashingSink.sha256(sink)`,
    /// `HashingSource.hmacSha256(source, key)`, in a file that imports Okio, reported at the
    /// method name. A receiver that names a class other than Okio's is not Okio. `None` when
    /// the call is none of these.
    pub(super) fn handle_okio_call(
        &mut self,
        call: &CallSite<'_>,
        receiver: &Value,
        class_path: &str,
        class: &str,
    ) -> Option<Value> {
        if call.constructor {
            return None;
        }
        let (algorithm, hmac) = okio_hash(call.method)?;
        if !self.imports_from(OKIO) {
            return None;
        }
        let stream = matches!(class, "HashingSink" | "HashingSource");
        if stream {
            if !self.is_class_of(class_path, OKIO) {
                return None;
            }
        } else if let Value::Path(path) = receiver
            && path
                .rsplit('.')
                .next()
                .is_some_and(|s| s.starts_with(char::is_uppercase))
            && !self.is_class_of(path, OKIO)
        {
            // `Digest.sha256()`, `Crypto.sha256(x)`: a static method of another class.
            return None;
        }
        let arity = usize::from(stream) + usize::from(hmac);
        if call.args.len() != arity {
            return None;
        }
        let (name, props) = parse_jca_string(algorithm)?;
        let symbol = if stream {
            format!("{class}.{}", call.method)
        } else {
            format!("ByteString.{}", call.method)
        };
        let finding = self.emit(
            call.name.unwrap_or(call.node),
            Emission {
                symbol: &symbol,
                name: name.clone(),
                props,
                parent: None,
                provider: Some(maven::OKIO.into()),
            },
        );
        finding.observe(if hmac { "tag" } else { "digest" });
        Some(Value::Algorithm(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_name_their_hash_by_prefix() {
        assert_eq!(
            pin_hash("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            Some("SHA-256")
        );
        assert_eq!(pin_hash("sha1/BOGUS"), Some("SHA-1"));
        assert_eq!(pin_hash("sha512/x"), None);
        assert_eq!(pin_hash("example.com"), None);
    }

    #[test]
    fn okhttp_constants_name_protocols() {
        assert_eq!(tls_version("TLS_1_3"), Some("TLSv1.3"));
        assert_eq!(tls_version("TLS_1_0"), Some("TLSv1"));
        assert_eq!(tls_version("TLS_2_0"), None);
        assert_eq!(
            connection_spec_versions("MODERN_TLS"),
            Some(&["TLSv1.2", "TLSv1.3"][..])
        );
        assert_eq!(
            connection_spec_versions("COMPATIBLE_TLS").map(<[_]>::len),
            Some(4)
        );
        assert_eq!(connection_spec_versions("CLEARTEXT"), None);
    }

    #[test]
    fn okio_methods_are_digests_or_hmacs() {
        assert_eq!(okio_hash("sha256"), Some(("SHA-256", false)));
        assert_eq!(okio_hash("hmacSha512"), Some(("HmacSHA512", true)));
        assert_eq!(okio_hash("sha384"), None);
        assert_eq!(okio_hash("hex"), None);
    }
}
