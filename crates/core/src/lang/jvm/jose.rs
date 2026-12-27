// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Java JOSE library detection (JJWT, jose4j, Nimbus JOSE+JWT, Auth0 java-jwt), mapping JWA
//! algorithm identifiers through `crate::identifiers::lookup_jwa`.
//!
//! Handlers extend the Java call analysis in `jca`; pending calls whose algorithm is a
//! constant elsewhere are resolved by `project`.

use super::project::is_config_enum_class;
use super::{CallSite, JvmAnalysis, JvmSyntax};
use crate::catalog::lookup_algorithm;
use crate::ecosystem::maven;
use crate::finding::{Confidence, FileLocation, Finding, FindingKind};
use crate::identifiers::{StandardIdentifier, lookup_jwa};
use crate::lang::semantic::{
    AlgorithmSpec, CoreAccess, Emission, KeySpec, Value, provider_purl_for_path,
};
use crate::model::{AlgorithmProperties, CryptoProperties};
use tree_sitter::Node;

/// Build a `Finding` from a shared `StandardIdentifier` (reused by project-level constant resolution).
pub(in crate::lang) fn finding_from_jwa(
    id: StandardIdentifier,
    raw: &str,
    description: String,
    provider: Option<String>,
    function: Option<&str>,
    loc: FileLocation,
) -> Finding {
    let mut props = if !id.catalog_key.is_empty()
        && let Some((_, entry)) = lookup_algorithm(id.catalog_key)
    {
        entry.into_properties()
    } else {
        CryptoProperties {
            asset_type: "algorithm".into(),
            oid: None,
            related_crypto_material_properties: None,
            protocol_properties: None,
            certificate_properties: None,
            algorithm_properties: Some(AlgorithmProperties {
                primitive: Some(id.primitive.into()),
                ..Default::default()
            }),
        }
    };
    if let Some(algo) = props.algorithm_properties.as_mut() {
        algo.primitive = Some(id.primitive.into());
        if let Some(m) = id.mode {
            algo.mode = Some(m.into());
        }
        if let Some(c) = id.curve {
            algo.elliptic_curve = Some(c.into());
            algo.classical_security_level = match c {
                "nist/P-256" | "secg/secp256k1" => Some(128),
                "nist/P-384" => Some(192),
                "nist/P-521" => Some(256),
                _ => algo.classical_security_level,
            };
        }
    }
    let mut finding = Finding {
        direct_algorithm: None,
        provider_purl: provider,
        kind: FindingKind::Asset,
        name: id.algorithm.into(),
        description,
        properties: Some(props),
        purl: None,
        location: FileLocation {
            snippet: loc.snippet.or_else(|| Some(format!("\"{raw}\""))),
            ..loc
        },
    };
    if let Some(bits) = id.key_bits {
        finding.apply_key_size(bits);
    }
    if let Some(op) = function {
        finding.observe(op);
    }
    finding
}

/// Map a JJWT `Jwts.SIG.*` constant name to a JWA identifier.
fn jjwt_sig_jwa(name: &str) -> Option<&'static str> {
    match name {
        "HS256" => Some("HS256"),
        "HS384" => Some("HS384"),
        "HS512" => Some("HS512"),
        "RS256" => Some("RS256"),
        "RS384" => Some("RS384"),
        "RS512" => Some("RS512"),
        "PS256" => Some("PS256"),
        "PS384" => Some("PS384"),
        "PS512" => Some("PS512"),
        "ES256" => Some("ES256"),
        "ES384" => Some("ES384"),
        "ES512" => Some("ES512"),
        "EdDSA" => Some("EdDSA"),
        "NONE" => Some("none"),
        _ => None,
    }
}

/// Map a JJWT `Jwts.KEY.*` constant name to a JWA identifier.
fn jjwt_key_jwa(name: &str) -> Option<&'static str> {
    match name {
        "RSA1_5" => Some("RSA1_5"),
        "RSA_OAEP" => Some("RSA-OAEP"),
        "RSA_OAEP_256" => Some("RSA-OAEP-256"),
        "A128KW" => Some("A128KW"),
        "A192KW" => Some("A192KW"),
        "A256KW" => Some("A256KW"),
        "A128GCMKW" => Some("A128GCMKW"),
        "A192GCMKW" => Some("A192GCMKW"),
        "A256GCMKW" => Some("A256GCMKW"),
        "ECDH_ES" => Some("ECDH-ES"),
        "ECDH_ES_A128KW" => Some("ECDH-ES+A128KW"),
        "ECDH_ES_A192KW" => Some("ECDH-ES+A192KW"),
        "ECDH_ES_A256KW" => Some("ECDH-ES+A256KW"),
        "PBES2_HS256_A128KW" => Some("PBES2-HS256+A128KW"),
        "PBES2_HS384_A192KW" => Some("PBES2-HS384+A192KW"),
        "PBES2_HS512_A256KW" => Some("PBES2-HS512+A256KW"),
        "DIRECT" => Some("dir"),
        _ => None,
    }
}

/// Map a JJWT `Jwts.ENC.*` or Nimbus `EncryptionMethod.*` constant name to a JWA identifier.
fn jwe_enc_jwa(name: &str) -> Option<&'static str> {
    match name {
        "A128CBC_HS256" => Some("A128CBC-HS256"),
        "A192CBC_HS384" => Some("A192CBC-HS384"),
        "A256CBC_HS512" => Some("A256CBC-HS512"),
        "A128GCM" => Some("A128GCM"),
        "A192GCM" => Some("A192GCM"),
        "A256GCM" => Some("A256GCM"),
        _ => None,
    }
}

/// Map a jose4j `AlgorithmIdentifiers.*` constant name to a JWA identifier.
fn jose4j_jws_jwa(name: &str) -> Option<&'static str> {
    match name {
        "NONE" => Some("none"),
        "HMAC_SHA256" => Some("HS256"),
        "HMAC_SHA384" => Some("HS384"),
        "HMAC_SHA512" => Some("HS512"),
        "RSA_USING_SHA256" => Some("RS256"),
        "RSA_USING_SHA384" => Some("RS384"),
        "RSA_USING_SHA512" => Some("RS512"),
        "ECDSA_USING_P256_CURVE_AND_SHA256" => Some("ES256"),
        "ECDSA_USING_P384_CURVE_AND_SHA384" => Some("ES384"),
        "ECDSA_USING_P521_CURVE_AND_SHA512" => Some("ES512"),
        "ECDSA_USING_SECP256K1_CURVE_AND_SHA256" => Some("ES256K"),
        "RSA_PSS_USING_SHA256" => Some("PS256"),
        "RSA_PSS_USING_SHA384" => Some("PS384"),
        "RSA_PSS_USING_SHA512" => Some("PS512"),
        "EDDSA" => Some("EdDSA"),
        _ => None,
    }
}

/// Map a jose4j `KeyManagementAlgorithmIdentifiers.*` constant name to a JWA identifier.
fn jose4j_key_mgmt_jwa(name: &str) -> Option<&'static str> {
    match name {
        "RSA1_5" => Some("RSA1_5"),
        "RSA_OAEP" => Some("RSA-OAEP"),
        "RSA_OAEP_256" => Some("RSA-OAEP-256"),
        "RSA_OAEP_384" => Some("RSA-OAEP-384"),
        "RSA_OAEP_512" => Some("RSA-OAEP-512"),
        "ECDH_ES" => Some("ECDH-ES"),
        "ECDH_ES_A128KW" => Some("ECDH-ES+A128KW"),
        "ECDH_ES_A192KW" => Some("ECDH-ES+A192KW"),
        "ECDH_ES_A256KW" => Some("ECDH-ES+A256KW"),
        "A128KW" => Some("A128KW"),
        "A192KW" => Some("A192KW"),
        "A256KW" => Some("A256KW"),
        "A128GCMKW" => Some("A128GCMKW"),
        "A192GCMKW" => Some("A192GCMKW"),
        "A256GCMKW" => Some("A256GCMKW"),
        "PBES2_HS256_A128KW" => Some("PBES2-HS256+A128KW"),
        "PBES2_HS384_A192KW" => Some("PBES2-HS384+A192KW"),
        "PBES2_HS512_A256KW" => Some("PBES2-HS512+A256KW"),
        "DIRECT" => Some("dir"),
        _ => None,
    }
}

/// Map a jose4j `ContentEncryptionAlgorithmIdentifiers.*` constant name to a JWA identifier.
fn jose4j_content_enc_jwa(name: &str) -> Option<&'static str> {
    match name {
        "AES_128_CBC_HMAC_SHA_256" => Some("A128CBC-HS256"),
        "AES_192_CBC_HMAC_SHA_384" => Some("A192CBC-HS384"),
        "AES_256_CBC_HMAC_SHA_512" => Some("A256CBC-HS512"),
        "AES_128_GCM" => Some("A128GCM"),
        "AES_192_GCM" => Some("A192GCM"),
        "AES_256_GCM" => Some("A256GCM"),
        _ => None,
    }
}

/// Map a Nimbus `JWSAlgorithm.*` constant name to a JWA identifier.
fn nimbus_jws_jwa(name: &str) -> Option<&'static str> {
    match name {
        "HS256" => Some("HS256"),
        "HS384" => Some("HS384"),
        "HS512" => Some("HS512"),
        "RS256" => Some("RS256"),
        "RS384" => Some("RS384"),
        "RS512" => Some("RS512"),
        "ES256" => Some("ES256"),
        "ES256K" => Some("ES256K"),
        "ES384" => Some("ES384"),
        "ES512" => Some("ES512"),
        "PS256" => Some("PS256"),
        "PS384" => Some("PS384"),
        "PS512" => Some("PS512"),
        "EdDSA" => Some("EdDSA"),
        _ => None,
    }
}

/// The algorithm and primitive a Nimbus `JWSAlgorithm.Family` or `JWEAlgorithm.Family` constant
/// stands for. A family fixes no hash, curve or key size. `None` for a family that spans several
/// algorithms (`SIGNATURE`).
fn nimbus_family(owner: &str, name: &str) -> Option<(&'static str, &'static str)> {
    match (owner, name) {
        ("JWSAlgorithm" | "JWEAlgorithm", "RSA") => Some(("RSA", "pke")),
        ("JWSAlgorithm", "EC") => Some(("ECDSA", "signature")),
        ("JWSAlgorithm", "ED") => Some(("EdDSA", "signature")),
        ("JWSAlgorithm", "HMAC_SHA") => Some(("HMAC", "mac")),
        ("JWEAlgorithm", "ECDH_ES") => Some(("ECDH", "key-agree")),
        ("JWEAlgorithm", "AES_KW") => Some(("AES-KeyWrap", "key-wrap")),
        ("JWEAlgorithm", "AES_GCM_KW") => Some(("AES-GCM", "ae")),
        _ => None,
    }
}

/// Map a Nimbus `JWEAlgorithm.*` constant name to a JWA identifier.
fn nimbus_jwe_jwa(name: &str) -> Option<&'static str> {
    match name {
        "RSA1_5" => Some("RSA1_5"),
        "RSA_OAEP" => Some("RSA-OAEP"),
        "RSA_OAEP_256" => Some("RSA-OAEP-256"),
        "RSA_OAEP_384" => Some("RSA-OAEP-384"),
        "RSA_OAEP_512" => Some("RSA-OAEP-512"),
        "A128KW" => Some("A128KW"),
        "A192KW" => Some("A192KW"),
        "A256KW" => Some("A256KW"),
        "A128GCMKW" => Some("A128GCMKW"),
        "A192GCMKW" => Some("A192GCMKW"),
        "A256GCMKW" => Some("A256GCMKW"),
        "DIR" => Some("dir"),
        "ECDH_ES" => Some("ECDH-ES"),
        "ECDH_ES_A128KW" => Some("ECDH-ES+A128KW"),
        "ECDH_ES_A192KW" => Some("ECDH-ES+A192KW"),
        "ECDH_ES_A256KW" => Some("ECDH-ES+A256KW"),
        "PBES2_HS256_A128KW" => Some("PBES2-HS256+A128KW"),
        "PBES2_HS384_A192KW" => Some("PBES2-HS384+A192KW"),
        "PBES2_HS512_A256KW" => Some("PBES2-HS512+A256KW"),
        _ => None,
    }
}

/// Map an Auth0 `Algorithm.*(...)` factory method name to a JWA identifier.
fn auth0_factory_jwa(method: &str) -> Option<&'static str> {
    match method {
        "RSA256" => Some("RS256"),
        "RSA384" => Some("RS384"),
        "RSA512" => Some("RS512"),
        "ECDSA256" => Some("ES256"),
        "ECDSA384" => Some("ES384"),
        "ECDSA512" => Some("ES512"),
        "ECDSA256K" => Some("ES256K"),
        "HMAC256" => Some("HS256"),
        "HMAC384" => Some("HS384"),
        "HMAC512" => Some("HS512"),
        "none" => Some("none"),
        _ => None,
    }
}

fn add_observed_function(finding: &mut Finding, function: &str) {
    if let Some(algo) = finding
        .properties
        .as_mut()
        .and_then(|p| p.algorithm_properties.as_mut())
    {
        if !algo.observed_functions {
            algo.crypto_functions.clear();
            algo.observed_functions = true;
        }
        if !algo.crypto_functions.iter().any(|f| f == function) {
            algo.crypto_functions.push(function.into());
            algo.crypto_functions.sort();
        }
    }
}

fn jwa_matches_signer_family(jwa_id: &str, family: &str) -> bool {
    match family {
        "RSA" => matches!(
            jwa_id,
            "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512"
        ),
        "ECDSA" => matches!(jwa_id, "ES256" | "ES384" | "ES512" | "ES256K"),
        "HMAC" => matches!(jwa_id, "HS256" | "HS384" | "HS512"),
        "Ed25519" => matches!(jwa_id, "EdDSA" | "Ed25519"),
        _ => false,
    }
}

/// A JWA identifier for `JvmAnalysis::emit_java_jwa`: `jwa_id` found at API `symbol`.
struct JwaSpec<'s> {
    symbol: &'s str,
    jwa_id: &'s str,
    /// The cryptographic function the call performs, for example `sign`.
    function: Option<&'s str>,
    confidence: Confidence,
    provider: Option<String>,
    /// The key size in bits, if known.
    bits: Option<u32>,
    /// Whether the emitted findings are recorded as references of `node` (see `record_ref_finding`).
    record_ref: bool,
}

impl<S: JvmSyntax> JvmAnalysis<'_, S> {
    /// Return true when `node` sits inside a JUnit/AssertJ assertion expression
    /// (e.g. `assertEquals(x, alg)` or `assertThat(x).isEqualTo(alg)`).
    pub(in crate::lang) fn is_inside_java_assertion(&self, node: Node) -> bool {
        let mut cur = node.parent();
        let mut hops = 0;
        while let Some(anc) = cur {
            hops += 1;
            if hops > 8 {
                break;
            }
            if let Some(call) = S::method_call(anc, self.core.code)
                && let Some(m) = call.name
            {
                let mname = self.text(m);
                if mname.starts_with("assert") {
                    return true;
                }
                if matches!(
                    mname,
                    "isEqualTo"
                        | "isNotEqualTo"
                        | "isSameAs"
                        | "isNotSameAs"
                        | "containsEntry"
                        | "contains"
                        | "containsOnly"
                        | "containsExactly"
                        | "containsExactlyInAnyOrder"
                        | "isIn"
                        | "hasValue"
                ) && self.chain_starts_with_assert(anc)
                {
                    return true;
                }
            }
            if S::ends_expression_context(anc) {
                break;
            }
            cur = anc.parent();
        }
        false
    }

    fn chain_starts_with_assert(&self, mut call: Node) -> bool {
        for _ in 0..8 {
            let Some(obj) = S::method_call(call, self.core.code).and_then(|c| c.receiver) else {
                return false;
            };
            let Some(inner) = S::method_call(obj, self.core.code) else {
                return false;
            };
            if let Some(m) = inner.name
                && self.text(m).starts_with("assert")
            {
                return true;
            }
            call = obj;
        }
        false
    }

    /// Emit a JWA identifier (or `gerion:cbom:jws-none` for `"none"`) through `identifiers.rs`.
    /// Compound JWE key-management identifiers (`ECDH-ES+A256KW`, `PBES2-HS512+A256KW`) also emit
    /// their key-wrapping component through `lookup_jwa`.
    fn emit_java_jwa(&mut self, node: Node, jwa: JwaSpec<'_>) -> Option<usize> {
        let JwaSpec {
            symbol,
            jwa_id,
            function,
            confidence,
            provider,
            bits,
            record_ref,
        } = jwa;
        if jwa_id.eq_ignore_ascii_case("none") {
            self.emit_metadata_property(
                node,
                "gerion:cbom:jws-none",
                symbol,
                "Unsigned JWS (algorithm=none)",
            );
            let idx = self.core.findings.len() - 1;
            if record_ref {
                self.record_ref_finding(node, idx);
            }
            return None;
        }
        if jwa_id == "dir" {
            return None;
        }
        // Handle non-JWA Edwards curve names propagated from Jwks.CRV or Nimbus Ed25519/Ed448.
        if matches!(jwa_id, "Ed25519" | "Ed448" | "X25519" | "X448") {
            let prim = if jwa_id.starts_with("Ed") {
                "signature"
            } else {
                "key-agree"
            };
            self.algorithm(
                node,
                AlgorithmSpec::new(symbol, jwa_id, prim).provider(provider),
            );
            let idx = self.core.findings.len() - 1;
            let finding = &mut self.core.findings[idx];
            finding.location.confidence = confidence;
            if let Some(op) = function {
                finding.observe(op);
            }
            if record_ref {
                self.record_ref_finding(node, idx);
            }
            return Some(idx);
        }
        let id = lookup_jwa(jwa_id)?;
        let idx =
            self.emit_standard_identifier(node, symbol, jwa_id, id, confidence, provider.clone());
        let snippet: String = self.text(node).into();
        let finding = &mut self.core.findings[idx];
        finding.location.snippet = Some(snippet.clone());
        if let Some(op) = function {
            finding.observe(op);
        }
        if let Some(size) = bits {
            finding.apply_key_size(size);
        }
        if record_ref {
            self.record_ref_finding(node, idx);
        }
        if let Some((_, kw)) = jwa_id.split_once('+')
            && let Some(kw_id) = lookup_jwa(kw)
        {
            let kw_idx =
                self.emit_standard_identifier(node, symbol, kw, kw_id, confidence, provider);
            let kw_finding = &mut self.core.findings[kw_idx];
            kw_finding.location.snippet = Some(snippet);
            if let Some(op) = function {
                kw_finding.observe(op);
            }
            if record_ref {
                self.record_ref_finding(node, kw_idx);
            }
        }
        Some(idx)
    }

    /// Emit a Nimbus signer/verifier class (`RSASSASigner`, `ECDSAVerifier`, `MACSigner`, `Ed25519Signer`, etc.).
    fn emit_nimbus_signer(
        &mut self,
        node: Node,
        class: &str,
        family: &str,
        function: &str,
        bits: Option<u32>,
        provider: Option<String>,
    ) -> Value {
        let (canonical, prim, catalog_key) = match family {
            "RSA" => ("RSA", "signature", "RSA"),
            "ECDSA" => ("ECDSA", "signature", "ECDSA"),
            "HMAC" => ("HMAC", "mac", ""),
            "Ed25519" => ("Ed25519", "signature", "ED25519"),
            _ => return Value::Unknown,
        };
        let mut props = if !catalog_key.is_empty()
            && let Some((_, entry)) = lookup_algorithm(catalog_key)
        {
            entry.into_properties()
        } else {
            CryptoProperties {
                asset_type: "algorithm".into(),
                oid: None,
                related_crypto_material_properties: None,
                protocol_properties: None,
                certificate_properties: None,
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: Some(prim.into()),
                    ..Default::default()
                }),
            }
        };
        if let Some(algo) = props.algorithm_properties.as_mut() {
            algo.primitive = Some(prim.into());
        }
        self.emit(
            node,
            Emission {
                symbol: class,
                name: canonical.into(),
                props,
                parent: None,
                provider: provider.clone(),
            },
        );
        let idx = self.core.findings.len() - 1;
        self.core.findings[idx].observe(function);
        if let Some(size) = bits {
            self.core.findings[idx].apply_key_size(size);
        }
        self.record_ref_finding(node, idx);
        Value::JoseSigner {
            family: family.into(),
            function: function.into(),
            origin: idx,
            provider,
        }
    }

    /// Whether the constant `n` is only asked for its members: `n.contains(x)`, the reference
    /// `n::contains`, or Kotlin's `x in n`.
    fn is_membership_test(&self, n: Node) -> bool {
        if S::is_membership_operand(n) {
            return true;
        }
        let Some(parent) = n.parent() else {
            return false;
        };
        // In Kotlin both forms are a navigation from `n` to the name.
        S::method_reference_name(parent)
            .or_else(|| {
                S::method_call(parent, self.core.code)
                    .filter(|call| call.receiver == Some(n))
                    .and_then(|call| call.name)
            })
            .or_else(|| {
                S::field_access(parent)
                    .filter(|access| access.object == Some(n))
                    .and_then(|access| access.field)
            })
            .is_some_and(|name| self.text(name).starts_with("contains"))
    }

    /// Handle JOSE field-access constants across JJWT, jose4j, and Nimbus JOSE+JWT.
    pub(in crate::lang) fn handle_jose_field_access(
        &mut self,
        n: Node,
        path: &str,
        name: &str,
    ) -> Option<Value> {
        let short_class = path.rsplit('.').next().unwrap_or(path);
        let field_node = S::field_access(n).and_then(|a| a.field).unwrap_or(n);
        // The syntactic pass matches these classes by their bare name; a project's own class of
        // the same name (`com.example.KeyAlgorithm.EC_BC`) is not the library's.
        if is_config_enum_class(short_class) && !self.is_jose_enum_owner(path) {
            self.replace(field_node);
            return None;
        }

        // 1a. JJWT 0.12+: Jwts.SIG.*, Jwts.KEY.*, Jwts.ENC.*
        let is_jjwt_sig = path == "Jwts.SIG"
            || path.ends_with(".Jwts.SIG")
            || (short_class == "SIG" && self.is_in_package_or_imported(path, "io.jsonwebtoken"));
        if is_jjwt_sig && let Some(jwa_id) = jjwt_sig_jwa(name) {
            let purl = Some(maven::JJWT.to_string());
            if self.is_inside_java_assertion(n) {
                return Some(Value::Unknown);
            }
            let origin = self.emit_java_jwa(
                n,
                JwaSpec {
                    symbol: &format!("Jwts.SIG.{name}"),
                    jwa_id,
                    function: None,
                    confidence: Confidence::Direct,
                    provider: purl.clone(),
                    bits: None,
                    record_ref: true,
                },
            );
            return Some(Value::JoseAlg {
                jwa_id: jwa_id.into(),
                origin,
                provider: purl,
            });
        }

        let is_jjwt_key = path == "Jwts.KEY"
            || path.ends_with(".Jwts.KEY")
            || (short_class == "KEY" && self.is_in_package_or_imported(path, "io.jsonwebtoken"));
        if is_jjwt_key && let Some(jwa_id) = jjwt_key_jwa(name) {
            let purl = Some(maven::JJWT.to_string());
            if self.is_inside_java_assertion(n) {
                return Some(Value::Unknown);
            }
            let origin = self.emit_java_jwa(
                n,
                JwaSpec {
                    symbol: &format!("Jwts.KEY.{name}"),
                    jwa_id,
                    function: None,
                    confidence: Confidence::Direct,
                    provider: purl.clone(),
                    bits: None,
                    record_ref: true,
                },
            );
            return Some(Value::JoseAlg {
                jwa_id: jwa_id.into(),
                origin,
                provider: purl,
            });
        }

        let is_jjwt_enc = path == "Jwts.ENC"
            || path.ends_with(".Jwts.ENC")
            || (short_class == "ENC" && self.is_in_package_or_imported(path, "io.jsonwebtoken"));
        if is_jjwt_enc && let Some(jwa_id) = jwe_enc_jwa(name) {
            let purl = Some(maven::JJWT.to_string());
            if self.is_inside_java_assertion(n) {
                return Some(Value::Unknown);
            }
            let origin = self.emit_java_jwa(
                n,
                JwaSpec {
                    symbol: &format!("Jwts.ENC.{name}"),
                    jwa_id,
                    function: None,
                    confidence: Confidence::Direct,
                    provider: purl.clone(),
                    bits: None,
                    record_ref: true,
                },
            );
            return Some(Value::JoseAlg {
                jwa_id: jwa_id.into(),
                origin,
                provider: purl,
            });
        }

        // JJWT curves: Jwks.CRV.Ed25519 / Ed448 / X25519 / X448 / P256 / P384 / P521
        let is_jjwt_crv = path == "Jwks.CRV"
            || path.ends_with(".Jwks.CRV")
            || (short_class == "CRV" && self.is_in_package_or_imported(path, "io.jsonwebtoken"));
        if is_jjwt_crv {
            let purl = Some(maven::JJWT.to_string());
            if matches!(name, "Ed25519" | "Ed448" | "X25519" | "X448") {
                if self.is_inside_java_assertion(n) {
                    return Some(Value::Unknown);
                }
                let origin = self.emit_java_jwa(
                    n,
                    JwaSpec {
                        symbol: &format!("Jwks.CRV.{name}"),
                        jwa_id: name,
                        function: None,
                        confidence: Confidence::Direct,
                        provider: purl.clone(),
                        bits: None,
                        record_ref: true,
                    },
                );
                return Some(Value::JoseAlg {
                    jwa_id: name.into(),
                    origin,
                    provider: purl,
                });
            }
            if let Some((curve, jwa_id)) = match name {
                "P256" => Some(("nist/P-256", "ES256")),
                "P384" => Some(("nist/P-384", "ES384")),
                "P521" => Some(("nist/P-521", "ES512")),
                _ => None,
            } {
                if self.is_inside_java_assertion(n) {
                    return Some(Value::Unknown);
                }
                self.algorithm(
                    n,
                    AlgorithmSpec::new(&format!("Jwks.CRV.{name}"), "EC", "pke")
                        .curve(Some(curve.into()))
                        .provider(purl.clone()),
                );
                let idx = self.core.findings.len() - 1;
                self.record_ref_finding(n, idx);
                return Some(Value::JoseAlg {
                    jwa_id: jwa_id.into(),
                    origin: Some(idx),
                    provider: purl,
                });
            }
        }

        // 1b. Legacy JJWT SignatureAlgorithm.* (and Spring Security JWS SignatureAlgorithm / MacAlgorithm)
        if matches!(short_class, "SignatureAlgorithm" | "MacAlgorithm") {
            let jwa_opt = if name == "NONE" {
                Some("none")
            } else {
                lookup_jwa(name).map(|_| name)
            };
            if let Some(jwa_id) = jwa_opt {
                // Replace the pass-1 enum_constants capture so we map through identifiers.rs,
                // handle NONE properly, attach PURLs, and suppress test assertions.
                self.replace(field_node);
                if self.is_inside_java_assertion(n) {
                    return Some(Value::Unknown);
                }
                let purl = if self.is_in_package_or_imported(path, "io.jsonwebtoken") {
                    Some(maven::JJWT.to_string())
                } else {
                    provider_purl_for_path(&maven::Maven, path)
                };
                let origin = self.emit_java_jwa(
                    n,
                    JwaSpec {
                        symbol: &format!("{short_class}.{name}"),
                        jwa_id,
                        function: None,
                        confidence: Confidence::Direct,
                        provider: purl.clone(),
                        bits: None,
                        record_ref: true,
                    },
                );
                return Some(Value::JoseAlg {
                    jwa_id: jwa_id.into(),
                    origin,
                    provider: purl,
                });
            }
        }

        // 2. jose4j: AlgorithmIdentifiers.*, KeyManagementAlgorithmIdentifiers.*,
        //    ContentEncryptionAlgorithmIdentifiers.*
        let jose4j_jwa = match short_class {
            "AlgorithmIdentifiers" => jose4j_jws_jwa(name),
            "KeyManagementAlgorithmIdentifiers" => jose4j_key_mgmt_jwa(name),
            "ContentEncryptionAlgorithmIdentifiers" => jose4j_content_enc_jwa(name),
            _ => None,
        };
        if let Some(jwa_id) = jose4j_jwa {
            let purl = if self.is_in_package_or_imported(path, "org.jose4j") {
                Some(maven::JOSE4J.to_string())
            } else {
                provider_purl_for_path(&maven::Maven, path)
                    .or_else(|| Some(maven::JOSE4J.to_string()))
            };
            if self.is_inside_java_assertion(n) {
                return Some(Value::Unknown);
            }
            let origin = self.emit_java_jwa(
                n,
                JwaSpec {
                    symbol: &format!("{short_class}.{name}"),
                    jwa_id,
                    function: None,
                    confidence: Confidence::Direct,
                    provider: purl.clone(),
                    bits: None,
                    record_ref: true,
                },
            );
            return Some(Value::JoseAlg {
                jwa_id: jwa_id.into(),
                origin,
                provider: purl,
            });
        }

        // Nimbus JWK curves: Curve.P_256 is EC on P-256, Curve.Ed25519 the Ed25519 algorithm.
        if short_class == "Curve"
            && self.is_in_package_or_imported(path, "com.nimbusds.jose")
            && let Some((algorithm, primitive, curve)) = nimbus_curve(name)
        {
            if self.is_inside_java_assertion(n) {
                return Some(Value::Unknown);
            }
            self.algorithm(
                n,
                AlgorithmSpec::new(&format!("Curve.{name}"), algorithm, primitive)
                    .curve(curve.map(str::to_string))
                    .provider(Some(maven::NIMBUS.into())),
            );
            let idx = self.core.findings.len() - 1;
            self.record_ref_finding(n, idx);
            return Some(Value::Curve(curve.unwrap_or(algorithm).into()));
        }

        // Nimbus algorithm families: JWSAlgorithm.Family.RSA.
        if let Some(owner) = path.strip_suffix(".Family")
            && self.is_class_of(owner, "com.nimbusds.jose")
            && let Some((algorithm, primitive)) =
                nimbus_family(owner.rsplit('.').next().unwrap_or(owner), name)
        {
            if self.is_membership_test(n) || self.is_inside_java_assertion(n) {
                return Some(Value::Unknown);
            }
            self.algorithm(
                n,
                AlgorithmSpec::new(&format!("Family.{name}"), algorithm, primitive)
                    .provider(Some(maven::NIMBUS.into())),
            );
            return Some(Value::Unknown);
        }

        // 3. Nimbus JOSE+JWT: JWSAlgorithm.*, JWEAlgorithm.*, EncryptionMethod.*, Algorithm.NONE
        let nimbus_jwa = match short_class {
            "JWSAlgorithm" => nimbus_jws_jwa(name).or_else(|| {
                matches!(name, "Ed25519" | "Ed448").then_some(if name == "Ed25519" {
                    "Ed25519"
                } else {
                    "Ed448"
                })
            }),
            "JWEAlgorithm" => nimbus_jwe_jwa(name),
            "EncryptionMethod" => jwe_enc_jwa(name),
            "Algorithm"
                if name == "NONE" && self.is_in_package_or_imported(path, "com.nimbusds.jose") =>
            {
                Some("none")
            }
            _ => None,
        };
        if let Some(jwa_id) = nimbus_jwa {
            let purl = Some(maven::NIMBUS.to_string());
            if self.is_inside_java_assertion(n) {
                return Some(Value::Unknown);
            }
            let origin = self.emit_java_jwa(
                n,
                JwaSpec {
                    symbol: &format!("{short_class}.{name}"),
                    jwa_id,
                    function: None,
                    confidence: Confidence::Direct,
                    provider: purl.clone(),
                    bits: None,
                    record_ref: true,
                },
            );
            return Some(Value::JoseAlg {
                jwa_id: jwa_id.into(),
                origin,
                provider: purl,
            });
        }

        None
    }

    /// Handle method calls on a `Value::JoseAlg`, `Value::JoseKey`, or `Value::JoseContext` receiver.
    pub(in crate::lang) fn handle_jose_receiver_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        receiver: &Value,
    ) -> Option<Value> {
        let method = call.method;
        match receiver {
            // Propagate JJWT/JOSE key provenance through KeyPair.getPrivate() / getPublic()
            Value::JoseKey { .. } if matches!(method, "getPrivate" | "getPublic") => {
                Some(receiver.clone())
            }
            // JJWT 0.12+: Jwts.SIG.HS512.key().build(), Jwts.SIG.RS512.keyPair().build(),
            // Jwts.ENC.A256GCM.key().build(), Jwks.CRV.Ed25519.keyPair().build()
            Value::JoseAlg {
                jwa_id,
                origin: _,
                provider,
            } => match method {
                "key" | "keyPair" => {
                    self.consume_refs_in(target);
                    let conf = if self.rebinds(target) {
                        Confidence::Resolved
                    } else {
                        Confidence::Direct
                    };
                    let idx = self.emit_java_jwa(
                        call.name.unwrap_or(target),
                        JwaSpec {
                            symbol: &format!("Jwts.{method}"),
                            jwa_id,
                            function: Some("keygen"),
                            confidence: conf,
                            provider: provider.clone(),
                            bits: None,
                            record_ref: false,
                        },
                    );
                    Some(Value::JoseContext {
                        kind: "jjwt-key-builder".into(),
                        jwa_ids: vec![jwa_id.clone()],
                        origins: idx.into_iter().collect(),
                        key_origin: None,
                        bits: None,
                        provider: provider.clone(),
                    })
                }
                "getKeyBitLength" | "getMinKeyBitLength" | "getDigestLength" => {
                    self.consume_refs_in(target);
                    Some(Value::Unknown)
                }
                "getId" | "getName" | "getValue" | "name" | "toString" => {
                    Some(Value::Literal(jwa_id.clone()))
                }
                _ => None,
            },
            Value::JoseContext { .. } => self.handle_jose_context_call(call, target, receiver),
            _ => None,
        }
    }

    /// Handle a method call on `receiver`, which must be a `Value::JoseContext` (any other value
    /// yields `None`).
    fn handle_jose_context_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        receiver: &Value,
    ) -> Option<Value> {
        let (n, method, args) = (call.node, call.method, call.args.as_slice());
        let Value::JoseContext {
            kind,
            jwa_ids,
            origins,
            key_origin,
            bits,
            provider,
        } = receiver
        else {
            return None;
        };
        let (kind, jwa_ids, origins) = (kind.as_str(), jwa_ids.as_slice(), origins.as_slice());
        let (key_origin, bits, provider) = (*key_origin, *bits, provider.clone());
        let method_node = call.name.unwrap_or(target);
        match (kind, method) {
            // JJWT key builder: Jwts.SIG.HS512.key().build() -> JoseKey
            ("jjwt-key-builder", "build") => Some(Value::JoseKey {
                jwa_id: jwa_ids.first().cloned().unwrap_or_default(),
                bits,
                provider,
            }),
            ("jjwt-key-builder", _) => Some(Value::JoseContext {
                kind: kind.into(),
                jwa_ids: jwa_ids.to_vec(),
                origins: origins.to_vec(),
                key_origin,
                bits,
                provider,
            }),

            // JJWT builder: Jwts.builder()...signWith(...) / encryptWith(...) / compact()
            ("jjwt-builder", "signWith") => {
                let (new_ids, new_origins) = self.handle_jjwt_sign_or_encrypt(
                    n,
                    method_node,
                    "JwtBuilder.signWith",
                    "sign",
                    args,
                );
                Some(Value::JoseContext {
                    kind: "jjwt-builder".into(),
                    jwa_ids: if new_ids.is_empty() {
                        jwa_ids.to_vec()
                    } else {
                        new_ids
                    },
                    origins: if new_origins.is_empty() {
                        origins.to_vec()
                    } else {
                        new_origins
                    },
                    key_origin,
                    bits,
                    provider,
                })
            }
            ("jjwt-builder", "encryptWith") => {
                let (new_ids, new_origins) = self.handle_jjwt_sign_or_encrypt(
                    n,
                    method_node,
                    "JwtBuilder.encryptWith",
                    "encrypt",
                    args,
                );
                Some(Value::JoseContext {
                    kind: "jjwt-builder".into(),
                    jwa_ids: if new_ids.is_empty() {
                        jwa_ids.to_vec()
                    } else {
                        new_ids
                    },
                    origins: if new_origins.is_empty() {
                        origins.to_vec()
                    } else {
                        new_origins
                    },
                    key_origin,
                    bits,
                    provider,
                })
            }
            ("jjwt-builder", "compact") => Some(Value::Unknown),
            ("jjwt-builder", _) => Some(Value::JoseContext {
                kind: "jjwt-builder".into(),
                jwa_ids: jwa_ids.to_vec(),
                origins: origins.to_vec(),
                key_origin,
                bits,
                provider,
            }),

            // JJWT parser: Jwts.parser().verifyWith(key).build().parseSignedClaims(jws)
            //              Jwts.parser().decryptWith(key).build().parseEncryptedClaims(jwe)
            ("jjwt-parser", "verifyWith" | "setSigningKey") => {
                let (mut new_ids, mut new_origins, mut new_key_origin, mut new_bits) =
                    (jwa_ids.to_vec(), origins.to_vec(), key_origin, bits);
                if let Some(arg) = args.first() {
                    match self.value(*arg) {
                        Value::JoseKey {
                            jwa_id,
                            bits: kbits,
                            provider: kprov,
                        } if !jwa_id.is_empty() => {
                            let idx = self.emit_java_jwa(
                                method_node,
                                JwaSpec {
                                    symbol: &format!("JwtParserBuilder.{method}"),
                                    jwa_id: &jwa_id,
                                    function: Some("verify"),
                                    confidence: Confidence::Resolved,
                                    provider: kprov.or_else(|| Some(maven::JJWT.into())),
                                    bits: kbits,
                                    record_ref: false,
                                },
                            );
                            new_ids = vec![jwa_id];
                            new_origins = idx.into_iter().collect();
                            new_bits = kbits;
                        }
                        Value::Key(origin, kbits) => {
                            self.operation(
                                method_node,
                                origin,
                                &format!("JwtParserBuilder.{method}"),
                                "verify",
                                kbits,
                            );
                            new_key_origin = Some(origin);
                            new_bits = kbits;
                        }
                        _ => {}
                    }
                }
                Some(Value::JoseContext {
                    kind: "jjwt-parser".into(),
                    jwa_ids: new_ids,
                    origins: new_origins,
                    key_origin: new_key_origin,
                    bits: new_bits,
                    provider,
                })
            }
            ("jjwt-parser", "decryptWith") => {
                let (mut new_ids, mut new_origins, mut new_key_origin, mut new_bits) =
                    (jwa_ids.to_vec(), origins.to_vec(), key_origin, bits);
                if let Some(arg) = args.first() {
                    match self.value(*arg) {
                        Value::JoseKey {
                            jwa_id,
                            bits: kbits,
                            provider: kprov,
                        } if !jwa_id.is_empty() => {
                            let idx = self.emit_java_jwa(
                                method_node,
                                JwaSpec {
                                    symbol: "JwtParserBuilder.decryptWith",
                                    jwa_id: &jwa_id,
                                    function: Some("decrypt"),
                                    confidence: Confidence::Resolved,
                                    provider: kprov.or_else(|| Some(maven::JJWT.into())),
                                    bits: kbits,
                                    record_ref: false,
                                },
                            );
                            new_ids = vec![jwa_id];
                            new_origins = idx.into_iter().collect();
                            new_bits = kbits;
                        }
                        Value::Key(origin, kbits) => {
                            self.operation(
                                method_node,
                                origin,
                                "JwtParserBuilder.decryptWith",
                                "decrypt",
                                kbits,
                            );
                            new_key_origin = Some(origin);
                            new_bits = kbits;
                        }
                        _ => {}
                    }
                }
                Some(Value::JoseContext {
                    kind: "jjwt-parser".into(),
                    jwa_ids: new_ids,
                    origins: new_origins,
                    key_origin: new_key_origin,
                    bits: new_bits,
                    provider,
                })
            }
            (
                "jjwt-parser",
                "parseSignedClaims" | "parseSignedContent" | "parseClaimsJws" | "parseJws",
            ) => {
                // If invoked on a saved parser variable (separate statement from verifyWith),
                // emit a verify occurrence on this call line too.
                if self.rebinds(target) {
                    for jwa_id in jwa_ids {
                        self.emit_java_jwa(
                            method_node,
                            JwaSpec {
                                symbol: &format!("JwtParser.{method}"),
                                jwa_id,
                                function: Some("verify"),
                                confidence: Confidence::Resolved,
                                provider: provider.clone().or_else(|| Some(maven::JJWT.into())),
                                bits,
                                record_ref: false,
                            },
                        );
                    }
                    if jwa_ids.is_empty()
                        && let Some(ko) = key_origin
                    {
                        self.operation(
                            method_node,
                            ko,
                            &format!("JwtParser.{method}"),
                            "verify",
                            bits,
                        );
                    }
                }
                Some(Value::Unknown)
            }
            ("jjwt-parser", "parseEncryptedClaims" | "parseEncryptedContent") => {
                if self.rebinds(target) {
                    for jwa_id in jwa_ids {
                        self.emit_java_jwa(
                            method_node,
                            JwaSpec {
                                symbol: &format!("JwtParser.{method}"),
                                jwa_id,
                                function: Some("decrypt"),
                                confidence: Confidence::Resolved,
                                provider: provider.clone().or_else(|| Some(maven::JJWT.into())),
                                bits,
                                record_ref: false,
                            },
                        );
                    }
                }
                Some(Value::Unknown)
            }
            ("jjwt-parser", "parseUnsecuredClaims" | "parseUnsecuredContent") => {
                self.emit_metadata_property(
                    method_node,
                    "gerion:cbom:jws-none",
                    &format!("JwtParser.{method}"),
                    "Unsigned JWS (unsecured JWT parser)",
                );
                Some(Value::Unknown)
            }
            ("jjwt-parser", _) => Some(Value::JoseContext {
                kind: "jjwt-parser".into(),
                jwa_ids: jwa_ids.to_vec(),
                origins: origins.to_vec(),
                key_origin,
                bits,
                provider,
            }),

            // JJWT registry lookup: Jwts.SIG.get().forKey("RS256") / Jwts.KEY.get().forKey(...)
            ("jjwt-registry", "forKey" | "get") => {
                let arg = args.first()?;
                let purl = Some(maven::JJWT.to_string());
                Some(self.resolve_jwa_argument(
                    method_node,
                    *arg,
                    "Jwts.registry",
                    None,
                    purl,
                    None,
                ))
            }

            // jose4j: JsonWebSignature / JsonWebEncryption
            ("jose4j-jws" | "jose4j-jwe", "setAlgorithmHeaderValue") => {
                let arg = args.first()?;
                let purl = provider.clone().or_else(|| Some(maven::JOSE4J.into()));
                let cls = if kind == "jose4j-jwe" {
                    "JsonWebEncryption"
                } else {
                    "JsonWebSignature"
                };
                let (new_ids, new_origins) = self.handle_jose4j_header_arg(
                    method_node,
                    *arg,
                    &format!("{cls}.setAlgorithmHeaderValue"),
                    purl.clone(),
                );
                if self.rebinds(target) && !new_ids.is_empty() {
                    let mut all_ids = jwa_ids.to_vec();
                    all_ids.extend(new_ids);
                    let mut all_origins = origins.to_vec();
                    all_origins.extend(new_origins);
                    self.rebind(
                        target,
                        Value::JoseContext {
                            kind: kind.into(),
                            jwa_ids: all_ids,
                            origins: all_origins,
                            key_origin,
                            bits,
                            provider: purl,
                        },
                    );
                }
                Some(Value::Unknown)
            }
            ("jose4j-jwe", "setEncryptionMethodHeaderParameter") => {
                let arg = args.first()?;
                let purl = provider.clone().or_else(|| Some(maven::JOSE4J.into()));
                let (new_ids, new_origins) = self.handle_jose4j_header_arg(
                    method_node,
                    *arg,
                    "JsonWebEncryption.setEncryptionMethodHeaderParameter",
                    purl.clone(),
                );
                if self.rebinds(target) && !new_ids.is_empty() {
                    let mut all_ids = jwa_ids.to_vec();
                    all_ids.extend(new_ids);
                    let mut all_origins = origins.to_vec();
                    all_origins.extend(new_origins);
                    self.rebind(
                        target,
                        Value::JoseContext {
                            kind: kind.into(),
                            jwa_ids: all_ids,
                            origins: all_origins,
                            key_origin,
                            bits,
                            provider: purl,
                        },
                    );
                }
                Some(Value::Unknown)
            }
            ("jose4j-jws", "getCompactSerialization" | "sign" | "verifySignature") => {
                let op = if method == "verifySignature" {
                    "verify"
                } else {
                    "sign"
                };
                for &idx in origins {
                    add_observed_function(&mut self.core.findings[idx], op);
                }
                Some(Value::Unknown)
            }
            (
                "jose4j-jwe",
                "getCompactSerialization" | "getPlaintextString" | "getPlaintextBytes",
            ) => {
                let op = if method == "getCompactSerialization" {
                    "encrypt"
                } else {
                    "decrypt"
                };
                for &idx in origins {
                    add_observed_function(&mut self.core.findings[idx], op);
                }
                Some(Value::Unknown)
            }

            // Nimbus JOSE+JWT header builders
            ("nimbus-jws-header-builder" | "nimbus-jwe-header-builder", "build") => {
                let built_kind = if kind == "nimbus-jws-header-builder" {
                    "nimbus-jws-header"
                } else {
                    "nimbus-jwe-header"
                };
                Some(Value::JoseContext {
                    kind: built_kind.into(),
                    jwa_ids: jwa_ids.to_vec(),
                    origins: origins.to_vec(),
                    key_origin,
                    bits,
                    provider,
                })
            }
            ("nimbus-jws-header-builder" | "nimbus-jwe-header-builder", _) => {
                Some(Value::JoseContext {
                    kind: kind.into(),
                    jwa_ids: jwa_ids.to_vec(),
                    origins: origins.to_vec(),
                    key_origin,
                    bits,
                    provider,
                })
            }

            // Nimbus JOSE+JWT JWSObject / SignedJWT sign & verify
            ("nimbus-jws", "sign" | "verify") => {
                let op = method;
                let purl = provider.clone().or_else(|| Some(maven::NIMBUS.into()));
                for &idx in origins {
                    add_observed_function(&mut self.core.findings[idx], op);
                }
                if let Some(arg) = args.first()
                    && let Value::JoseSigner {
                        family,
                        origin: signer_origin,
                        ..
                    } = self.value(*arg)
                    && let Some(matched_jwa) = jwa_ids
                        .iter()
                        .find(|j| jwa_matches_signer_family(j, &family))
                {
                    // Refine inline `new RSASSASigner(...)` to the exact JWA algorithm from JWSHeader.
                    self.consume_refs_in(*arg);
                    if self.core.findings[signer_origin].location.line
                        == method_node.start_position().row + 1
                    {
                        self.core.suppressed_findings.insert(signer_origin);
                    }
                    self.emit_java_jwa(
                        method_node,
                        JwaSpec {
                            symbol: &format!("JWSObject.{op}"),
                            jwa_id: matched_jwa,
                            function: Some(op),
                            confidence: Confidence::Resolved,
                            provider: purl,
                            bits,
                            record_ref: false,
                        },
                    );
                } else if !jwa_ids.is_empty()
                    && args
                        .first()
                        .is_none_or(|a| !matches!(self.value(*a), Value::JoseSigner { .. }))
                {
                    for jwa_id in jwa_ids {
                        self.emit_java_jwa(
                            method_node,
                            JwaSpec {
                                symbol: &format!("JWSObject.{op}"),
                                jwa_id,
                                function: Some(op),
                                confidence: Confidence::Resolved,
                                provider: purl.clone(),
                                bits,
                                record_ref: false,
                            },
                        );
                    }
                }
                Some(Value::Unknown)
            }

            // Nimbus JWEObject encrypt & decrypt
            ("nimbus-jwe", "encrypt" | "decrypt") => {
                for &idx in origins {
                    add_observed_function(&mut self.core.findings[idx], method);
                }
                Some(Value::Unknown)
            }

            // Auth0 java-jwt: JWT.create()...sign(alg)
            ("auth0-builder", "sign") => {
                let arg = args.first()?;
                let purl = Some(maven::AUTH0.to_string());
                match self.value(*arg) {
                    Value::JoseAlg {
                        jwa_id,
                        origin,
                        provider: aprov,
                    } => {
                        self.consume_refs_in(*arg);
                        if let Some(idx) = origin
                            && !self.core.suppressed_findings.contains(&idx)
                        {
                            add_observed_function(&mut self.core.findings[idx], "sign");
                        }
                        let conf = if S::is_name(*arg) {
                            Confidence::Resolved
                        } else {
                            Confidence::Direct
                        };
                        self.emit_java_jwa(
                            method_node,
                            JwaSpec {
                                symbol: "JWT.sign",
                                jwa_id: &jwa_id,
                                function: Some("sign"),
                                confidence: conf,
                                provider: aprov.or(purl),
                                bits: None,
                                record_ref: false,
                            },
                        );
                    }
                    Value::Literal(raw) => {
                        let conf = if S::is_string_literal(*arg) {
                            Confidence::Direct
                        } else {
                            Confidence::Resolved
                        };
                        self.emit_java_jwa(
                            method_node,
                            JwaSpec {
                                symbol: "JWT.sign",
                                jwa_id: &raw,
                                function: Some("sign"),
                                confidence: conf,
                                provider: purl,
                                bits: None,
                                record_ref: false,
                            },
                        );
                    }
                    _ => {}
                }
                Some(Value::Unknown)
            }
            ("auth0-builder", _) => Some(Value::JoseContext {
                kind: "auth0-builder".into(),
                jwa_ids: jwa_ids.to_vec(),
                origins: origins.to_vec(),
                key_origin,
                bits,
                provider,
            }),

            // Auth0 java-jwt: JWT.require(alg)...build().verify(token)
            ("auth0-verifier", "verify") => {
                if self.rebinds(target) {
                    for jwa_id in jwa_ids {
                        self.emit_java_jwa(
                            method_node,
                            JwaSpec {
                                symbol: "JWTVerifier.verify",
                                jwa_id,
                                function: Some("verify"),
                                confidence: Confidence::Resolved,
                                provider: provider.clone().or_else(|| Some(maven::AUTH0.into())),
                                bits,
                                record_ref: false,
                            },
                        );
                    }
                }
                Some(Value::Unknown)
            }
            ("auth0-verifier", _) => Some(Value::JoseContext {
                kind: "auth0-verifier".into(),
                jwa_ids: jwa_ids.to_vec(),
                origins: origins.to_vec(),
                key_origin,
                bits,
                provider,
            }),

            _ => None,
        }
    }

    fn handle_jjwt_sign_or_encrypt(
        &mut self,
        _n: Node,
        method_node: Node,
        symbol: &str,
        function: &str,
        args: &[Node],
    ) -> (Vec<String>, Vec<usize>) {
        let purl = Some(maven::JJWT.to_string());
        let mut emitted_ids = Vec::new();
        let mut emitted_origins = Vec::new();

        let key_bits = args.iter().find_map(|a| match self.value(*a) {
            Value::Key(_, b) | Value::JoseKey { bits: b, .. } => b,
            _ => None,
        });

        // Explicit JoseAlg or JWA string arguments (e.g. signWith(key, Jwts.SIG.RS256),
        // signWith(SignatureAlgorithm.HS512, secret), encryptWith(key, alg, enc)).
        for arg in args {
            match self.value(*arg) {
                Value::JoseAlg {
                    jwa_id,
                    origin,
                    provider,
                } => {
                    self.consume_refs_in(*arg);
                    if let Some(idx) = origin
                        && !self.core.suppressed_findings.contains(&idx)
                    {
                        add_observed_function(&mut self.core.findings[idx], function);
                    }
                    let conf = if S::is_name(*arg) {
                        Confidence::Resolved
                    } else {
                        Confidence::Direct
                    };
                    if let Some(idx) = self.emit_java_jwa(
                        method_node,
                        JwaSpec {
                            symbol,
                            jwa_id: &jwa_id,
                            function: Some(function),
                            confidence: conf,
                            provider: provider.or_else(|| purl.clone()),
                            bits: key_bits,
                            record_ref: false,
                        },
                    ) {
                        emitted_ids.push(jwa_id);
                        emitted_origins.push(idx);
                    }
                }
                Value::Literal(raw)
                    if lookup_jwa(&raw).is_some() || raw.eq_ignore_ascii_case("none") =>
                {
                    let conf = if S::is_string_literal(*arg) {
                        Confidence::Direct
                    } else {
                        Confidence::Resolved
                    };
                    if let Some(idx) = self.emit_java_jwa(
                        method_node,
                        JwaSpec {
                            symbol,
                            jwa_id: &raw,
                            function: Some(function),
                            confidence: conf,
                            provider: purl.clone(),
                            bits: key_bits,
                            record_ref: false,
                        },
                    ) {
                        emitted_ids.push(raw);
                        emitted_origins.push(idx);
                    }
                }
                Value::Path(ref p) if p.contains('.') => {
                    self.record_pending_jose(
                        *arg,
                        p,
                        "JwtBuilder",
                        if function == "encrypt" {
                            "encryptWith"
                        } else {
                            "signWith"
                        },
                        Some(function),
                        purl.clone(),
                    );
                }
                _ => {}
            }
        }

        // Single-argument JJWT 0.12+ signWith(key): infer algorithm from key provenance.
        if emitted_ids.is_empty()
            && let Some(first) = args.first()
        {
            match self.value(*first) {
                Value::JoseKey {
                    jwa_id,
                    bits: kbits,
                    provider,
                } if !jwa_id.is_empty() => {
                    if let Some(idx) = self.emit_java_jwa(
                        method_node,
                        JwaSpec {
                            symbol,
                            jwa_id: &jwa_id,
                            function: Some(function),
                            confidence: Confidence::Resolved,
                            provider: provider.or(purl),
                            bits: kbits,
                            record_ref: false,
                        },
                    ) {
                        emitted_ids.push(jwa_id);
                        emitted_origins.push(idx);
                    }
                }
                Value::Key(origin, kbits) => {
                    self.operation(method_node, origin, symbol, function, kbits);
                    emitted_origins.push(self.core.findings.len() - 1);
                }
                _ => {}
            }
        }

        (emitted_ids, emitted_origins)
    }

    fn handle_jose4j_header_arg(
        &mut self,
        method_node: Node,
        arg: Node,
        symbol: &str,
        provider: Option<String>,
    ) -> (Vec<String>, Vec<usize>) {
        match self.value(arg) {
            Value::JoseAlg {
                jwa_id,
                origin: _,
                provider: aprov,
            } => {
                self.consume_refs_in(arg);
                let conf = if S::is_name(arg) {
                    Confidence::Resolved
                } else {
                    Confidence::Direct
                };
                let idx = self.emit_java_jwa(
                    method_node,
                    JwaSpec {
                        symbol,
                        jwa_id: &jwa_id,
                        function: None,
                        confidence: conf,
                        provider: aprov.or(provider),
                        bits: None,
                        record_ref: false,
                    },
                );
                (vec![jwa_id], idx.into_iter().collect())
            }
            Value::Literal(raw) => {
                let conf = if S::is_string_literal(arg) {
                    Confidence::Direct
                } else {
                    Confidence::Resolved
                };
                let idx = self.emit_java_jwa(
                    method_node,
                    JwaSpec {
                        symbol,
                        jwa_id: &raw,
                        function: None,
                        confidence: conf,
                        provider,
                        bits: None,
                        record_ref: false,
                    },
                );
                (vec![raw], idx.into_iter().collect())
            }
            Value::Path(ref p) if p.contains('.') => {
                let (cls, meth) = symbol
                    .split_once('.')
                    .unwrap_or(("JsonWebSignature", symbol));
                self.record_pending_jose(arg, p, cls, meth, None, provider);
                (Vec::new(), Vec::new())
            }
            _ => (Vec::new(), Vec::new()),
        }
    }

    fn resolve_jwa_argument(
        &mut self,
        node: Node,
        arg: Node,
        symbol: &str,
        function: Option<&str>,
        provider: Option<String>,
        bits: Option<u32>,
    ) -> Value {
        match self.value(arg) {
            Value::Literal(raw) => {
                let conf = if S::is_string_literal(arg) {
                    Confidence::Direct
                } else {
                    Confidence::Resolved
                };
                let origin = self.emit_java_jwa(
                    node,
                    JwaSpec {
                        symbol,
                        jwa_id: &raw,
                        function,
                        confidence: conf,
                        provider: provider.clone(),
                        bits,
                        record_ref: true,
                    },
                );
                Value::JoseAlg {
                    jwa_id: raw,
                    origin,
                    provider,
                }
            }
            Value::Path(ref p) if p.contains('.') => {
                let (cls, meth) = symbol.split_once('.').unwrap_or((symbol, "parse"));
                self.record_pending_jose(arg, p, cls, meth, function, provider);
                Value::Unknown
            }
            _ => Value::Unknown,
        }
    }

    /// Handle static methods and constructors across JJWT, jose4j, Nimbus JOSE+JWT, and Auth0 java-jwt.
    pub(in crate::lang) fn handle_jose_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        class_path: &str,
    ) -> Option<Value> {
        let (n, constructor, method, args) = (
            call.node,
            call.constructor,
            call.method,
            call.args.as_slice(),
        );
        // The simple class name, as the caller derives it from `class_path`.
        let class = class_path.rsplit('.').next().unwrap_or(class_path);
        let method_node = call.name.unwrap_or(target);

        // ── 1. JJWT ──────────────────────────────────────────────────────────────
        if !constructor {
            if class == "Jwts" && matches!(method, "builder" | "parser" | "parserBuilder") {
                let kind = if method == "builder" {
                    "jjwt-builder"
                } else {
                    "jjwt-parser"
                };
                return Some(Value::JoseContext {
                    kind: kind.into(),
                    jwa_ids: Vec::new(),
                    origins: Vec::new(),
                    key_origin: None,
                    bits: None,
                    provider: Some(maven::JJWT.into()),
                });
            }
            if method == "get"
                && (matches!(class_path, "Jwts.SIG" | "Jwts.KEY" | "Jwts.ENC")
                    || class_path.ends_with(".Jwts.SIG")
                    || class_path.ends_with(".Jwts.KEY")
                    || class_path.ends_with(".Jwts.ENC"))
            {
                return Some(Value::JoseContext {
                    kind: "jjwt-registry".into(),
                    jwa_ids: Vec::new(),
                    origins: Vec::new(),
                    key_origin: None,
                    bits: None,
                    provider: Some(maven::JJWT.into()),
                });
            }
            if class == "SignatureAlgorithm"
                && method == "forName"
                && let Some(arg) = args.first()
            {
                let purl = Some(maven::JJWT.into());
                return Some(self.resolve_jwa_argument(
                    method_node,
                    *arg,
                    "SignatureAlgorithm.forName",
                    None,
                    purl,
                    None,
                ));
            }
            if class == "Keys"
                && matches!(method, "secretKeyFor" | "keyPairFor")
                && self.is_in_package_or_imported(class_path, "io.jsonwebtoken")
                && let Some(arg) = args.first()
                && let Value::JoseAlg {
                    jwa_id,
                    origin,
                    provider,
                } = self.value(*arg)
            {
                self.consume_refs_in(*arg);
                if let Some(idx) = origin
                    && !self.core.suppressed_findings.contains(&idx)
                {
                    add_observed_function(&mut self.core.findings[idx], "keygen");
                }
                let purl = provider.or_else(|| Some(maven::JJWT.into()));
                self.emit_java_jwa(
                    method_node,
                    JwaSpec {
                        symbol: &format!("Keys.{method}"),
                        jwa_id: &jwa_id,
                        function: Some("keygen"),
                        confidence: if S::is_name(*arg) {
                            Confidence::Resolved
                        } else {
                            Confidence::Direct
                        },
                        provider: purl.clone(),
                        bits: None,
                        record_ref: false,
                    },
                );
                return Some(Value::JoseKey {
                    jwa_id,
                    bits: None,
                    provider: purl,
                });
            }
            // Fallback for JJWT `.signWith(...)` / `.encryptWith(...)` / `.verifyWith(...)`
            // called on a JwtBuilder / JwtParserBuilder variable whose origin wasn't `Jwts.builder()`.
            if matches!(method, "signWith" | "encryptWith")
                && (self.is_in_package_or_imported(class_path, "io.jsonwebtoken")
                    || args
                        .iter()
                        .any(|a| matches!(self.value(*a), Value::JoseAlg { .. })))
            {
                let op = if method == "encryptWith" {
                    "encrypt"
                } else {
                    "sign"
                };
                let (new_ids, new_origins) = self.handle_jjwt_sign_or_encrypt(
                    n,
                    method_node,
                    &format!("JwtBuilder.{method}"),
                    op,
                    args,
                );
                if !new_ids.is_empty() || !new_origins.is_empty() {
                    return Some(Value::JoseContext {
                        kind: "jjwt-builder".into(),
                        jwa_ids: new_ids,
                        origins: new_origins,
                        key_origin: None,
                        bits: None,
                        provider: Some(maven::JJWT.into()),
                    });
                }
            }
        }

        // ── 2. jose4j ────────────────────────────────────────────────────────────
        if constructor && matches!(class, "JsonWebSignature" | "JsonWebEncryption") {
            let purl = Some(maven::JOSE4J.into());
            return Some(Value::JoseContext {
                kind: if class == "JsonWebEncryption" {
                    "jose4j-jwe"
                } else {
                    "jose4j-jws"
                }
                .into(),
                jwa_ids: Vec::new(),
                origins: Vec::new(),
                key_origin: None,
                bits: None,
                provider: purl,
            });
        }
        if !constructor
            && matches!(
                method,
                "setAlgorithmHeaderValue" | "setEncryptionMethodHeaderParameter"
            )
            && (self.is_in_package_or_imported(class_path, "org.jose4j")
                || args
                    .first()
                    .is_some_and(|a| matches!(self.value(*a), Value::JoseAlg { .. })))
            && let Some(arg) = args.first()
        {
            let purl = Some(maven::JOSE4J.into());
            let cls = if method == "setEncryptionMethodHeaderParameter" {
                "JsonWebEncryption"
            } else {
                "JsonWebSignature"
            };
            self.handle_jose4j_header_arg(method_node, *arg, &format!("{cls}.{method}"), purl);
            return Some(Value::Unknown);
        }

        // ── 3. Nimbus JOSE+JWT ───────────────────────────────────────────────────
        if !constructor
            && matches!(class, "JWSAlgorithm" | "JWEAlgorithm" | "EncryptionMethod")
            && method == "parse"
            && let Some(arg) = args.first()
        {
            return Some(self.resolve_jwa_argument(
                method_node,
                *arg,
                &format!("{class}.parse"),
                None,
                Some(maven::NIMBUS.into()),
                None,
            ));
        }
        if constructor && matches!(class, "JWSAlgorithm" | "JWEAlgorithm" | "EncryptionMethod") {
            let arg = args.first()?;
            return Some(self.resolve_jwa_argument(
                target,
                *arg,
                class,
                None,
                Some(maven::NIMBUS.into()),
                None,
            ));
        }
        if constructor
            && (class == "JWSHeader"
                || class_path.ends_with("JWSHeader.Builder")
                || class == "JWEHeader"
                || class_path.ends_with("JWEHeader.Builder"))
        {
            let is_jwe = class == "JWEHeader" || class_path.ends_with("JWEHeader.Builder");
            let is_builder = class_path.ends_with(".Builder");
            let purl = Some(maven::NIMBUS.into());
            let mut jwa_ids = Vec::new();
            let mut origins = Vec::new();
            for arg in args.iter().take(if is_jwe { 2 } else { 1 }) {
                match self.value(*arg) {
                    Value::JoseAlg {
                        jwa_id,
                        origin,
                        provider,
                    } => {
                        if S::is_name(*arg) {
                            // Local variable from an earlier line: emit on `new JWSHeader(alg)` too.
                            let idx = self.emit_java_jwa(
                                target,
                                JwaSpec {
                                    symbol: class,
                                    jwa_id: &jwa_id,
                                    function: None,
                                    confidence: Confidence::Resolved,
                                    provider: provider.or_else(|| purl.clone()),
                                    bits: None,
                                    record_ref: false,
                                },
                            );
                            if let Some(i) = idx {
                                origins.push(i);
                            }
                            if let Some(orig) = origin {
                                origins.push(orig);
                            }
                        } else if let Some(orig) = origin {
                            origins.push(orig);
                        }
                        jwa_ids.push(jwa_id);
                    }
                    Value::Literal(raw) => {
                        let conf = if S::is_string_literal(*arg) {
                            Confidence::Direct
                        } else {
                            Confidence::Resolved
                        };
                        if let Some(idx) = self.emit_java_jwa(
                            target,
                            JwaSpec {
                                symbol: class,
                                jwa_id: &raw,
                                function: None,
                                confidence: conf,
                                provider: purl.clone(),
                                bits: None,
                                record_ref: false,
                            },
                        ) {
                            origins.push(idx);
                            jwa_ids.push(raw);
                        }
                    }
                    Value::Path(ref p) if p.contains('.') => {
                        self.record_pending_jose(*arg, p, class, "new", None, purl.clone());
                    }
                    _ => {}
                }
            }
            let kind = match (is_jwe, is_builder) {
                (false, false) => "nimbus-jws-header",
                (false, true) => "nimbus-jws-header-builder",
                (true, false) => "nimbus-jwe-header",
                (true, true) => "nimbus-jwe-header-builder",
            };
            return Some(Value::JoseContext {
                kind: kind.into(),
                jwa_ids,
                origins,
                key_origin: None,
                bits: None,
                provider: purl,
            });
        }
        if constructor
            && matches!(
                class,
                "JWSObject" | "SignedJWT" | "JWEObject" | "EncryptedJWT"
            )
        {
            let is_jwe = matches!(class, "JWEObject" | "EncryptedJWT");
            let purl = Some(maven::NIMBUS.into());
            let (jwa_ids, origins) = args
                .first()
                .map(|a| match self.value(*a) {
                    Value::JoseContext {
                        jwa_ids, origins, ..
                    } => (jwa_ids, origins),
                    _ => (Vec::new(), Vec::new()),
                })
                .unwrap_or_default();
            return Some(Value::JoseContext {
                kind: if is_jwe { "nimbus-jwe" } else { "nimbus-jws" }.into(),
                jwa_ids,
                origins,
                key_origin: None,
                bits: None,
                provider: purl,
            });
        }
        if constructor {
            let nimbus_signer = match class {
                "RSASSASigner" => Some(("RSA", "sign", false)),
                "RSASSAVerifier" => Some(("RSA", "verify", false)),
                "ECDSASigner" => Some(("ECDSA", "sign", true)),
                "ECDSAVerifier" => Some(("ECDSA", "verify", false)),
                "MACSigner" => Some(("HMAC", "sign", false)),
                "MACVerifier" => Some(("HMAC", "verify", false)),
                "Ed25519Signer" => Some(("Ed25519", "sign", false)),
                "Ed25519Verifier" => Some(("Ed25519", "verify", false)),
                _ => None,
            };
            if let Some((family, function, needs_import_guard)) = nimbus_signer {
                let imported = self.is_in_package_or_imported(class_path, "com.nimbusds.jose");
                if !needs_import_guard || imported {
                    if class == "ECDSASigner" {
                        // Replace pass-1 BC constructor capture for Nimbus ECDSASigner.
                        self.replace(target);
                    }
                    let bits = args.first().and_then(|a| match self.value(*a) {
                        Value::Key(_, b) | Value::JoseKey { bits: b, .. } => b,
                        _ => None,
                    });
                    return Some(self.emit_nimbus_signer(
                        target,
                        class,
                        family,
                        function,
                        bits,
                        Some(maven::NIMBUS.into()),
                    ));
                }
            }
        }

        if constructor
            && self.is_in_package_or_imported(class_path, "com.nimbusds.jose")
            && let Some(value) = self.nimbus_crypto_constructor(target, class, args)
        {
            return Some(value);
        }

        // ── 4. Auth0 java-jwt ────────────────────────────────────────────────────
        // Kotlin reads `Algorithm.RSA256(…)`, upper case, as a constructor.
        let (factory_class, factory) = if constructor {
            class_path.rsplit_once('.').unwrap_or_default()
        } else {
            (class_path, method)
        };
        if factory_class.rsplit('.').next() == Some("Algorithm")
            && let Some(jwa_id) = auth0_factory_jwa(factory)
            && self.is_in_package_or_imported(factory_class, "com.auth0.jwt")
        {
            let purl = Some(maven::AUTH0.into());
            let bits = args.iter().find_map(|a| match self.value(*a) {
                Value::Key(_, b) | Value::JoseKey { bits: b, .. } => b,
                _ => None,
            });
            let origin = self.emit_java_jwa(
                method_node,
                JwaSpec {
                    symbol: &format!("Algorithm.{factory}"),
                    jwa_id,
                    function: None,
                    confidence: Confidence::Direct,
                    provider: purl.clone(),
                    bits,
                    record_ref: true,
                },
            );
            return Some(Value::JoseAlg {
                jwa_id: jwa_id.into(),
                origin,
                provider: purl,
            });
        }
        if !constructor
            && class == "JWT"
            && self.is_in_package_or_imported(class_path, "com.auth0.jwt")
        {
            let purl = Some(maven::AUTH0.into());
            if method == "create" {
                return Some(Value::JoseContext {
                    kind: "auth0-builder".into(),
                    jwa_ids: Vec::new(),
                    origins: Vec::new(),
                    key_origin: None,
                    bits: None,
                    provider: purl,
                });
            }
            if method == "require"
                && let Some(arg) = args.first()
            {
                let mut jwa_ids = Vec::new();
                let mut origins = Vec::new();
                match self.value(*arg) {
                    Value::JoseAlg {
                        jwa_id,
                        origin,
                        provider,
                    } => {
                        self.consume_refs_in(*arg);
                        if let Some(idx) = origin
                            && !self.core.suppressed_findings.contains(&idx)
                        {
                            add_observed_function(&mut self.core.findings[idx], "verify");
                        }
                        let conf = if S::is_name(*arg) {
                            Confidence::Resolved
                        } else {
                            Confidence::Direct
                        };
                        if let Some(idx) = self.emit_java_jwa(
                            method_node,
                            JwaSpec {
                                symbol: "JWT.require",
                                jwa_id: &jwa_id,
                                function: Some("verify"),
                                confidence: conf,
                                provider: provider.or_else(|| purl.clone()),
                                bits: None,
                                record_ref: false,
                            },
                        ) {
                            jwa_ids.push(jwa_id);
                            origins.push(idx);
                        }
                    }
                    Value::Literal(raw) => {
                        let conf = if S::is_string_literal(*arg) {
                            Confidence::Direct
                        } else {
                            Confidence::Resolved
                        };
                        if let Some(idx) = self.emit_java_jwa(
                            method_node,
                            JwaSpec {
                                symbol: "JWT.require",
                                jwa_id: &raw,
                                function: Some("verify"),
                                confidence: conf,
                                provider: purl.clone(),
                                bits: None,
                                record_ref: false,
                            },
                        ) {
                            jwa_ids.push(raw);
                            origins.push(idx);
                        }
                    }
                    _ => {}
                }
                return Some(Value::JoseContext {
                    kind: "auth0-verifier".into(),
                    jwa_ids,
                    origins,
                    key_origin: None,
                    bits: None,
                    provider: purl,
                });
            }
        }

        None
    }
}

/// The algorithm, primitive and curve of a Nimbus `Curve` constant.
fn nimbus_curve(name: &str) -> Option<(&'static str, &'static str, Option<&'static str>)> {
    Some(match name {
        "P_256" => ("EC", "pke", Some("nist/P-256")),
        "P_384" => ("EC", "pke", Some("nist/P-384")),
        "P_521" => ("EC", "pke", Some("nist/P-521")),
        "SECP256K1" => ("EC", "pke", Some("secg/secp256k1")),
        "Ed25519" => ("Ed25519", "signature", None),
        "Ed448" => ("Ed448", "signature", None),
        "X25519" => ("X25519", "key-agree", None),
        "X448" => ("X448", "key-agree", None),
        _ => return None,
    })
}

impl<S: JvmSyntax> JvmAnalysis<'_, S> {
    /// Nimbus encrypters, decrypters and JWK generators: `RSAEncrypter`/`RSADecrypter` (RSA),
    /// `ECDHEncrypter`/`ECDHDecrypter` (ECDH), `RSAKeyGenerator(bits)`, `ECKeyGenerator(curve)`
    /// and `OctetKeyPairGenerator(curve)` (a key of that algorithm). A curve constant in the
    /// arguments is replaced by the key. `None` for any other class.
    fn nimbus_crypto_constructor(
        &mut self,
        target: Node,
        class: &str,
        args: &[Node],
    ) -> Option<Value> {
        let provider = Some(maven::NIMBUS.to_string());
        let first = args.first().map(|a| self.value(*a));
        let (algorithm, primitive, function) = match class {
            "RSAEncrypter" => ("RSA", "pke", "encrypt"),
            "RSADecrypter" => ("RSA", "pke", "decrypt"),
            "ECDHEncrypter" | "ECDHDecrypter" => ("ECDH", "key-agree", "keygen"),
            "RSAKeyGenerator" | "ECKeyGenerator" | "OctetKeyPairGenerator" => {
                let (algorithm, primitive, curve, size) = match (class, &first) {
                    ("RSAKeyGenerator", Some(Value::Integer(bits))) => {
                        ("RSA", "pke", None, Some(*bits))
                    }
                    ("ECKeyGenerator", Some(Value::Curve(c))) if c.contains('/') => {
                        ("EC", "pke", Some(c.clone()), None)
                    }
                    ("OctetKeyPairGenerator", Some(Value::Curve(c))) => match c.as_str() {
                        "Ed25519" => ("Ed25519", "signature", None, None),
                        "Ed448" => ("Ed448", "signature", None, None),
                        "X25519" => ("X25519", "key-agree", None, None),
                        "X448" => ("X448", "key-agree", None, None),
                        _ => return None,
                    },
                    _ => return None,
                };
                for arg in args {
                    self.consume_refs_in(*arg);
                }
                return Some(self.key(
                    target,
                    KeySpec {
                        symbol: class,
                        kind: "key",
                        function: Some("keygen"),
                        size,
                        algorithm,
                        primitive,
                        curve,
                        provider,
                    },
                ));
            }
            _ => return None,
        };
        let bits = first.and_then(|v| match v {
            Value::Key(_, b) | Value::JoseKey { bits: b, .. } => b,
            _ => None,
        });
        let finding = self.algorithm_finding(
            target,
            AlgorithmSpec::new(class, algorithm, primitive).provider(provider),
        );
        finding.observe(function);
        if let Some(bits) = bits {
            finding.apply_key_size(bits);
        }
        Some(Value::Unknown)
    }
}
