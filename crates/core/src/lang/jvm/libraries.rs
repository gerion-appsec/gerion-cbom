// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Handlers for the JVM crypto libraries beside the JCA: Bouncy Castle (constructors, FIPS
//! descriptors, static helpers, Argon2), liboqs-java, Apache Shiro, Spring Security Crypto
//! (with Password4j and jBCrypt), `WebAuthn4J` and XML-DSig/`OpenSAML` constants.
//!
//! `jca::java_call` and `jca::java_field_access` call them in a fixed order after the JOSE
//! handlers (`jose`); each returns `None` when the call or constant is not its library's, so
//! the next handler runs.

use super::names::normalize_jca_curve;
use super::names::{normalize_liboqs_name, parse_jca_string};
use super::project::PendingFactory;
use super::{CallSite, JvmAnalysis, JvmSyntax};
use crate::catalog::lookup_algorithm;
use crate::ecosystem::maven;
use crate::finding::Confidence;
use crate::lang::semantic::{AlgorithmSpec, CoreAccess, Emission, InstanceKind, KeySpec, Value};
use tree_sitter::Node;

/// The Bouncy Castle ML-KEM and ML-DSA parameter set named `name` on the class `path`, if it is
/// one. The Java and Kotlin frontends read it on a field access.
pub(in crate::lang) fn parameter_set(path: &str, name: &str) -> Option<Value> {
    let known_set = match path {
        "org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters" => {
            matches!(name, "ml_kem_512" | "ml_kem_768" | "ml_kem_1024")
        }
        "org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters" => matches!(
            name,
            "ml_dsa_44"
                | "ml_dsa_65"
                | "ml_dsa_87"
                | "ml_dsa_44_with_sha512"
                | "ml_dsa_65_with_sha512"
                | "ml_dsa_87_with_sha512"
        ),
        _ => false,
    };
    known_set.then(|| Value::ParameterSet(name.replace('_', "-").to_uppercase()))
}

fn shiro_hash_class_algo(class: &str) -> Option<&'static str> {
    match class {
        "Md2Hash" => Some("MD2"),
        "Md5Hash" => Some("MD5"),
        "Sha1Hash" => Some("SHA-1"),
        "Sha256Hash" => Some("SHA-256"),
        "Sha384Hash" => Some("SHA-384"),
        "Sha512Hash" => Some("SHA-512"),
        _ => None,
    }
}

fn xml_dsig_constant_algo(class: &str, field: &str) -> Option<&'static str> {
    match (class, field) {
        ("SignatureMethod", "RSA_SHA1") | ("SignatureConstants", "ALGO_ID_SIGNATURE_RSA_SHA1") => {
            Some("SHA1withRSA")
        }
        ("SignatureMethod", "RSA_SHA256")
        | ("SignatureConstants", "ALGO_ID_SIGNATURE_RSA_SHA256") => Some("SHA256withRSA"),
        ("SignatureMethod", "RSA_SHA384")
        | ("SignatureConstants", "ALGO_ID_SIGNATURE_RSA_SHA384") => Some("SHA384withRSA"),
        ("SignatureMethod", "RSA_SHA512")
        | ("SignatureConstants", "ALGO_ID_SIGNATURE_RSA_SHA512") => Some("SHA512withRSA"),
        ("SignatureMethod", "ECDSA_SHA256")
        | ("SignatureConstants", "ALGO_ID_SIGNATURE_ECDSA_SHA256") => Some("SHA256withECDSA"),
        ("SignatureMethod", "ECDSA_SHA384")
        | ("SignatureConstants", "ALGO_ID_SIGNATURE_ECDSA_SHA384") => Some("SHA384withECDSA"),
        ("SignatureMethod", "ECDSA_SHA512")
        | ("SignatureConstants", "ALGO_ID_SIGNATURE_ECDSA_SHA512") => Some("SHA512withECDSA"),
        ("SignatureMethod", "HMAC_SHA1") | ("SignatureConstants", "ALGO_ID_MAC_HMAC_SHA1") => {
            Some("HmacSHA1")
        }
        ("SignatureMethod", "HMAC_SHA256") | ("SignatureConstants", "ALGO_ID_MAC_HMAC_SHA256") => {
            Some("HmacSHA256")
        }
        ("SignatureMethod", "HMAC_SHA384") | ("SignatureConstants", "ALGO_ID_MAC_HMAC_SHA384") => {
            Some("HmacSHA384")
        }
        ("SignatureMethod", "HMAC_SHA512") | ("SignatureConstants", "ALGO_ID_MAC_HMAC_SHA512") => {
            Some("HmacSHA512")
        }
        ("DigestMethod", "SHA1") | ("SignatureConstants", "ALGO_ID_DIGEST_SHA1") => Some("SHA-1"),
        ("DigestMethod", "SHA256") | ("SignatureConstants", "ALGO_ID_DIGEST_SHA256") => {
            Some("SHA-256")
        }
        ("DigestMethod", "SHA384") | ("SignatureConstants", "ALGO_ID_DIGEST_SHA384") => {
            Some("SHA-384")
        }
        ("DigestMethod", "SHA512") | ("SignatureConstants", "ALGO_ID_DIGEST_SHA512") => {
            Some("SHA-512")
        }
        _ => None,
    }
}

/// What a Tink key template creates: its algorithms (JCA strings with their key size), the
/// curve of an ECDSA key, the keyset's material kind and its key size.
struct TinkTemplate {
    algorithms: &'static [(&'static str, Option<u32>)],
    curve: Option<&'static str>,
    kind: &'static str,
    bits: Option<u32>,
}

/// The Tink key template of a `KeyTemplates.get` name (Tink 1.x registry names).
fn tink_template(name: &str) -> Option<TinkTemplate> {
    let secret = |algorithms, bits| TinkTemplate {
        algorithms,
        curve: None,
        kind: "secret-key",
        bits: Some(bits),
    };
    let pair = |algorithms, curve, bits| TinkTemplate {
        algorithms,
        curve,
        kind: "key",
        bits,
    };
    Some(match name {
        "AES128_GCM" | "AES128_GCM_RAW" => secret(&[("AES/GCM/NoPadding", Some(128))], 128),
        "AES256_GCM" | "AES256_GCM_RAW" => secret(&[("AES/GCM/NoPadding", Some(256))], 256),
        "AES128_EAX" | "AES128_EAX_RAW" => secret(&[("AES/EAX/NoPadding", Some(128))], 128),
        "AES256_EAX" | "AES256_EAX_RAW" => secret(&[("AES/EAX/NoPadding", Some(256))], 256),
        "AES128_CTR_HMAC_SHA256" | "AES128_CTR_HMAC_SHA256_RAW" => secret(
            &[("AES/CTR/NoPadding", Some(128)), ("HmacSHA256", None)],
            128,
        ),
        "AES256_CTR_HMAC_SHA256" | "AES256_CTR_HMAC_SHA256_RAW" => secret(
            &[("AES/CTR/NoPadding", Some(256)), ("HmacSHA256", None)],
            256,
        ),
        "CHACHA20_POLY1305" | "CHACHA20_POLY1305_RAW" => {
            secret(&[("ChaCha20-Poly1305", None)], 256)
        }
        "AES256_SIV" | "AES256_SIV_RAW" => secret(&[("AES/SIV/NoPadding", Some(256))], 512),
        "HMAC_SHA256_128BITTAG" | "HMAC_SHA256_256BITTAG" => secret(&[("HmacSHA256", None)], 256),
        "HMAC_SHA512_256BITTAG" | "HMAC_SHA512_512BITTAG" => secret(&[("HmacSHA512", None)], 512),
        "AES128_GCM_HKDF_4KB" | "AES128_GCM_HKDF_1MB" => {
            secret(&[("AES/GCM/NoPadding", Some(128)), ("HKDF", None)], 128)
        }
        "AES256_GCM_HKDF_4KB" | "AES256_GCM_HKDF_1MB" => {
            secret(&[("AES/GCM/NoPadding", Some(256)), ("HKDF", None)], 256)
        }
        "ECDSA_P256" | "ECDSA_P256_RAW" => {
            pair(&[("SHA256withECDSA", None)], Some("secp256r1"), None)
        }
        "ECDSA_P384_SHA384" => pair(&[("SHA384withECDSA", None)], Some("secp384r1"), None),
        "ECDSA_P521" => pair(&[("SHA512withECDSA", None)], Some("secp521r1"), None),
        "ED25519" | "ED25519_RAW" => pair(&[("Ed25519", None)], None, None),
        "RSA_SSA_PKCS1_3072_SHA256_F4" => pair(&[("SHA256withRSA", Some(3072))], None, Some(3072)),
        "RSA_SSA_PSS_3072_SHA256_SHA256_32_F4" => {
            pair(&[("RSASSA-PSS", Some(3072))], None, Some(3072))
        }
        _ => return None,
    })
}

/// The `KeyTemplates` name of a Tink key manager's template method
/// (`AesGcmKeyManager.aes256GcmTemplate()`).
fn tink_template_method(method: &str) -> Option<&'static str> {
    Some(match method {
        "aes128GcmTemplate" => "AES128_GCM",
        "aes256GcmTemplate" => "AES256_GCM",
        "rawAes128GcmTemplate" => "AES128_GCM_RAW",
        "rawAes256GcmTemplate" => "AES256_GCM_RAW",
        "aes128EaxTemplate" => "AES128_EAX",
        "aes256EaxTemplate" => "AES256_EAX",
        "aes128CtrHmacSha256Template" => "AES128_CTR_HMAC_SHA256",
        "aes256CtrHmacSha256Template" => "AES256_CTR_HMAC_SHA256",
        "chaCha20Poly1305Template" => "CHACHA20_POLY1305",
        "aes256SivTemplate" => "AES256_SIV",
        "hmacSha256HalfDigestTemplate" => "HMAC_SHA256_128BITTAG",
        "hmacSha256Template" => "HMAC_SHA256_256BITTAG",
        "hmacSha512HalfDigestTemplate" => "HMAC_SHA512_256BITTAG",
        "hmacSha512Template" => "HMAC_SHA512_512BITTAG",
        "aes128GcmHkdf4KBTemplate" => "AES128_GCM_HKDF_4KB",
        "aes256GcmHkdf4KBTemplate" => "AES256_GCM_HKDF_4KB",
        "aes128GcmHkdf1MBTemplate" => "AES128_GCM_HKDF_1MB",
        "aes256GcmHkdf1MBTemplate" => "AES256_GCM_HKDF_1MB",
        "ecdsaP256Template" => "ECDSA_P256",
        "rawEcdsaP256Template" => "ECDSA_P256_RAW",
        "ed25519Template" => "ED25519",
        "rawEd25519Template" => "ED25519_RAW",
        _ => return None,
    })
}

/// The package of kotpass's ports of Bouncy Castle engines.
const KOTPASS_ENGINES: &str = "app.keemobile.kotpass.cryptography.engines";

/// The kotpass classes that port the Bouncy Castle class of the same name. The Bouncy Castle
/// constructor table reads the first four; `Argon2Engine` has rules of its own.
const KOTPASS_PORTS: [&str; 5] = [
    "ChaCha7539Engine",
    "Salsa20Engine",
    "TwofishEngine",
    "Blake2bDigest",
    "Argon2Engine",
];

/// How a kotpass Argon2 constructor takes its parameters.
struct KotpassArgon2 {
    /// The symbol of the finding.
    symbol: &'static str,
    /// The constructor's parameter names, in order.
    params: &'static [&'static str],
    /// The variant when the argument is left out (the parameter's default), if it has one.
    default_variant: Option<&'static str>,
    /// Whether `memory` is in bytes (the format's unit) rather than KiB.
    memory_in_bytes: bool,
}

/// kotpass's internal `Argon2Engine(variant = Variant.Argon2d, version, salt, secret,
/// additional, iterations, parallelism, memory)`, with memory in KiB.
const KOTPASS_ENGINE_ARGON2: KotpassArgon2 = KotpassArgon2 {
    symbol: "Argon2Engine",
    params: &[
        "variant",
        "version",
        "salt",
        "secret",
        "additional",
        "iterations",
        "parallelism",
        "memory",
    ],
    default_variant: Some("Argon2d"),
    memory_in_bytes: false,
};

/// kotpass's public `KdfParameters.Argon2(variant, salt, parallelism, memory, iterations,
/// version, secretKey, associatedData)`, with memory in bytes and no defaults.
const KOTPASS_KDF_ARGON2: KotpassArgon2 = KotpassArgon2 {
    symbol: "KdfParameters.Argon2",
    params: &[
        "variant",
        "salt",
        "parallelism",
        "memory",
        "iterations",
        "version",
        "secretKey",
        "associatedData",
    ],
    default_variant: None,
    memory_in_bytes: true,
};

/// The Argon2 variant that a kotpass `Variant` entry path names (`….Variant.Argon2id`).
fn kotpass_variant(path: &str) -> Option<&'static str> {
    let (owner, entry) = path.rsplit_once('.')?;
    if owner != "Variant" && !owner.ends_with(".Variant") {
        return None;
    }
    match entry {
        "Argon2d" => Some("Argon2d"),
        "Argon2i" => Some("Argon2i"),
        "Argon2id" => Some("Argon2id"),
        _ => None,
    }
}

fn format_argon2_name(
    variant: &str,
    memory: Option<u32>,
    iterations: Option<u32>,
    parallelism: Option<u32>,
) -> String {
    match (memory, iterations, parallelism) {
        (Some(m), Some(i), Some(p)) => format!("{variant}-{m}-{i}-{p}"),
        _ => variant.to_string(),
    }
}

pub(super) fn shiro_mode_and_primitive(mode: &str) -> (&'static str, &'static str, &'static str) {
    match mode.to_ascii_uppercase().as_str() {
        "GCM" => ("GCM", "ae", "gcm"),
        "CCM" => ("CCM", "ae", "ccm"),
        "EAX" => ("EAX", "ae", "other"),
        "OCB" => ("OCB", "ae", "other"),
        "CBC" => ("CBC", "block-cipher", "cbc"),
        "CTR" => ("CTR", "block-cipher", "ctr"),
        "CFB" => ("CFB", "block-cipher", "cfb"),
        "OFB" => ("OFB", "block-cipher", "ofb"),
        "ECB" => ("ECB", "block-cipher", "ecb"),
        _ => ("", "block-cipher", "other"),
    }
}

pub(super) fn shiro_padding(raw: &str) -> &'static str {
    match raw.to_ascii_uppercase().as_str() {
        "NONE" | "NOPADDING" => "raw",
        "PKCS5" | "PKCS5PADDING" => "pkcs5",
        "PKCS7" | "PKCS7PADDING" => "pkcs7",
        _ => "other",
    }
}

impl<S: JvmSyntax> JvmAnalysis<'_, S> {
    /// Emits the algorithms of the Tink template `template` at `n`; returns the first one's
    /// index.
    fn tink_algorithms(&mut self, n: Node, symbol: &str, template: &TinkTemplate) -> Option<usize> {
        let mut first = None;
        for (transformation, bits) in template.algorithms {
            let Some((name, mut props)) = parse_jca_string(transformation) else {
                continue;
            };
            if let (Some(curve), Some(a)) = (template.curve, props.algorithm_properties.as_mut()) {
                a.elliptic_curve = normalize_jca_curve(curve).map(str::to_string);
            }
            let finding = self.emit(
                n,
                Emission {
                    symbol,
                    name,
                    props,
                    parent: None,
                    provider: Some(maven::TINK.into()),
                },
            );
            if let Some(bits) = bits {
                finding.apply_key_size(*bits);
            }
            first.get_or_insert(self.core.findings.len() - 1);
        }
        first
    }

    /// Tink: a key template (`KeyTemplates.get("AES256_GCM")`, a key manager's template
    /// method) is its algorithms; `KeysetHandle.generateNew(template)` creates a keyset of
    /// them, reported as the algorithms and the keyset's key at the call. Registrations name
    /// no algorithm. `None` when the call is none of these.
    pub(super) fn handle_tink_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        class_path: &str,
        class: &str,
    ) -> Option<Value> {
        if call.constructor || !self.is_class_of(class_path, "com.google.crypto.tink") {
            return None;
        }
        let at = call.name.unwrap_or(target);
        let (template, node) = match (class, call.method) {
            ("KeyTemplates", "get") => {
                let arg = *call.args.first()?;
                let Value::Literal(name) = self.value(arg) else {
                    return Some(Value::Unknown);
                };
                (name, arg)
            }
            (_, method) if class.ends_with("KeyManager") => {
                (tink_template_method(method)?.to_string(), at)
            }
            ("KeysetHandle", "generateNew") => {
                let Some(Value::Instance(InstanceKind::TinkTemplate, name, _)) =
                    call.args.first().map(|a| self.value(*a))
                else {
                    return Some(Value::Unknown);
                };
                let template = tink_template(&name)?;
                let first = self.tink_algorithms(at, "KeysetHandle.generateNew", &template)?;
                let finding = &mut self.core.findings[first];
                finding.observe("keygen");
                let algorithm = finding.name.clone();
                let mut props = crate::model::CryptoProperties::from_material(template.kind);
                if let Some(material) = props.related_crypto_material_properties.as_mut() {
                    material.size = template.bits;
                }
                self.emit(
                    at,
                    Emission {
                        symbol: "KeysetHandle.generateNew",
                        name: template.kind.into(),
                        props,
                        parent: Some(algorithm),
                        provider: Some(maven::TINK.into()),
                    },
                );
                return Some(Value::Unknown);
            }
            _ => return None,
        };
        let Some(spec) = tink_template(&template) else {
            return Some(Value::Unknown);
        };
        let symbol = format!("{class}.{}", call.method);
        self.tink_algorithms(node, &symbol, &spec);
        Some(Value::Instance(
            InstanceKind::TinkTemplate,
            template,
            Some(maven::TINK.into()),
        ))
    }

    /// A constant of a library beside the JCA (`Owner.NAME`): Shiro hash names, Bouncy Castle
    /// Argon2 and FIPS descriptors, `WebAuthn4J` COSE identifiers, XML-DSig and `OpenSAML`
    /// algorithm URIs, Spring `SecretKeyFactoryAlgorithm`. `None` when it is none of these.
    pub(super) fn library_constant(
        &mut self,
        n: Node,
        path: &str,
        short_class: &str,
        name: &str,
    ) -> Option<Value> {
        if let Some(value) = self.android_constant(n, path, short_class, name) {
            return Some(value);
        }
        if let Some(value) = self.okhttp_constant(n, path, short_class, name) {
            return Some(value);
        }
        // Shiro hash class constants: Sha256Hash.ALGORITHM_NAME -> "SHA-256"
        if name == "ALGORITHM_NAME"
            && let Some(algo) = shiro_hash_class_algo(short_class)
        {
            return Some(Value::Literal(algo.into()));
        }

        // Bouncy Castle Argon2Parameters constants
        if short_class == "Argon2Parameters" {
            match name {
                "ARGON2_id" => return Some(Value::Literal("Argon2id".into())),
                "ARGON2_i" => return Some(Value::Literal("Argon2i".into())),
                "ARGON2_d" => return Some(Value::Literal("Argon2d".into())),
                _ => {}
            }
        }

        // Bouncy Castle FIPS static algorithm descriptors
        if self.is_in_package_or_imported(path, "org.bouncycastle") {
            match (short_class, name) {
                ("FipsAES", "KW") => {
                    return Some(
                        self.algorithm(
                            n,
                            AlgorithmSpec::new("FipsAES.KW", "AES-KeyWrap", "key-wrap")
                                .provider(Some(maven::BC.into())),
                        ),
                    );
                }
                ("FipsEC", "DH") => {
                    return Some(
                        self.algorithm(
                            n,
                            AlgorithmSpec::new("FipsEC.DH", "ECDH", "key-agree")
                                .provider(Some(maven::BC.into())),
                        ),
                    );
                }
                ("FipsKDF", "CONCATENATION") => return Some(Value::Algorithm("ConcatKDF".into())),
                ("AgreementKDFPRF", "SHA256") => return Some(Value::Algorithm("SHA-256".into())),
                ("AgreementKDFPRF", "SHA384") => return Some(Value::Algorithm("SHA-384".into())),
                ("AgreementKDFPRF", "SHA512") => return Some(Value::Algorithm("SHA-512".into())),
                _ => {}
            }
        }

        // WebAuthn4J COSEAlgorithmIdentifier constants (RFC 8152)
        if short_class == "COSEAlgorithmIdentifier"
            && self.is_in_package_or_imported(path, "com.webauthn4j")
            && !self.is_non_usage_constant_site(n)
        {
            let lookup_key = if name == "RS1" { "SHA1WITHRSA" } else { name };
            if let Some((canonical, entry)) = lookup_algorithm(&lookup_key.to_ascii_uppercase()) {
                self.emit(
                    n,
                    Emission {
                        symbol: &format!("COSEAlgorithmIdentifier.{name}"),
                        name: canonical.clone(),
                        props: entry.into_properties(),
                        parent: None,
                        provider: Some(maven::WEBAUTHN4J.into()),
                    },
                );
                return Some(Value::Algorithm(canonical));
            }
        }

        // JDK XML Digital Signature (javax.xml.crypto.dsig) & OpenSAML SignatureConstants
        if let Some(jca_algo) = xml_dsig_constant_algo(short_class, name) {
            let is_xml_dsig = matches!(short_class, "SignatureMethod" | "DigestMethod")
                && self.is_in_package_or_imported(path, "javax.xml.crypto");
            let is_opensaml = short_class == "SignatureConstants"
                && self.is_in_package_or_imported(path, "org.opensaml");
            if (is_xml_dsig || is_opensaml)
                && let Some((canonical, props)) = parse_jca_string(jca_algo)
            {
                let purl = if is_opensaml {
                    Some(maven::OPENSAML.into())
                } else {
                    Some(maven::XML_DSIG.into())
                };
                self.emit(
                    n,
                    Emission {
                        symbol: &format!("{short_class}.{name}"),
                        name: canonical.clone(),
                        props,
                        parent: None,
                        provider: purl,
                    },
                );
                return Some(Value::Algorithm(canonical));
            }
        }

        // Spring Security SecretKeyFactoryAlgorithm enum constants (resolve value; emit at usage)
        if short_class == "SecretKeyFactoryAlgorithm" && name.starts_with("PBKDF2WithHmac") {
            return Some(Value::Literal(name.into()));
        }
        None
    }

    /// A call on a Bouncy Castle `Argon2Parameters.Builder`: the `with…` setters update the
    /// builder value and `build` emits the Argon2 asset.
    pub(super) fn bc_argon2_builder(
        &mut self,
        call: &CallSite<'_>,
        variant: String,
        params: (Option<u32>, Option<u32>, Option<u32>),
    ) -> Value {
        let (n, method, args) = (call.node, call.method, call.args.as_slice());
        let (mut memory, mut iterations, mut parallelism) = params;
        match method {
            "withMemoryAsKB" => {
                if let Some(Value::Integer(m)) = args.first().map(|a| self.value(*a)) {
                    memory = Some(m);
                }
            }
            "withMemoryPowOfTwo" => {
                if let Some(Value::Integer(p)) = args.first().map(|a| self.value(*a))
                    && p < 31
                {
                    memory = Some(1u32 << p);
                }
            }
            "withIterations" => {
                if let Some(Value::Integer(i)) = args.first().map(|a| self.value(*a)) {
                    iterations = Some(i);
                }
            }
            "withParallelism" => {
                if let Some(Value::Integer(p)) = args.first().map(|a| self.value(*a)) {
                    parallelism = Some(p);
                }
            }
            "build" => {
                return self.emit_argon2(
                    n,
                    "Argon2Parameters.Builder.build",
                    &variant,
                    (memory, iterations, parallelism),
                    Some(maven::BC.into()),
                    Confidence::Direct,
                );
            }
            _ => {}
        }
        Value::Argon2Builder {
            variant,
            memory,
            iterations,
            parallelism,
        }
    }

    /// A call on a Bouncy Castle algorithm value: the ML-KEM and ML-DSA parameter sets, the
    /// `ConcatKDF` PRF and the Argon2 generator `init`. `None` when it is none of these.
    pub(super) fn bc_algorithm_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        base: &str,
        parameter: Option<&str>,
    ) -> Option<Value> {
        let (method, args) = (call.method, call.args.as_slice());
        if matches!(method, "init" | "generateEncapsulated")
            && let Some(p) = parameter
            && ((base == "ML-KEM" && p.starts_with("ML-KEM-"))
                || (matches!(base, "ML-DSA" | "HashML-DSA") && p.starts_with("ML-DSA-")))
        {
            return Some(
                self.algorithm(
                    target,
                    AlgorithmSpec::new(
                        method,
                        p,
                        if base == "ML-KEM" { "kem" } else { "signature" },
                    )
                    .provider(Some(maven::BC.to_string())),
                ),
            );
        }
        if base == "ConcatKDF"
            && method == "withPRF"
            && let Some(hash) = self.argument_algorithm(args)
        {
            return Some(
                self.algorithm(
                    target,
                    AlgorithmSpec::new(
                        "FipsKDF.CONCATENATION.withPRF",
                        &format!("ConcatKDF-{hash}"),
                        "kdf",
                    )
                    .provider(Some(maven::BC.into())),
                ),
            );
        }
        if base == "Argon2id"
            && method == "init"
            && let Some(spec) = self.argument_algorithm(args)
            && spec.starts_with("Argon2")
        {
            return Some(self.emit_argon2(
                target,
                "Argon2BytesGenerator.init",
                &spec,
                (None, None, None),
                Some(maven::BC.into()),
                Confidence::Direct,
            ));
        }
        None
    }

    /// A Bouncy Castle static helper: `OpenBSDBCrypt`, `SCrypt.generate`, `DigestFactory`.
    /// `None` when it is none of these.
    pub(super) fn bc_static_call(
        &mut self,
        target: Node,
        class: &str,
        method: &str,
    ) -> Option<Value> {
        match (class, method) {
            ("OpenBSDBCrypt", "generate" | "checkPassword") => {
                let op = if method == "checkPassword" {
                    "verify"
                } else {
                    "keyderive"
                };
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new(&format!("OpenBSDBCrypt.{method}"), "BCRYPT", "kdf")
                        .provider(Some(maven::BC.into())),
                );
                finding.observe(op);
                return Some(val);
            }
            ("SCrypt", "generate") => {
                return Some(
                    self.algorithm(
                        target,
                        AlgorithmSpec::new("SCrypt.generate", "SCRYPT", "kdf")
                            .provider(Some(maven::BC.into())),
                    ),
                );
            }
            ("DigestFactory", m) => {
                let digest = match m {
                    "createMD5" => Some("MD5"),
                    "createSHA1" => Some("SHA-1"),
                    "createSHA224" => Some("SHA-224"),
                    "createSHA256" => Some("SHA-256"),
                    "createSHA384" => Some("SHA-384"),
                    "createSHA512" => Some("SHA-512"),
                    "createSHA3_224" => Some("SHA3-224"),
                    "createSHA3_256" => Some("SHA3-256"),
                    "createSHA3_384" => Some("SHA3-384"),
                    "createSHA3_512" => Some("SHA3-512"),
                    _ => None,
                };
                if let Some(d) = digest {
                    return Some(
                        self.algorithm(
                            target,
                            AlgorithmSpec::new(&format!("DigestFactory.{m}"), d, "hash")
                                .provider(Some(maven::BC.into())),
                        ),
                    );
                }
            }
            _ => {}
        }
        None
    }

    pub(super) fn emit_argon2(
        &mut self,
        n: Node,
        symbol: &str,
        variant: &str,
        params: (Option<u32>, Option<u32>, Option<u32>),
        provider: Option<String>,
        confidence: Confidence,
    ) -> Value {
        let (_, entry) = lookup_algorithm(&variant.to_ascii_uppercase())
            .or_else(|| lookup_algorithm("ARGON2ID"))
            .unwrap();
        let props = entry.into_properties();
        let name = format_argon2_name(variant, params.0, params.1, params.2);
        let finding = self.emit(
            n,
            Emission {
                symbol,
                name: name.clone(),
                props,
                parent: None,
                provider,
            },
        );
        finding.observe("keyderive");
        finding.location.confidence = confidence;
        Value::Algorithm(name)
    }

    /// `KdfParameters.Argon2(…)` of kotpass (`app.keemobile.kotpass.database.header`): the
    /// Argon2 variant with its parameters, when the variant resolves. Anything else is
    /// [`Value::Unknown`].
    /// Emit the cipher `spec` that a Bouncy Castle wrapper (`CBCBlockCipher`,
    /// `PaddedBufferedBlockCipher`) builds at `target` in place of the ciphers in its arguments,
    /// so that `new CBCBlockCipher(new AESEngine())` is one asset, and record it for an outer
    /// wrapper to replace in turn.
    fn wrapping_cipher(&mut self, target: Node, args: &[Node], spec: AlgorithmSpec<'_>) -> Value {
        for arg in args {
            if matches!(self.value(*arg), Value::Algorithm(_)) {
                self.consume_refs_in(*arg);
            }
        }
        let value = self.algorithm(target, spec);
        let idx = self.core.findings.len() - 1;
        self.record_ref_finding(target, idx);
        value
    }

    fn kotpass_kdf_parameters(&mut self, target: Node, class_path: &str, args: &[Node]) -> Value {
        if class_path.ends_with("KdfParameters.Argon2")
            && self.is_class_of(class_path, "app.keemobile.kotpass.database.header")
        {
            return self.kotpass_argon2(target, &KOTPASS_KDF_ARGON2, args);
        }
        Value::Unknown
    }

    /// A kotpass Argon2 constructor of shape `shape`: the Argon2 asset of its variant, with the
    /// memory (KiB), iterations and parallelism when all three are integers. Nothing when the
    /// variant does not resolve (a parameter, a branch), so no variant is guessed.
    fn kotpass_argon2(&mut self, target: Node, shape: &KotpassArgon2, args: &[Node]) -> Value {
        let variant = match self.kotpass_argument(args, shape.params, "variant") {
            Some(arg) => match self.value(arg) {
                Value::Path(path) => kotpass_variant(&path),
                _ => None,
            },
            None => shape.default_variant,
        };
        let Some(variant) = variant else {
            return Value::Unknown;
        };
        let integer = |name: &str| {
            let arg = self.kotpass_argument(args, shape.params, name)?;
            match self.value(arg) {
                Value::Integer(i) => Some(i),
                _ => None,
            }
        };
        let memory = integer("memory").map(|m| if shape.memory_in_bytes { m / 1024 } else { m });
        let params = (memory, integer("iterations"), integer("parallelism"));
        self.emit_argon2(
            target,
            shape.symbol,
            variant,
            params,
            Some(maven::KOTPASS.to_string()),
            Confidence::Direct,
        )
    }

    /// The argument that a call passes to the parameter `name` of `params`: by name (Kotlin
    /// `name = v`), else the positional argument at its index.
    fn kotpass_argument<'t>(
        &self,
        args: &[Node<'t>],
        params: &[&str],
        name: &str,
    ) -> Option<Node<'t>> {
        let code = self.core.code;
        if let Some(named) = args
            .iter()
            .find(|a| S::argument_name(**a, code) == Some(name))
        {
            return Some(*named);
        }
        let index = params.iter().position(|p| *p == name)?;
        args.get(index)
            .copied()
            .filter(|a| S::argument_name(*a, code).is_none())
    }

    pub(super) fn handle_liboqs_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        class_path: &str,
        class: &str,
    ) -> Option<Value> {
        let (constructor, method, args) = (call.constructor, call.method, call.args.as_slice());
        let is_oqs = self.is_in_package_or_imported(class_path, "org.openquantumsafe");
        if !is_oqs {
            return None;
        }
        let purl = Some(maven::LIBOQS.to_string());
        if constructor && matches!(class, "KeyEncapsulation" | "Signature") {
            let arg = args.first()?;
            let expected_prim = if class == "KeyEncapsulation" {
                "kem"
            } else {
                "signature"
            };
            let op_class = if class == "KeyEncapsulation" {
                "KeyEncapsulation"
            } else {
                "LibOqsSignature"
            };
            match self.value(*arg) {
                Value::Literal(raw) => {
                    let (canonical, prim) = normalize_liboqs_name(&raw)?;
                    if prim != expected_prim {
                        return Some(Value::Unknown);
                    }
                    let finding = self.algorithm_finding(
                        target,
                        AlgorithmSpec::new(class, &canonical, prim).provider(purl),
                    );
                    if !S::is_string_literal(*arg) {
                        finding.location.confidence = Confidence::Resolved;
                    }
                    return Some(self.operation_receiver(op_class));
                }
                Value::LiteralSet(items) => {
                    for raw in items {
                        if let Some((canonical, prim)) = normalize_liboqs_name(&raw)
                            && prim == expected_prim
                        {
                            self.algorithm_finding(
                                target,
                                AlgorithmSpec::new(class, &canonical, prim).provider(purl.clone()),
                            )
                            .location
                            .confidence = Confidence::Resolved;
                        }
                    }
                    return Some(Value::Unknown);
                }
                Value::Path(ref p) if p.contains('.') => {
                    self.record_pending_factory(
                        *arg,
                        p,
                        PendingFactory {
                            class,
                            method: "new",
                            is_protocol: false,
                            is_cert: false,
                            provider: purl,
                        },
                    );
                    return Some(Value::Unknown);
                }
                _ => return Some(Value::Unknown),
            }
        }
        if !constructor
            && matches!(
                (class, method),
                ("KEMs", "is_KEM_enabled" | "is_KEM_supported")
                    | ("Sigs", "is_sig_enabled" | "is_sig_supported")
            )
        {
            if let Some(arg) = args.first()
                && let Value::Literal(raw) = self.value(*arg)
                && let Some((canonical, prim)) = normalize_liboqs_name(&raw)
            {
                let finding = self.algorithm_finding(
                    *arg,
                    AlgorithmSpec::new(&format!("{class}.{method}"), &canonical, prim)
                        .provider(purl),
                );
                if !S::is_string_literal(*arg) {
                    finding.location.confidence = Confidence::Resolved;
                }
            }
            return Some(Value::Unknown);
        }
        if !constructor && class == "Rand" {
            if method == "randombytes_switch_algorithm" {
                if let Some(arg) = args.first()
                    && let Value::Literal(alg) = self.value(*arg)
                {
                    self.java.liboqs_rand_algo = Some(alg.clone());
                    self.algorithm_finding(
                        target,
                        AlgorithmSpec::new("Rand.randombytes_switch_algorithm", &alg, "drbg")
                            .provider(purl),
                    )
                    .observe("generate");
                }
                return Some(Value::Unknown);
            }
            if method == "randombytes" {
                let rng = self
                    .java
                    .liboqs_rand_algo
                    .clone()
                    .unwrap_or_else(|| "system".into());
                self.algorithm_finding(
                    target,
                    AlgorithmSpec::new("Rand.randombytes", &rng, "drbg").provider(purl),
                )
                .observe("generate");
                return Some(Value::Unknown);
            }
        }
        None
    }

    pub(super) fn handle_shiro_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        class_path: &str,
        class: &str,
    ) -> Option<Value> {
        let (constructor, method, args) = (call.constructor, call.method, call.args.as_slice());
        let is_shiro = self.is_in_package_or_imported(class_path, "org.apache.shiro")
            || matches!(
                class,
                "AesCipherService"
                    | "BlowfishCipherService"
                    | "DefaultBlockCipherService"
                    | "DefaultHashService"
                    | "DefaultPasswordService"
                    | "SimpleHash"
                    | "Sha1Hash"
                    | "Sha256Hash"
                    | "Sha384Hash"
                    | "Sha512Hash"
                    | "Md5Hash"
                    | "Md2Hash"
                    | "Sha1CredentialsMatcher"
                    | "Sha256CredentialsMatcher"
                    | "Sha384CredentialsMatcher"
                    | "Sha512CredentialsMatcher"
                    | "Md5CredentialsMatcher"
                    | "Argon2Hash"
                    | "Argon2HashProvider"
                    | "BCryptHash"
                    | "BCryptProvider"
                    | "SecureRandomNumberGenerator"
            );
        if !is_shiro {
            return None;
        }
        let purl = self
            .is_in_package_or_imported(class_path, "org.apache.shiro.crypto")
            .then(|| maven::SHIRO.to_string());

        if !constructor {
            if class == "Argon2Hash" && method == "generate" {
                return Some(self.emit_argon2(
                    target,
                    "Argon2Hash.generate",
                    "Argon2id",
                    (None, None, None),
                    purl,
                    Confidence::Direct,
                ));
            }
            if class == "BCryptHash" && method == "generate" {
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new("BCryptHash.generate", "BCRYPT", "kdf").provider(purl),
                );
                finding.observe("keyderive");
                return Some(val);
            }
            // Static / cast calls like ((AesCipherService) svc).generateNewKey()
            if method == "generateNewKey"
                && matches!(class, "AesCipherService" | "BlowfishCipherService")
            {
                let (algo, default_bits) = if class == "AesCipherService" {
                    ("AES", Some(128))
                } else {
                    ("BLOWFISH", None)
                };
                let size = args
                    .first()
                    .and_then(|a| match self.value(*a) {
                        Value::Integer(s) => Some(s),
                        _ => None,
                    })
                    .or(default_bits);
                return Some(self.key(
                    target,
                    KeySpec {
                        symbol: &format!("{class}.generateNewKey"),
                        kind: "secret-key",
                        function: Some("keygen"),
                        size,
                        algorithm: algo,
                        primitive: "block-cipher",
                        curve: None,
                        provider: purl,
                    },
                ));
            }
            return None;
        }

        if class_path.ends_with("HashRequest.Builder") {
            return Some(Value::Service {
                origin: None,
                class: "HashRequestBuilder".into(),
                algorithm: String::new(),
                mode: None,
                padding: None,
                bits: None,
                provider: purl,
            });
        }

        match class {
            "AesCipherService" => {
                self.algorithm(
                    target,
                    AlgorithmSpec::new("AesCipherService", "AES-128-GCM", "ae")
                        .mode(Some("gcm"))
                        .provider(purl.clone()),
                );
                let origin = self.core.findings.len() - 1;
                self.core.findings[origin].location.confidence = Confidence::ConfigurationDefault;
                Some(Value::Service {
                    origin: Some(origin),
                    class: "AesCipherService".into(),
                    algorithm: "AES".into(),
                    mode: Some("GCM".into()),
                    padding: None,
                    bits: Some(128),
                    provider: purl,
                })
            }
            "BlowfishCipherService" => {
                self.algorithm(
                    target,
                    AlgorithmSpec::new("BlowfishCipherService", "BLOWFISH", "block-cipher")
                        .provider(purl.clone()),
                );
                let origin = self.core.findings.len() - 1;
                Some(Value::Service {
                    origin: Some(origin),
                    class: "BlowfishCipherService".into(),
                    algorithm: "BLOWFISH".into(),
                    mode: None,
                    padding: None,
                    bits: None,
                    provider: purl,
                })
            }
            "DefaultBlockCipherService" => {
                let arg = args.first()?;
                match self.value(*arg) {
                    Value::Literal(raw) => {
                        let (canonical, props) = parse_jca_string(&raw)?;
                        self.emit(
                            target,
                            Emission {
                                symbol: "DefaultBlockCipherService",
                                name: canonical.clone(),
                                props,
                                parent: None,
                                provider: purl.clone(),
                            },
                        );
                        let origin = self.core.findings.len() - 1;
                        if !S::is_string_literal(*arg) {
                            self.core.findings[origin].location.confidence = Confidence::Resolved;
                        }
                        Some(Value::Service {
                            origin: Some(origin),
                            class: "DefaultBlockCipherService".into(),
                            algorithm: canonical,
                            mode: None,
                            padding: None,
                            bits: None,
                            provider: purl,
                        })
                    }
                    Value::Path(ref p) if p.contains('.') => {
                        self.record_pending_factory(
                            *arg,
                            p,
                            PendingFactory {
                                class: "DefaultBlockCipherService",
                                method: "new",
                                is_protocol: false,
                                is_cert: false,
                                provider: purl,
                            },
                        );
                        Some(Value::Unknown)
                    }
                    _ => Some(Value::Unknown),
                }
            }
            "DefaultPasswordService" => {
                self.emit_argon2(
                    target,
                    "DefaultPasswordService",
                    "Argon2id",
                    (None, None, None),
                    purl,
                    Confidence::ConfigurationDefault,
                );
                Some(Value::Unknown)
            }
            "DefaultHashService" => Some(Value::Service {
                origin: None,
                class: "DefaultHashService".into(),
                algorithm: "Argon2id".into(),
                mode: None,
                padding: None,
                bits: None,
                provider: purl,
            }),
            "SecureRandomNumberGenerator" => {
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new("SecureRandomNumberGenerator", "SecureRandom", "drbg")
                        .provider(purl),
                );
                finding.observe("generate");
                Some(val)
            }
            "Argon2Hash" | "Argon2HashProvider" => Some(self.emit_argon2(
                target,
                class,
                "Argon2id",
                (None, None, None),
                purl,
                Confidence::Direct,
            )),
            "BCryptHash" | "BCryptProvider" => {
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new(class, "BCRYPT", "kdf").provider(purl),
                );
                finding.observe("keyderive");
                Some(val)
            }
            "Md5CredentialsMatcher"
            | "Sha1CredentialsMatcher"
            | "Sha256CredentialsMatcher"
            | "Sha384CredentialsMatcher"
            | "Sha512CredentialsMatcher" => {
                let algo = match class {
                    "Md5CredentialsMatcher" => "MD5",
                    "Sha1CredentialsMatcher" => "SHA-1",
                    "Sha256CredentialsMatcher" => "SHA-256",
                    "Sha384CredentialsMatcher" => "SHA-384",
                    _ => "SHA-512",
                };
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new(class, algo, "hash").provider(purl),
                );
                finding.observe("digest");
                Some(val)
            }
            "SimpleHash" => {
                let arg = args.first()?;
                match self.value(*arg) {
                    Value::Literal(raw) => {
                        let (canonical, props) = parse_jca_string(&raw)?;
                        let finding = self.emit(
                            target,
                            Emission {
                                symbol: "SimpleHash",
                                name: canonical.clone(),
                                props,
                                parent: None,
                                provider: purl,
                            },
                        );
                        finding.observe("digest");
                        if !S::is_string_literal(*arg) {
                            finding.location.confidence = Confidence::Resolved;
                        }
                        Some(Value::Algorithm(canonical))
                    }
                    Value::Path(ref p) if p.contains('.') => {
                        self.record_pending_factory(
                            *arg,
                            p,
                            PendingFactory {
                                class: "SimpleHash",
                                method: "new",
                                is_protocol: false,
                                is_cert: false,
                                provider: purl,
                            },
                        );
                        Some(Value::Unknown)
                    }
                    _ => Some(Value::Unknown),
                }
            }
            other => {
                if args.is_empty() {
                    return Some(Value::Unknown);
                }
                let algo = shiro_hash_class_algo(other)?;
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new(other, algo, "hash").provider(purl),
                );
                finding.observe("digest");
                Some(val)
            }
        }
    }

    pub(super) fn handle_spring_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        class_path: &str,
        class: &str,
    ) -> Option<Value> {
        let (constructor, method, args) = (call.constructor, call.method, call.args.as_slice());
        let spring_purl = self
            .is_in_package_or_imported(class_path, "org.springframework.security.crypto")
            .then(|| maven::SPRING.to_string());

        if !constructor {
            match (class, method) {
                ("Argon2PasswordEncoder", "defaultsForSpringSecurity_v5_2") => {
                    return Some(self.emit_argon2(
                        target,
                        "Argon2PasswordEncoder.defaultsForSpringSecurity_v5_2",
                        "Argon2id",
                        (Some(4096), Some(3), Some(1)),
                        spring_purl,
                        Confidence::Direct,
                    ));
                }
                ("Argon2PasswordEncoder", "defaultsForSpringSecurity_v5_8") => {
                    return Some(self.emit_argon2(
                        target,
                        "Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8",
                        "Argon2id",
                        (Some(16384), Some(2), Some(1)),
                        spring_purl,
                        Confidence::Direct,
                    ));
                }
                (
                    "SCryptPasswordEncoder",
                    "defaultsForSpringSecurity_v4_1" | "defaultsForSpringSecurity_v5_8",
                ) => {
                    let (val, finding) = self.algorithm_asset(
                        target,
                        AlgorithmSpec::new(
                            &format!("SCryptPasswordEncoder.{method}"),
                            "SCRYPT",
                            "kdf",
                        )
                        .provider(spring_purl),
                    );
                    finding.observe("keyderive");
                    return Some(val);
                }
                ("Pbkdf2PasswordEncoder", "defaultsForSpringSecurity_v5_5") => {
                    let (canonical, props) = parse_jca_string("PBKDF2WithHmacSHA1")?;
                    self.emit(
                        target,
                        Emission {
                            symbol: "Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_5",
                            name: canonical.clone(),
                            props,
                            parent: None,
                            provider: spring_purl,
                        },
                    )
                    .observe("keyderive");
                    return Some(Value::Algorithm(canonical));
                }
                ("Pbkdf2PasswordEncoder", "defaultsForSpringSecurity_v5_8") => {
                    let (canonical, props) = parse_jca_string("PBKDF2WithHmacSHA256")?;
                    self.emit(
                        target,
                        Emission {
                            symbol: "Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8",
                            name: canonical.clone(),
                            props,
                            parent: None,
                            provider: spring_purl,
                        },
                    )
                    .observe("keyderive");
                    return Some(Value::Algorithm(canonical));
                }
                ("Encryptors", "stronger" | "delux") => {
                    return Some(
                        self.algorithm(
                            target,
                            AlgorithmSpec::new(
                                &format!("Encryptors.{method}"),
                                "AES-256-GCM",
                                "ae",
                            )
                            .mode(Some("gcm"))
                            .provider(spring_purl),
                        ),
                    );
                }
                ("Encryptors", "standard" | "text") => {
                    return Some(
                        self.algorithm(
                            target,
                            AlgorithmSpec::new(
                                &format!("Encryptors.{method}"),
                                "AES-256-CBC",
                                "block-cipher",
                            )
                            .mode(Some("cbc"))
                            .provider(spring_purl),
                        ),
                    );
                }
                ("KeyGenerators", "secureRandom" | "string" | "shared") => {
                    let (val, finding) = self.algorithm_asset(
                        target,
                        AlgorithmSpec::new(
                            &format!("KeyGenerators.{method}"),
                            "SecureRandom",
                            "drbg",
                        )
                        .provider(spring_purl),
                    );
                    finding.observe("generate");
                    return Some(val);
                }
                ("RsaKeyConverters", "pkcs8") => {
                    let (val, finding) = self.algorithm_asset(
                        target,
                        AlgorithmSpec::new("RsaKeyConverters.pkcs8", "RSA", "pke")
                            .provider(spring_purl),
                    );
                    finding.observe("keygen");
                    return Some(val);
                }
                ("Sha512DigestUtils", "sha" | "shaHex") => {
                    let (val, finding) = self.algorithm_asset(
                        target,
                        AlgorithmSpec::new(
                            &format!("Sha512DigestUtils.{method}"),
                            "SHA-512",
                            "hash",
                        )
                        .provider(spring_purl),
                    );
                    finding.observe("digest");
                    return Some(val);
                }
                ("BCrypt", "hashpw" | "checkpw" | "gensalt") => {
                    let purl = spring_purl.or_else(|| {
                        self.is_in_package_or_imported(class_path, "org.mindrot.jbcrypt")
                            .then(|| maven::JBCRYPT.to_string())
                    });
                    let op = match method {
                        "checkpw" => "verify",
                        "gensalt" => "keygen",
                        _ => "keyderive",
                    };
                    let (val, finding) = self.algorithm_asset(
                        target,
                        AlgorithmSpec::new(&format!("BCrypt.{method}"), "BCRYPT", "kdf")
                            .provider(purl),
                    );
                    finding.observe(op);
                    return Some(val);
                }
                ("AlgorithmFinder", m)
                    if self.is_in_package_or_imported(class_path, "com.password4j") =>
                {
                    let algo = match m {
                        "getArgon2Instance" => Some("Argon2id"),
                        "getBcryptInstance" => Some("BCRYPT"),
                        "getScryptInstance" => Some("SCRYPT"),
                        "getPBKDF2Instance" => Some("PBKDF2"),
                        _ => None,
                    };
                    if let Some(a) = algo {
                        let (val, finding) = self.algorithm_asset(
                            target,
                            AlgorithmSpec::new(&format!("AlgorithmFinder.{m}"), a, "kdf")
                                .provider(Some(maven::PASSWORD4J.into())),
                        );
                        finding.observe("keyderive");
                        return Some(val);
                    }
                }
                _ => {}
            }
            return None;
        }
        if !self.may_construct(target, class_path, "org.springframework.security") {
            return None;
        }

        match class {
            "BCryptPasswordEncoder" => {
                self.replace(target);
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new("BCryptPasswordEncoder", "BCRYPT", "kdf")
                        .provider(spring_purl),
                );
                finding.observe("keyderive");
                Some(val)
            }
            "Argon2PasswordEncoder" => {
                let (parallelism, memory, iterations) = if args.len() >= 5 {
                    let par = match self.value(args[2]) {
                        Value::Integer(v) => Some(v),
                        _ => None,
                    };
                    let mem = match self.value(args[3]) {
                        Value::Integer(v) => Some(v),
                        _ => None,
                    };
                    let it = match self.value(args[4]) {
                        Value::Integer(v) => Some(v),
                        _ => None,
                    };
                    (par, mem, it)
                } else {
                    (None, None, None)
                };
                Some(self.emit_argon2(
                    target,
                    "Argon2PasswordEncoder",
                    "Argon2id",
                    (memory, iterations, parallelism),
                    spring_purl,
                    Confidence::Direct,
                ))
            }
            "SCryptPasswordEncoder" => {
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new("SCryptPasswordEncoder", "SCRYPT", "kdf")
                        .provider(spring_purl),
                );
                finding.observe("keyderive");
                Some(val)
            }
            "Pbkdf2PasswordEncoder" => {
                let jca_name = args
                    .get(3)
                    .and_then(|a| match self.value(*a) {
                        Value::Literal(s) => Some(s),
                        Value::Path(p) => p
                            .rsplit('.')
                            .next()
                            .filter(|s| s.starts_with("PBKDF2WithHmac"))
                            .map(str::to_string),
                        _ => None,
                    })
                    .unwrap_or_else(|| "PBKDF2WithHmacSHA1".into());
                let (canonical, props) = parse_jca_string(&jca_name)?;
                let finding = self.emit(
                    target,
                    Emission {
                        symbol: "Pbkdf2PasswordEncoder",
                        name: canonical.clone(),
                        props,
                        parent: None,
                        provider: spring_purl,
                    },
                );
                finding.observe("keyderive");
                if args.len() < 4 {
                    finding.location.confidence = Confidence::ConfigurationDefault;
                }
                Some(Value::Algorithm(canonical))
            }
            "MessageDigestPasswordEncoder" => {
                let arg = args.first()?;
                if let Value::Literal(raw) = self.value(*arg)
                    && let Some((canonical, props)) = parse_jca_string(&raw)
                    && props
                        .algorithm_properties
                        .as_ref()
                        .and_then(|a| a.primitive.as_deref())
                        != Some("unknown")
                {
                    self.emit(
                        target,
                        Emission {
                            symbol: "MessageDigestPasswordEncoder",
                            name: canonical.clone(),
                            props,
                            parent: None,
                            provider: spring_purl,
                        },
                    )
                    .observe("digest");
                    return Some(Value::Algorithm(canonical));
                }
                Some(Value::Unknown)
            }
            "StandardPasswordEncoder" => {
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new("StandardPasswordEncoder", "SHA-256", "hash")
                        .provider(spring_purl),
                );
                finding.observe("digest");
                finding.location.confidence = Confidence::ConfigurationDefault;
                Some(val)
            }
            "Md4PasswordEncoder" => {
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new("Md4PasswordEncoder", "MD4", "hash").provider(spring_purl),
                );
                finding.observe("digest");
                Some(val)
            }
            "AesBytesEncryptor" => {
                #[expect(
                    clippy::case_sensitive_file_extension_comparisons,
                    reason = "a Java constant path, not a file name; the exact-case comparison is intended"
                )]
                let is_gcm = args.iter().any(|a| match self.value(*a) {
                    Value::Path(p) => p.ends_with(".GCM") || p == "GCM",
                    _ => false,
                });
                if is_gcm {
                    Some(
                        self.algorithm(
                            target,
                            AlgorithmSpec::new("AesBytesEncryptor", "AES-256-GCM", "ae")
                                .mode(Some("gcm"))
                                .provider(spring_purl),
                        ),
                    )
                } else {
                    Some(
                        self.algorithm(
                            target,
                            AlgorithmSpec::new("AesBytesEncryptor", "AES-256-CBC", "block-cipher")
                                .mode(Some("cbc"))
                                .provider(spring_purl),
                        ),
                    )
                }
            }
            "RsaSecretEncryptor" | "RsaRawEncryptor" => {
                #[expect(
                    clippy::case_sensitive_file_extension_comparisons,
                    reason = "a Java constant path, not a file name; the exact-case comparison is intended"
                )]
                let is_oaep = args.iter().any(|a| match self.value(*a) {
                    Value::Path(p) => p.ends_with(".OAEP") || p == "OAEP",
                    _ => false,
                });
                if is_oaep {
                    Some(self.algorithm(
                        target,
                        AlgorithmSpec::new(class, "RSA-OAEP", "pke").provider(spring_purl),
                    ))
                } else {
                    Some(self.algorithm(
                        target,
                        AlgorithmSpec::new(class, "RSA-PKCS1-1.5", "pke").provider(spring_purl),
                    ))
                }
            }
            "SecureRandomBytesKeyGenerator" | "Base64StringKeyGenerator" => {
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new(class, "SecureRandom", "drbg").provider(spring_purl),
                );
                finding.observe("generate");
                Some(val)
            }
            _ => None,
        }
    }

    pub(super) fn handle_bc_constructor(
        &mut self,
        target: Node,
        raw_class_path: &str,
        args: &[Node],
        parameter: Option<String>,
    ) -> Value {
        let class_path = if !raw_class_path.contains('.')
            && self.has_wildcard("org.bouncycastle")
            && !self.declares_type(target, raw_class_path)
        {
            format!("org.bouncycastle.{raw_class_path}")
        } else {
            raw_class_path.to_string()
        };
        let class = class_path.rsplit('.').next().unwrap_or(&class_path);
        let kotpass =
            KOTPASS_PORTS.contains(&class) && self.is_class_of(&class_path, KOTPASS_ENGINES);
        if kotpass && class == "Argon2Engine" {
            return self.kotpass_argon2(target, &KOTPASS_ENGINE_ARGON2, args);
        }
        if !kotpass && !class_path.starts_with("org.bouncycastle.") {
            return self.kotpass_kdf_parameters(target, &class_path, args);
        }
        // A kotpass port reads as the Bouncy Castle class of its name, from kotpass.
        let bc_provider = Some(if kotpass { maven::KOTPASS } else { maven::BC }.to_string());
        if matches!(
            class,
            "MLDSAKeyParameters" | "MLKEMPrivateKeyParameters" | "MLKEMKeyParameters"
        ) {
            return parameter.map(Value::ParameterSet).unwrap_or_default();
        }
        if class == "MLKEMExtractor"
            && let Some(p) = parameter
        {
            return self.algorithm(
                target,
                AlgorithmSpec::new(class, &p, "kem").provider(bc_provider),
            );
        }
        if class_path.ends_with("Argon2Parameters.Builder") {
            let variant = args
                .first()
                .and_then(|a| match self.value(*a) {
                    Value::Literal(v) => Some(v),
                    Value::Integer(0) => Some("Argon2d".into()),
                    Value::Integer(1) => Some("Argon2i".into()),
                    Value::Integer(2) => Some("Argon2id".into()),
                    _ => None,
                })
                .unwrap_or_else(|| "Argon2id".into());
            return Value::Argon2Builder {
                variant,
                memory: None,
                iterations: None,
                parallelism: None,
            };
        }
        if class_path.ends_with("FipsAES.KeyWrapOperatorFactory") {
            return self.algorithm(
                target,
                AlgorithmSpec::new("FipsAES.KeyWrapOperatorFactory", "AES-KeyWrap", "key-wrap")
                    .provider(bc_provider),
            );
        }
        if class_path.ends_with("FipsRSA.KeyWrapOperatorFactory") {
            return self.algorithm(
                target,
                AlgorithmSpec::new("FipsRSA.KeyWrapOperatorFactory", "RSA", "pke")
                    .provider(bc_provider),
            );
        }
        if class_path.ends_with("FipsEC.DHAgreementFactory") {
            return self.algorithm(
                target,
                AlgorithmSpec::new("FipsEC.DHAgreementFactory", "ECDH", "key-agree")
                    .provider(bc_provider),
            );
        }
        let arg = self.argument_algorithm(args);
        let inner = arg.as_deref();
        let symbol = self.text(target);
        let (name, primitive) = match class {
            "Argon2BytesGenerator" => {
                return self.emit_argon2(
                    target,
                    "Argon2BytesGenerator",
                    "Argon2id",
                    (None, None, None),
                    bc_provider,
                    Confidence::Direct,
                );
            }
            "PKCS5S2ParametersGenerator" => {
                let name = inner.map_or_else(|| "PBKDF2".into(), |h| format!("PBKDF2-{h}"));
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new(symbol, &name, "kdf").provider(bc_provider),
                );
                finding.observe("keyderive");
                return val;
            }
            "ConcatenationKDFGenerator" => {
                let name = inner.map_or_else(|| "ConcatKDF".into(), |h| format!("ConcatKDF-{h}"));
                let (val, finding) = self.algorithm_asset(
                    target,
                    AlgorithmSpec::new(symbol, &name, "kdf").provider(bc_provider),
                );
                finding.observe("keyderive");
                return val;
            }
            "AESEngine" | "AESFastEngine" | "RijndaelEngine" => ("AES", "block-cipher"),
            "RC6Engine" => ("RC6", "block-cipher"),
            "RSAEngine" | "RSABlindedEngine" | "RSACoreEngine" | "RSAKeyPairGenerator" => {
                ("RSA", "pke")
            }
            "ElGamalEngine" => ("ElGamal", "pke"),
            "SM2Engine" => ("SM2", "pke"),
            "DSTU7624Engine" => ("Kalyna", "block-cipher"),
            "GOST3412_2015Engine" => ("GOST R 34.12-2015", "block-cipher"),
            "ChaChaEngine" => ("ChaCha", "stream-cipher"),
            "ChaCha20Poly1305" => ("ChaCha20-Poly1305", "ae"),
            "Grain128AEADEngine" => ("Grain-128AEAD", "ae"),
            "AsconEngine" => {
                let name = match args.first().map(|n| self.value(*n)) {
                    Some(Value::Path(path)) => match path.strip_prefix(
                        "org.bouncycastle.crypto.engines.AsconEngine.AsconParameters.",
                    ) {
                        Some("ascon128") => "Ascon-128",
                        Some("ascon128a") => "Ascon-128a",
                        Some("ascon80pq") => "Ascon-80pq",
                        _ => "Ascon",
                    },
                    _ => "Ascon",
                };
                (name, "ae")
            }
            "AsconAEAD128" | "AsconAEAD128Engine" => ("Ascon-AEAD128", "ae"),
            "Blake3Digest" => ("BLAKE3", "hash"),
            "SHA3Digest" => ("SHA3", "hash"),
            "SHAKEDigest" => ("SHAKE", "xof"),
            "SHA1Digest" => ("SHA1", "hash"),
            "SHA224Digest" => ("SHA224", "hash"),
            "SHA256Digest" => ("SHA256", "hash"),
            "SHA384Digest" => ("SHA384", "hash"),
            "SHA512Digest" => ("SHA512", "hash"),
            "MD5Digest" => ("MD5", "hash"),
            "KeccakDigest" => ("Keccak", "hash"),
            "RIPEMD160Digest" => ("RIPEMD160", "hash"),
            "Blake2bDigest" => ("BLAKE2B", "hash"),
            "Blake2sDigest" => ("BLAKE2S", "hash"),
            "SM3Digest" => ("SM3", "hash"),
            "DESedeEngine" => ("3DES", "block-cipher"),
            "BlowfishEngine" => ("Blowfish", "block-cipher"),
            "TwofishEngine" => ("Twofish", "block-cipher"),
            "CamelliaEngine" => ("Camellia", "block-cipher"),
            "SerpentEngine" => ("Serpent", "block-cipher"),
            "SM4Engine" => ("SM4", "block-cipher"),
            "Salsa20Engine" => ("Salsa20", "stream-cipher"),
            "XSalsa20Engine" => ("XSalsa20", "stream-cipher"),
            "ChaCha7539Engine" => ("ChaCha20", "stream-cipher"),
            "ECKeyPairGenerator" => ("EC", "pke"),
            "Ed25519KeyPairGenerator" => ("Ed25519", "signature"),
            "Ed448KeyPairGenerator" => ("Ed448", "signature"),
            "X25519KeyPairGenerator" => ("X25519", "key-agree"),
            "X448KeyPairGenerator" => ("X448", "key-agree"),
            "RSAKeyGenerationParameters" => {
                let bits = args.get(2).and_then(|a| match self.value(*a) {
                    Value::Integer(bits) => Some(bits),
                    _ => None,
                });
                let finding = self.algorithm_finding(
                    target,
                    AlgorithmSpec::new(symbol, "RSA", "pke").provider(bc_provider),
                );
                finding.observe("keygen");
                if let Some(bits) = bits {
                    finding.apply_key_size(bits);
                }
                return Value::Unknown;
            }
            "ECDHBasicAgreement" => ("ECDH", "key-agree"),
            "ECIESKEMGenerator" | "ECIESKEMExtractor" => ("ECIES-KEM", "kem"),
            "KyberKEMGenerator" => ("Kyber", "kem"),
            "MLKEMGenerator" | "MLKEMExtractor" => ("ML-KEM", "kem"),
            "BIKEKEMExtractor" => ("BIKE", "kem"),
            "RSAKEMGenerator" | "RSAKEMExtractor" => ("RSA-KEM", "kem"),
            "HandshakeKDFFunction"
                if class_path.ends_with("EthereumIESEngine.HandshakeKDFFunction") =>
            {
                ("KDF2", "kdf")
            }
            "IESEngine" => ("IES", "pke"),
            "ISO9796d2PSSSigner" => ("ISO 9796-PSS", "signature"),
            "ISO9796d2Signer" => ("ISO 9796", "signature"),
            "X931Signer" => ("ANSI X9.31", "signature"),
            "RFC3394WrapEngine" => {
                let name = inner.map_or_else(|| "RFC3394".into(), |a| format!("{a}-KeyWrap"));
                return self.wrapping_cipher(
                    target,
                    args,
                    AlgorithmSpec::new(symbol, &name, "key-wrap").provider(bc_provider),
                );
            }
            "ISO9796d1Encoding"
            | "BufferedAsymmetricBlockCipher"
            | "DefaultBufferedBlockCipher"
            | "PaddedBufferedBlockCipher" => {
                let Some(name) = inner else {
                    return Value::Unknown;
                };
                let prim = if matches!(class, "ISO9796d1Encoding" | "BufferedAsymmetricBlockCipher")
                {
                    "pke"
                } else {
                    "block-cipher"
                };
                return self.wrapping_cipher(
                    target,
                    args,
                    AlgorithmSpec::new(symbol, name, prim).provider(bc_provider),
                );
            }
            "DSADigestSigner"
            | "GenericSigner"
            | "DigestingMessageSigner"
            | "DigestingStateAwareMessageSigner" => {
                let Some(Value::Algorithm(base)) = args.first().map(|arg| self.value(*arg)) else {
                    return Value::Unknown;
                };
                let hash = args.iter().skip(1).find_map(|arg| {
                    if let Value::Algorithm(a) = self.value(*arg) {
                        Some(a)
                    } else {
                        None
                    }
                });
                let name = hash.map(|h| format!("{base}-{h}")).unwrap_or(base);
                return self.algorithm(
                    target,
                    AlgorithmSpec::new(symbol, &name, "signature").provider(bc_provider),
                );
            }
            "DSASigner" => ("DSA", "signature"),
            "ECDSASigner" => ("ECDSA", "signature"),
            "Ed25519ctxSigner" => ("Ed25519ctx", "signature"),
            "SM2Signer" => ("SM2", "signature"),
            "MLDSASigner" => ("ML-DSA", "signature"),
            "HashMLDSASigner" => ("HashML-DSA", "signature"),
            "PSSSigner" => ("RSASSA-PSS", "signature"),
            "RSADigestSigner" => ("RSASSA-PKCS1", "signature"),
            "GMSSStateAwareSigner" => ("GMSS", "signature"),
            "SPHINCS256Signer" => ("SPHINCS-256", "signature"),
            "Blake3Mac" => ("BLAKE3", "mac"),
            "Poly1305" => ("Poly1305", "mac"),
            "KMAC" => ("KMAC", "mac"),
            "DSTU7564Mac" => ("Kupyna", "mac"),
            "DSTU7624Mac" => ("Kalyna", "mac"),
            "GOST28147Mac" => ("GOST28147", "mac"),
            "SipHash" | "SipHash128" => ("SipHash", "mac"),
            "SkeinMac" => ("Skein", "mac"),
            "VMPCMac" => ("VMPC-MAC", "mac"),
            "Zuc256Mac" => ("ZUC-256", "mac"),
            "KDF1BytesGenerator" => ("KDF1", "kdf"),
            "KDF2BytesGenerator" => ("KDF2", "kdf"),
            "KDFCounterBytesGenerator" => ("SP800-108-CounterKDF", "kdf"),
            "MGF1BytesGenerator" => ("MGF1", "other"),
            "PKCS5S1ParametersGenerator" => ("PBKDF1", "kdf"),
            "OpenSSLPBEParametersGenerator" => ("OpenSSL-PBE", "kdf"),
            "AESWrapEngine" => ("AES-KeyWrap", "key-wrap"),
            "DSTU7624WrapEngine" => ("Kalyna-KeyWrap", "key-wrap"),
            "OAEPEncoding" if inner == Some("RSA") => ("RSA-OAEP", "pke"),
            "PKCS1Encoding" if inner == Some("ELGAMAL") => ("ElGamal", "pke"),
            "GCMSIVBlockCipher" if args.is_empty() => ("GCM-SIV", "ae"),
            "PKCS1Encoding" if inner == Some("RSA") => ("RSA-PKCS1-1.5", "pke"),
            "GCMBlockCipher"
            | "KGCMBlockCipher"
            | "CCMBlockCipher"
            | "KCCMBlockCipher"
            | "EAXBlockCipher"
            | "OCBBlockCipher"
            | "GCMSIVBlockCipher"
            | "CBCBlockCipher"
            | "SICBlockCipher"
            | "OFBBlockCipher"
            | "CFBBlockCipher"
            | "G3413CFBBlockCipher"
            | "CTSBlockCipher"
            | "NISTCTSBlockCipher" => {
                let Some(base) = inner else {
                    return Value::Unknown;
                };
                if class == "OCBBlockCipher"
                    && !args
                        .get(1)
                        .is_some_and(|a| self.value(*a) == Value::Algorithm(base.into()))
                {
                    return self.algorithm(
                        target,
                        AlgorithmSpec::new(symbol, "OCB", "ae")
                            .mode(Some("other"))
                            .provider(bc_provider),
                    );
                }
                let (mode, primitive, cdx) = match class {
                    "GCMBlockCipher" | "KGCMBlockCipher" => ("GCM", "ae", "gcm"),
                    "CCMBlockCipher" | "KCCMBlockCipher" => ("CCM", "ae", "ccm"),
                    "EAXBlockCipher" => ("EAX", "ae", "other"),
                    "OCBBlockCipher" => ("OCB", "ae", "other"),
                    "GCMSIVBlockCipher" => ("GCM-SIV", "ae", "other"),
                    "CBCBlockCipher" => ("CBC", "block-cipher", "cbc"),
                    "SICBlockCipher" => ("CTR", "block-cipher", "ctr"),
                    "OFBBlockCipher" => ("OFB", "block-cipher", "ofb"),
                    "CFBBlockCipher" | "G3413CFBBlockCipher" => ("CFB", "block-cipher", "cfb"),
                    _ => ("CTS", "block-cipher", "other"),
                };
                return self.wrapping_cipher(
                    target,
                    args,
                    AlgorithmSpec::new(symbol, &format!("{base}-{mode}"), primitive)
                        .mode(Some(cdx))
                        .provider(bc_provider),
                );
            }
            "CMac" | "HMac" | "GMac" | "KGMac" | "BlockCipherMac" | "CBCBlockCipherMac"
            | "CFBBlockCipherMac" | "ISO9797Alg3Mac" | "HKDFBytesGenerator" => {
                let (base, prim) = match class {
                    "HMac" => ("HMAC", "mac"),
                    "CMac" => ("CMAC", "mac"),
                    "GMac" | "KGMac" => ("GMAC", "mac"),
                    "HKDFBytesGenerator" => ("HKDF", "kdf"),
                    _ => (class, "mac"),
                };
                let name = inner.map_or_else(|| base.to_owned(), |a| format!("{base}-{a}"));
                return self.algorithm(
                    target,
                    AlgorithmSpec::new(symbol, &name, prim).provider(bc_provider),
                );
            }
            "ShortenedDigest" | "NonMemoableDigest" => {
                return inner
                    .map(|s| Value::Algorithm(s.into()))
                    .unwrap_or_default();
            }
            _ => return Value::Unknown,
        };
        self.replace(target);
        let parameter = args.first().and_then(|a| {
            if let Value::Integer(i) = self.value(*a) {
                Some(i)
            } else {
                None
            }
        });
        let name = match (class, parameter) {
            ("SHAKEDigest" | "KMAC", Some(n @ (128 | 256))) => format!("{name}{n}"),
            ("SHA3Digest", Some(n @ (224 | 256 | 384 | 512))) => format!("SHA3-{n}"),
            ("KeccakDigest", Some(n @ (224 | 256 | 288 | 384 | 512))) => format!("Keccak-{n}"),
            ("DSTU7624Engine" | "DSTU7624WrapEngine", Some(n @ (128 | 256 | 512))) => {
                format!("{name}-{n}")
            }
            _ => name.into(),
        };
        let value = self.algorithm(
            target,
            AlgorithmSpec::new(symbol, &name, primitive).provider(bc_provider),
        );
        // A wrapper that takes this engine reports it in its place.
        let idx = self.core.findings.len() - 1;
        self.record_ref_finding(target, idx);
        value
    }
}

#[cfg(test)]
mod tests {
    use super::kotpass_variant;

    #[test]
    fn kotpass_variant_reads_variant_entries_only() {
        let path = "app.keemobile.kotpass.database.header.KdfParameters.Argon2.Variant.Argon2id";
        assert_eq!(kotpass_variant(path), Some("Argon2id"));
        assert_eq!(kotpass_variant("Variant.Argon2d"), Some("Argon2d"));
        assert_eq!(
            kotpass_variant("Argon2Engine.Variant.Argon2i"),
            Some("Argon2i")
        );
        assert_eq!(kotpass_variant("CrsAlgorithm.ChaCha20"), None);
        assert_eq!(kotpass_variant("Variant.Argon2"), None);
        assert_eq!(kotpass_variant("Argon2d"), None);
        assert_eq!(kotpass_variant("MyVariant.Argon2d"), None);
    }
}
