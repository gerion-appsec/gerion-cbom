// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Algorithm catalog: canonical names, OIDs, primitives and safety flags, keyed by `CycloneDX`
//! registry name, with `lookup_algorithm` as the entry point.
//!
//! `registry_entry` matches the exact, already cleaned name; JCA strings are split into such
//! names by `utils`. The table is data only. Every language handler and the exporter read it,
//! so a change here changes the output everywhere.

use crate::model::{AlgorithmProperties, CryptoProperties};

/// What a catalog entry describes: an algorithm with its metadata, or a kind of key material
/// or certificate.
#[derive(Debug, PartialEq, Clone)]
pub enum CryptoType {
    /// An algorithm, exported with `assetType` `algorithm`.
    Algorithm {
        /// Object identifier; empty when the algorithm has none.
        oid: &'static str,
        /// `CycloneDX` primitive (`block-cipher`, `hash`, `signature`, ...).
        primitive: &'static str,
        /// Parameter-set identifier, such as a bit length or a named variant.
        parameter_set: Option<&'static str>,
        /// Default crypto functions (`encrypt`, `digest`, ...), replaced by observed ones.
        functions: &'static [&'static str],
        /// Classical strength in bits, when known.
        classical_security_level: Option<u16>,
        /// NIST post-quantum category (0 to 5), when known.
        nist_quantum_security_level: Option<u8>,
    },
    /// Key material or a certificate, exported through [`CryptoProperties::from_material`].
    Material {
        /// Material type (`key`, `private-key`, `public-key`, `secret-key`, `certificate`, ...).
        type_: &'static str,
    },
}

impl CryptoType {
    /// The `CycloneDX` crypto properties of this entry. An empty OID is left out.
    pub fn into_properties(self) -> CryptoProperties {
        match self {
            Self::Algorithm {
                oid,
                primitive,
                parameter_set,
                functions,
                classical_security_level,
                nist_quantum_security_level,
            } => CryptoProperties {
                asset_type: "algorithm".to_string(),
                oid: (!oid.is_empty()).then(|| oid.to_string()),
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: Some(primitive.to_string()),
                    classical_security_level,
                    nist_quantum_security_level,
                    parameter_set_identifier: parameter_set.map(str::to_string),
                    crypto_functions: functions
                        .iter()
                        .map(std::string::ToString::to_string)
                        .collect(),
                    ..Default::default()
                }),
                related_crypto_material_properties: None,
                protocol_properties: None,
                certificate_properties: None,
            },
            Self::Material { type_ } => CryptoProperties::from_material(type_),
        }
    }
}

/// One catalog entry: the exported name and what it describes.
#[derive(Debug)]
pub struct CatalogEntry {
    /// The exported name: the `CycloneDX` registry spelling, or a retained provider name.
    pub registry_name: String,
    /// The algorithm or material metadata.
    pub kind: CryptoType,
}

/// Looks up a cleaned, upper-case API name (`AES`, `SHA256`, `AESENGINE`) and returns its
/// exported name and metadata, or `None` when the catalog does not know it.
///
/// # Examples
///
/// ```
/// use gerion_cbom_core::catalog::{CryptoType, lookup_algorithm};
///
/// let (name, kind) = lookup_algorithm("AES").unwrap();
/// assert_eq!(name, "AES");
/// assert!(matches!(kind, CryptoType::Algorithm { primitive: "block-cipher", .. }));
/// assert!(lookup_algorithm("NOT-AN-ALGORITHM").is_none());
/// ```
pub fn lookup_algorithm(name: &str) -> Option<(String, CryptoType)> {
    let entry = registry_entry(name)?;
    Some((entry.registry_name, entry.kind))
}

/// The standard JCA and provider keystore types (`KeyStore.getInstance`), in the spelling
/// [`crate::material::normalize_store_type`] gives them.
const KEYSTORE_TYPES: &[&str] = &[
    "JKS",
    "JCEKS",
    "PKCS12",
    "PKCS11",
    "BKS",
    "BKS-V1",
    "BCFKS",
    "UBER",
    "DKS",
    "WINDOWS-MY",
    "WINDOWS-ROOT",
    "KEYCHAINSTORE",
    "ANDROIDKEYSTORE",
    "ANDROIDCASTORE",
];

/// The JDK `SecureRandom` algorithm names that the registry does not hold as a `drbg`.
const SECURE_RANDOM_NAMES: &[&str] = &[
    "NATIVEPRNG",
    "NATIVEPRNGBLOCKING",
    "NATIVEPRNGNONBLOCKING",
    "DRBG",
    "WINDOWS-PRNG",
    "PKCS11",
];

/// Whether `raw` names a standard keystore type (`PKCS12`, `p12`, `JKS`, `AndroidKeyStore`).
///
/// ```
/// use gerion_cbom_core::catalog::is_keystore_type;
///
/// assert!(is_keystore_type("PKCS12") && is_keystore_type("pfx"));
/// assert!(!is_keystore_type("DEFAULT"));
/// ```
pub fn is_keystore_type(raw: &str) -> bool {
    KEYSTORE_TYPES.contains(&crate::material::normalize_store_type(raw).as_str())
}

/// Whether `raw` names a `SecureRandom` algorithm: a registry `drbg` (`SHA1PRNG`) or a JDK
/// name (`NativePRNG`, `DRBG`).
///
/// ```
/// use gerion_cbom_core::catalog::is_secure_random_algorithm;
///
/// assert!(is_secure_random_algorithm("SHA1PRNG") && is_secure_random_algorithm("NativePRNG"));
/// assert!(!is_secure_random_algorithm("FAST"));
/// ```
pub fn is_secure_random_algorithm(raw: &str) -> bool {
    let upper = raw.trim().to_ascii_uppercase();
    SECURE_RANDOM_NAMES.contains(&upper.as_str())
        || lookup_algorithm(&upper).is_some_and(|(_, kind)| {
            matches!(
                kind,
                CryptoType::Algorithm {
                    primitive: "drbg",
                    ..
                }
            )
        })
}

/// Resolve an API alias to its registry name (or retained provider name) and metadata.
pub fn registry_entry(clean_name: &str) -> Option<CatalogEntry> {
    let (registry_name, kind) = match clean_name {
        // =========================================================
        // BLOCK CIPHERS
        // =========================================================
        "AES" | "RIJNDAEL" | "AESENGINE" | "RIJNDAELENGINE" => Some((
            "AES".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.1",
                primitive: "block-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "AES-128" | "AES128" => Some((
            "AES-128".to_string(),
            CryptoType::Algorithm {
                // The NIST arcs under AES name a key size and a mode together.
                oid: "2.16.840.1.101.3.4.1",
                primitive: "block-cipher",
                parameter_set: Some("128"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: Some(128),
                nist_quantum_security_level: Some(1),
            },
        )),
        "AES-192" => Some((
            "AES-192".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.1",
                primitive: "block-cipher",
                parameter_set: Some("192"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: Some(192),
                nist_quantum_security_level: Some(3),
            },
        )),
        "AES-256" | "AES256" => Some((
            "AES-256".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.1",
                primitive: "block-cipher",
                parameter_set: Some("256"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: Some(256),
                nist_quantum_security_level: Some(5),
            },
        )),
        "AESWRAP" | "AES-KW" | "AES-KEYWRAP" => Some((
            "AES-KeyWrap".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.1",
                primitive: "key-wrap",
                parameter_set: None,
                functions: &["encapsulate", "decapsulate"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "AESWRAP_128" | "AESWRAP128" | "AES-128-KW" | "AES-128-KEYWRAP" => Some((
            "AES-128-KeyWrap".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.1.5",
                primitive: "key-wrap",
                parameter_set: Some("128"),
                functions: &["encapsulate", "decapsulate"],
                classical_security_level: Some(128),
                nist_quantum_security_level: Some(1),
            },
        )),
        "AESWRAP_192" | "AESWRAP192" | "AES-192-KW" | "AES-192-KEYWRAP" => Some((
            "AES-192-KeyWrap".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.1.25",
                primitive: "key-wrap",
                parameter_set: Some("192"),
                functions: &["encapsulate", "decapsulate"],
                classical_security_level: Some(192),
                nist_quantum_security_level: Some(3),
            },
        )),
        "AESWRAP_256" | "AESWRAP256" | "AES-256-KW" | "AES-256-KEYWRAP" => Some((
            "AES-256-KeyWrap".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.1.45",
                primitive: "key-wrap",
                parameter_set: Some("256"),
                functions: &["encapsulate", "decapsulate"],
                classical_security_level: Some(256),
                nist_quantum_security_level: Some(5),
            },
        )),

        // Legacy / Weak / Obsolete
        "DES" => Some((
            "DES".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.14.3.2.7",
                primitive: "block-cipher",
                parameter_set: Some("64"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: Some(0),
                nist_quantum_security_level: None,
            },
        )),
        "3DES" | "DESEDE" | "TRIPLEDES" | "TDEA" => Some((
            "3DES".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.3.7",
                primitive: "block-cipher",
                parameter_set: Some("168"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "RC2" => Some((
            "RC2".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.3.2",
                primitive: "block-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "RC5" => Some((
            "RC5".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.3.9",
                primitive: "block-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "RC6" => Some((
            "RC6".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "block-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "BLOWFISH" => Some((
            "BLOWFISH".to_string(),
            CryptoType::Algorithm {
                // The cryptlib arc for Blowfish; its modes sit under it.
                oid: "1.3.6.1.4.1.3029.1.1",
                primitive: "block-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "TWOFISH" => Some((
            "TWOFISH".to_string(),
            CryptoType::Algorithm {
                // No registered OID: the cryptlib arc next to Blowfish's is ElGamal.
                oid: "",
                primitive: "block-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "CAST5" | "CAST-128" => Some((
            "CAST5".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113533.7.66.10",
                primitive: "block-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "IDEA" => Some((
            "IDEA".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.6.1.4.1.188.7.1.1.2",
                primitive: "block-cipher",
                parameter_set: Some("128"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SKIPJACK" => Some((
            "SKIPJACK".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.2.1.1.4",
                primitive: "block-cipher",
                parameter_set: Some("80"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "CAMELLIA" => Some((
            "CAMELLIA".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "block-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "ARIA" => Some((
            "ARIA".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "block-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SEED" => Some((
            "SEED".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.410.200004.1.4",
                primitive: "block-cipher",
                parameter_set: Some("128"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SERPENT" => Some((
            "SERPENT".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.6.1.4.1.11591.13.2",
                primitive: "block-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "GOST" | "GOST-28147" => Some((
            "GOST".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.643.2.2.21",
                primitive: "block-cipher",
                parameter_set: Some("256"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SM4" => Some((
            "SM4".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.156.10197.1.104",
                primitive: "block-cipher",
                parameter_set: Some("128"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),

        // =========================================================
        // STREAM CIPHERS
        // =========================================================
        "RC4" | "ARCFOUR" | "ARC4" => Some((
            "RC4".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.3.4",
                primitive: "stream-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: Some(0),
                nist_quantum_security_level: None,
            },
        )),
        "CHACHA20" | "CHACHA" => Some((
            "CHACHA20".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "stream-cipher",
                parameter_set: Some("256"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "XSALSA20" => Some((
            "XSALSA20".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "stream-cipher",
                parameter_set: Some("256"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),

        // =========================================================
        // AUTHENTICATED ENCRYPTION (AEAD)
        // =========================================================
        "AESGCM" | "AES-GCM" => Some((
            "AES-GCM".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.1",
                primitive: "ae",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "AESCCM" | "AES-CCM" => Some((
            "AES-CCM".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.1",
                primitive: "ae",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "AESOCB3" | "AES-OCB3" => Some((
            "AES-OCB3".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.1",
                primitive: "ae",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "CHACHA20POLY1305" | "CHACHA20-POLY1305" => Some((
            "ChaCha20-Poly1305".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.9.16.3.18",
                primitive: "ae",
                parameter_set: Some("256"),
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),

        // =========================================================
        // ASYMMETRIC — Public Key Encryption / Signing
        // =========================================================
        "RSA" | "RSAENGINE" | "RSABLINDEDENGINE" | "RSACOREENGINE" => Some((
            "RSA".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.1",
                primitive: "pke",
                parameter_set: None,
                functions: &["sign", "keygen", "encrypt"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "DSA" | "DSS" => Some((
            "DSA".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10040.4.1",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "keygen"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "ELGAMAL" => Some((
            "ELGAMAL".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.14.7.2.1.1",
                primitive: "pke",
                parameter_set: None,
                functions: &["encrypt", "keygen"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),

        // Elliptic Curves (Generic Signing)
        "EC" | "ECDSA" | "ECC" | "ECDSASIGNER" | "ECDSABCSIGNER" => Some((
            "EC".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10045.2.1",
                primitive: "pke",
                parameter_set: None,
                functions: &["sign", "keygen"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "ECIES" => Some((
            "ECIES".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "pke",
                parameter_set: Some("256"),
                functions: &["encrypt", "decrypt", "keygen"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),

        // Modern Signing Curves
        "EDDSA" => Some((
            "EdDSA".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify", "keygen"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "ED25519" => Some((
            "Ed25519".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.101.112",
                primitive: "signature",
                parameter_set: Some("256"),
                functions: &["sign", "verify", "keygen"],
                classical_security_level: Some(128),
                nist_quantum_security_level: Some(0),
            },
        )),
        "ED448" => Some((
            "Ed448".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.101.113",
                primitive: "signature",
                parameter_set: Some("448"),
                functions: &["sign", "verify", "keygen"],
                classical_security_level: Some(224),
                nist_quantum_security_level: Some(0),
            },
        )),

        // =========================================================
        // KEY AGREEMENT
        // =========================================================
        "DH" | "DIFFIEHELLMAN" => Some((
            "DH".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.3.1",
                primitive: "key-agree",
                parameter_set: None,
                functions: &["keygen"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        // `ECDHC` is Bouncy Castle's cofactor ECDH.
        "ECDH" | "ECDHC" => Some((
            "ECDH".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.132.1.12",
                primitive: "key-agree",
                // The curve, when known, gives the size.
                parameter_set: None,
                functions: &["keygen"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "ECMQV" => Some((
            "ECMQV".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.132.1.13",
                primitive: "key-agree",
                parameter_set: None,
                functions: &["keygen"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        // The JCA name of X25519 and X448 key agreement; the curve is a parameter.
        "XDH" => Some((
            "XDH".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "key-agree",
                parameter_set: None,
                functions: &["keygen"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "X25519" => Some((
            "X25519".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.101.110",
                primitive: "key-agree",
                parameter_set: Some("256"),
                functions: &["keygen"],
                classical_security_level: Some(128),
                nist_quantum_security_level: Some(0),
            },
        )),
        "X448" => Some((
            "X448".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.101.111",
                primitive: "key-agree",
                parameter_set: Some("448"),
                functions: &["keygen"],
                classical_security_level: Some(224),
                nist_quantum_security_level: Some(0),
            },
        )),

        // =========================================================
        // HASHING & DIGESTS
        // =========================================================
        // Weak / Broken
        "MD2" => Some((
            "MD2".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.2.2",
                primitive: "hash",
                parameter_set: Some("128"),
                functions: &["digest"],
                classical_security_level: Some(0),
                nist_quantum_security_level: None,
            },
        )),
        "MD4" => Some((
            "MD4".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.2.4",
                primitive: "hash",
                parameter_set: Some("128"),
                functions: &["digest"],
                classical_security_level: Some(0),
                nist_quantum_security_level: None,
            },
        )),
        "MD5" | "MD5DIGEST" => Some((
            "MD5".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.2.5",
                primitive: "hash",
                parameter_set: Some("128"),
                functions: &["digest"],
                classical_security_level: Some(0),
                nist_quantum_security_level: None,
            },
        )),
        "SHA-1" | "SHA1" | "SHA" | "SHA1DIGEST" => Some((
            "SHA-1".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.14.3.2.26",
                primitive: "hash",
                parameter_set: Some("160"),
                functions: &["digest"],
                classical_security_level: Some(0),
                nist_quantum_security_level: None,
            },
        )),
        "RIPEMD-160" | "RIPEMD160" => Some((
            "RIPEMD-160".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.36.3.2.1",
                primitive: "hash",
                parameter_set: Some("160"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        // Standard SHA-2
        "SHA-224" | "SHA224" | "SHA224DIGEST" => Some((
            "SHA-224".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.4",
                primitive: "hash",
                parameter_set: Some("224"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SHA-256" | "SHA256" | "SHA256DIGEST" => Some((
            "SHA-256".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.1",
                primitive: "hash",
                parameter_set: Some("256"),
                functions: &["digest"],
                classical_security_level: Some(128),
                nist_quantum_security_level: Some(2),
            },
        )),
        "SHA-384" | "SHA384" | "SHA384DIGEST" => Some((
            "SHA-384".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.2",
                primitive: "hash",
                parameter_set: Some("384"),
                functions: &["digest"],
                classical_security_level: Some(192),
                nist_quantum_security_level: Some(4),
            },
        )),
        "SHA-512" | "SHA512" | "SHA512DIGEST" => Some((
            "SHA-512".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.3",
                primitive: "hash",
                parameter_set: Some("512"),
                functions: &["digest"],
                classical_security_level: Some(256),
                nist_quantum_security_level: Some(5),
            },
        )),
        "SHA-512/224" => Some((
            "SHA-512/224".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.5",
                primitive: "hash",
                parameter_set: Some("224"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SHA-512/256" => Some((
            "SHA-512/256".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.6",
                primitive: "hash",
                parameter_set: Some("256"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        // JWT / JOSE algorithm identifiers (RFC 7518) and standard JCA signatures
        "MD5WITHRSA" | "RSA-PKCS1-1.5-MD5" => Some((
            "RSA-PKCS1-1.5-MD5".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.4",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "SHA1WITHRSA" | "RSA-PKCS1-1.5-SHA-1" => Some((
            "RSA-PKCS1-1.5-SHA-1".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.5",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "SHA224WITHRSA" | "RSA-PKCS1-1.5-SHA-224" => Some((
            "RSA-PKCS1-1.5-SHA-224".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.14",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "RS256" | "SHA256WITHRSA" | "RSA-PKCS1-1.5-SHA-256" => Some((
            "RSA-PKCS1-1.5-SHA-256".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.11",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "RS384" | "SHA384WITHRSA" | "RSA-PKCS1-1.5-SHA-384" => Some((
            "RSA-PKCS1-1.5-SHA-384".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.12",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "RS512" | "SHA512WITHRSA" | "RSA-PKCS1-1.5-SHA-512" => Some((
            "RSA-PKCS1-1.5-SHA-512".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.13",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        // RSASSA-PSS (RFC 8017)
        "PS256" | "RSASSAPSS" | "SHA256WITHRSAANDMGF1" | "RSA-PSS-SHA-256" => Some((
            "RSA-PSS-SHA-256".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.10",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "PS384" | "SHA384WITHRSAANDMGF1" | "RSA-PSS-SHA-384" => Some((
            "RSA-PSS-SHA-384".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.10",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "PS512" | "SHA512WITHRSAANDMGF1" | "RSA-PSS-SHA-512" => Some((
            "RSA-PSS-SHA-512".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.10",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "RSA-PSS" => Some((
            "RSA-PSS".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.10",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        // RSA-OAEP
        "RSA-OAEP" | "RSAOAEP" | "RSA/ECB/OAEPWITHSHA-256ANDMGF1PADDING" => Some((
            "RSA-OAEP".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.1.7",
                primitive: "pke",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        // ECDSA and DSA JCA / JWT signature identifiers
        // Stateful hash-based signatures (NIST SP 800-208); `HSS/LMS` is the JDK name.
        "HSS/LMS" | "HSSLMS" | "LMS" => Some((
            if clean_name == "LMS" {
                "LMS"
            } else {
                "HSS/LMS"
            }
            .to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.9.16.3.17",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        // JCA and X.509 ECDSA signatures name the digest, never the curve.
        "SHA1WITHECDSA" | "ECDSA-SHA-1" => Some((
            "ECDSA-SHA-1".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10045.4.1",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "SHA224WITHECDSA" | "ECDSA-SHA-224" => Some((
            "ECDSA-SHA-224".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10045.4.3.1",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "SHA256WITHECDSA" | "ECDSA-SHA-256" => Some((
            "ECDSA-SHA-256".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10045.4.3.2",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "SHA384WITHECDSA" | "ECDSA-SHA-384" => Some((
            "ECDSA-SHA-384".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10045.4.3.3",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "SHA512WITHECDSA" | "ECDSA-SHA-512" => Some((
            "ECDSA-SHA-512".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10045.4.3.4",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "ES256K" | "ECDSA-SECP256K1-SHA-256" => Some((
            "ECDSA-secp256k1-SHA-256".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10045.4.3.2",
                primitive: "signature",
                parameter_set: Some("256"),
                functions: &["sign", "verify"],
                classical_security_level: Some(128),
                nist_quantum_security_level: Some(0),
            },
        )),
        "ES256" | "ECDSA-P-256-SHA-256" => Some((
            "ECDSA-P-256-SHA-256".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10045.4.3.2",
                primitive: "signature",
                parameter_set: Some("256"),
                functions: &["sign", "verify"],
                classical_security_level: Some(128),
                nist_quantum_security_level: Some(0),
            },
        )),
        "ES384" | "ECDSA-P-384-SHA-384" => Some((
            "ECDSA-P-384-SHA-384".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10045.4.3.3",
                primitive: "signature",
                parameter_set: Some("384"),
                functions: &["sign", "verify"],
                classical_security_level: Some(192),
                nist_quantum_security_level: Some(0),
            },
        )),
        "ES512" | "ECDSA-P-521-SHA-512" => Some((
            "ECDSA-P-521-SHA-512".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10045.4.3.4",
                primitive: "signature",
                parameter_set: Some("521"),
                functions: &["sign", "verify"],
                classical_security_level: Some(256),
                nist_quantum_security_level: Some(0),
            },
        )),
        "SHA1WITHDSA" | "DSA-SHA-1" => Some((
            "DSA-SHA-1".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.10040.4.3",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "SHA224WITHDSA" | "DSA-SHA-224" => Some((
            "DSA-SHA-224".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.1",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),
        "SHA256WITHDSA" | "DSA-SHA-256" => Some((
            "DSA-SHA-256".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.2",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(0),
            },
        )),

        // SHA-3 (Keccak)
        "SHA3-224" => Some((
            "SHA3-224".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.7",
                primitive: "hash",
                parameter_set: Some("224"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SHA3-256" => Some((
            "SHA3-256".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.8",
                primitive: "hash",
                parameter_set: Some("256"),
                functions: &["digest"],
                classical_security_level: Some(128),
                nist_quantum_security_level: Some(2),
            },
        )),
        "SHA3-384" => Some((
            "SHA3-384".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.9",
                primitive: "hash",
                parameter_set: Some("384"),
                functions: &["digest"],
                classical_security_level: Some(192),
                nist_quantum_security_level: Some(4),
            },
        )),
        "SHA3-512" => Some((
            "SHA3-512".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.10",
                primitive: "hash",
                parameter_set: Some("512"),
                functions: &["digest"],
                classical_security_level: Some(256),
                nist_quantum_security_level: Some(5),
            },
        )),
        "SHAKE128" => Some((
            "SHAKE128".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.11",
                primitive: "xof",
                parameter_set: Some("128"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SHAKE256" => Some((
            "SHAKE256".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.2.12",
                primitive: "xof",
                parameter_set: Some("256"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),

        // Others
        "WHIRLPOOL" => Some((
            "WHIRLPOOL".to_string(),
            CryptoType::Algorithm {
                oid: "1.0.10118.3.0.55",
                primitive: "hash",
                parameter_set: Some("512"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "BLAKE2B" | "BLAKE2B-512" => Some((
            "BLAKE2B".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.6.1.4.1.1722.12.2.1.16",
                primitive: "hash",
                parameter_set: Some("512"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "BLAKE2B-160" => Some((
            "BLAKE2B-160".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.6.1.4.1.1722.12.2.1.5",
                primitive: "hash",
                parameter_set: Some("160"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "BLAKE2B-256" => Some((
            "BLAKE2B-256".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.6.1.4.1.1722.12.2.1.8",
                primitive: "hash",
                parameter_set: Some("256"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "BLAKE2B-384" => Some((
            "BLAKE2B-384".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.6.1.4.1.1722.12.2.1.12",
                primitive: "hash",
                parameter_set: Some("384"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "BLAKE2S-160" => Some((
            "BLAKE2S-160".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.6.1.4.1.1722.12.2.2.5",
                primitive: "hash",
                parameter_set: Some("160"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "BLAKE2S" | "BLAKE2S-256" => Some((
            "BLAKE2S".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.6.1.4.1.1722.12.2.2.8",
                primitive: "hash",
                parameter_set: Some("256"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SM3" => Some((
            "SM3".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.156.10197.1.401",
                primitive: "hash",
                parameter_set: Some("256"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "GOST-3411" | "GOST3411" => Some((
            "GOST-3411".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.643.2.2.9",
                primitive: "hash",
                parameter_set: Some("256"),
                functions: &["digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),

        // =========================================================
        // MAC (Message Authentication Codes)
        // =========================================================
        "CMAC" => Some((
            "CMAC".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "mac",
                parameter_set: None,
                functions: &["tag"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "HMACRIPEMD160" | "HMAC-RIPEMD160" | "HMAC-RIPEMD-160" => Some((
            "HMAC-RIPEMD-160".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.6.1.5.5.8.1.4",
                primitive: "mac",
                parameter_set: Some("160"),
                functions: &["tag"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        // The tag is 64 or 128 bits (`SipHash128`): the name does not say which.
        "SIPHASH" | "SIPHASH-2-4" => Some((
            "SipHash".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "mac",
                parameter_set: None,
                functions: &["tag"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "HMACMD5" | "HMAC-MD5" => Some((
            "HMAC-MD5".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.6.1.5.5.8.1.1",
                primitive: "mac",
                parameter_set: Some("128"),
                functions: &["tag", "digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "HMACSHA1" | "HMAC-SHA1" | "HS1" | "HMAC-SHA-1" => Some((
            "HMAC-SHA-1".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.2.7",
                primitive: "mac",
                parameter_set: Some("160"),
                functions: &["tag", "digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "HMACSHA224" | "HMAC-SHA224" | "HMAC-SHA-224" => Some((
            "HMAC-SHA-224".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.2.8",
                primitive: "mac",
                parameter_set: Some("224"),
                functions: &["tag", "digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "HMACSHA256" | "HMAC-SHA256" | "HS256" | "HMAC-SHA-256" => Some((
            "HMAC-SHA-256".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.2.9",
                primitive: "mac",
                parameter_set: Some("256"),
                functions: &["tag", "digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "HMACSHA384" | "HMAC-SHA384" | "HS384" | "HMAC-SHA-384" => Some((
            "HMAC-SHA-384".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.2.10",
                primitive: "mac",
                parameter_set: Some("384"),
                functions: &["tag", "digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "HMACSHA512" | "HMAC-SHA512" | "HS512" | "HMAC-SHA-512" => Some((
            "HMAC-SHA-512".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.2.11",
                primitive: "mac",
                parameter_set: Some("512"),
                functions: &["tag", "digest"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "POLY1305" => Some((
            "POLY1305".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "mac",
                parameter_set: Some("128"),
                functions: &["tag"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),

        // =========================================================
        // POST-QUANTUM CRYPTOGRAPHY (PQC)
        // =========================================================
        // ML-KEM — NIST FIPS 203 (final, 2024). OIDs: 2.16.840.1.101.3.4.4.x
        "KYBER" | "KYBER512" | "KYBER768" | "KYBER1024" | "CRYSTALS-KYBER" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "kem",
                parameter_set: None,
                functions: &["encapsulate", "decapsulate"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "FALCON" | "SPHINCS+" | "SPHINCS" | "DILITHIUM" | "DILITHIUM2" | "DILITHIUM3"
        | "DILITHIUM5" | "CRYSTALS-DILITHIUM" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "ML-KEM" | "MLKEM" => Some((
            "ML-KEM".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "kem",
                parameter_set: None,
                functions: &["encapsulate", "decapsulate"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "ML-KEM-512" | "MLKEM512" => Some((
            "ML-KEM-512".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.4.1",
                primitive: "kem",
                parameter_set: Some("512"),
                functions: &["encapsulate", "decapsulate"],
                classical_security_level: None,
                nist_quantum_security_level: Some(1),
            },
        )),
        "ML-KEM-768" | "MLKEM768" => Some((
            "ML-KEM-768".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.4.2",
                primitive: "kem",
                parameter_set: Some("768"),
                functions: &["encapsulate", "decapsulate"],
                classical_security_level: None,
                nist_quantum_security_level: Some(3),
            },
        )),
        "ML-KEM-1024" | "MLKEM1024" => Some((
            "ML-KEM-1024".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.4.3",
                primitive: "kem",
                parameter_set: Some("1024"),
                functions: &["encapsulate", "decapsulate"],
                classical_security_level: None,
                nist_quantum_security_level: Some(5),
            },
        )),

        // ML-DSA — NIST FIPS 204 (final, 2024). OIDs: 2.16.840.1.101.3.4.3.17/18/19
        "ML-DSA" | "MLDSA" => Some((
            "ML-DSA".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "ML-DSA-44-WITH-SHA512" => Some((
            "ML-DSA-44-with-SHA512".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.32",
                primitive: "signature",
                parameter_set: Some("44"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(2),
            },
        )),
        "ML-DSA-44" | "MLDSA44" => Some((
            "ML-DSA-44".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.17",
                primitive: "signature",
                parameter_set: Some("44"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(2),
            },
        )),
        "ML-DSA-65-WITH-SHA512" => Some((
            "ML-DSA-65-with-SHA512".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.33",
                primitive: "signature",
                parameter_set: Some("65"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(3),
            },
        )),
        "ML-DSA-65" | "MLDSA65" => Some((
            "ML-DSA-65".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.18",
                primitive: "signature",
                parameter_set: Some("65"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(3),
            },
        )),
        "ML-DSA-87-WITH-SHA512" => Some((
            "ML-DSA-87-with-SHA512".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.34",
                primitive: "signature",
                parameter_set: Some("87"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(5),
            },
        )),
        "ML-DSA-87" | "MLDSA87" => Some((
            "ML-DSA-87".to_string(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.19",
                primitive: "signature",
                parameter_set: Some("87"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(5),
            },
        )),

        // SLH-DSA — NIST FIPS 205 (final, 2024)
        "SLH-DSA-SHA2-128S" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.20",
                primitive: "signature",
                parameter_set: Some("SHA2-128S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(1),
            },
        )),
        "HASH-SLH-DSA-SHA2-128S-WITH-SHA256" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.35",
                primitive: "signature",
                parameter_set: Some("SHA2-128S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(1),
            },
        )),
        "SLH-DSA-SHA2-128F" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.21",
                primitive: "signature",
                parameter_set: Some("SHA2-128F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(1),
            },
        )),
        "HASH-SLH-DSA-SHA2-128F-WITH-SHA256" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.36",
                primitive: "signature",
                parameter_set: Some("SHA2-128F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(1),
            },
        )),
        "SLH-DSA-SHA2-192S" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.22",
                primitive: "signature",
                parameter_set: Some("SHA2-192S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(3),
            },
        )),
        "HASH-SLH-DSA-SHA2-192S-WITH-SHA512" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.37",
                primitive: "signature",
                parameter_set: Some("SHA2-192S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(3),
            },
        )),
        "SLH-DSA-SHA2-192F" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.23",
                primitive: "signature",
                parameter_set: Some("SHA2-192F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(3),
            },
        )),
        "HASH-SLH-DSA-SHA2-192F-WITH-SHA512" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.38",
                primitive: "signature",
                parameter_set: Some("SHA2-192F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(3),
            },
        )),
        "SLH-DSA-SHA2-256S" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.24",
                primitive: "signature",
                parameter_set: Some("SHA2-256S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(5),
            },
        )),
        "HASH-SLH-DSA-SHA2-256S-WITH-SHA512" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.39",
                primitive: "signature",
                parameter_set: Some("SHA2-256S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(5),
            },
        )),
        "SLH-DSA-SHA2-256F" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.25",
                primitive: "signature",
                parameter_set: Some("SHA2-256F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(5),
            },
        )),
        "HASH-SLH-DSA-SHA2-256F-WITH-SHA512" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.40",
                primitive: "signature",
                parameter_set: Some("SHA2-256F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(5),
            },
        )),
        "SLH-DSA-SHAKE-128S" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.26",
                primitive: "signature",
                parameter_set: Some("SHAKE-128S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(1),
            },
        )),
        "HASH-SLH-DSA-SHAKE-128S-WITH-SHAKE128" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.41",
                primitive: "signature",
                parameter_set: Some("SHAKE-128S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(1),
            },
        )),
        "SLH-DSA-SHAKE-128F" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.27",
                primitive: "signature",
                parameter_set: Some("SHAKE-128F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(1),
            },
        )),
        "HASH-SLH-DSA-SHAKE-128F-WITH-SHAKE128" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.42",
                primitive: "signature",
                parameter_set: Some("SHAKE-128F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(1),
            },
        )),
        "SLH-DSA-SHAKE-192S" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.28",
                primitive: "signature",
                parameter_set: Some("SHAKE-192S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(3),
            },
        )),
        "HASH-SLH-DSA-SHAKE-192S-WITH-SHAKE256" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.43",
                primitive: "signature",
                parameter_set: Some("SHAKE-192S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(3),
            },
        )),
        "SLH-DSA-SHAKE-192F" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.29",
                primitive: "signature",
                parameter_set: Some("SHAKE-192F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(3),
            },
        )),
        "HASH-SLH-DSA-SHAKE-192F-WITH-SHAKE256" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.44",
                primitive: "signature",
                parameter_set: Some("SHAKE-192F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(3),
            },
        )),
        "SLH-DSA-SHAKE-256S" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.30",
                primitive: "signature",
                parameter_set: Some("SHAKE-256S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(5),
            },
        )),
        "HASH-SLH-DSA-SHAKE-256S-WITH-SHAKE256" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.45",
                primitive: "signature",
                parameter_set: Some("SHAKE-256S"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(5),
            },
        )),
        "SLH-DSA-SHAKE-256F" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.31",
                primitive: "signature",
                parameter_set: Some("SHAKE-256F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(5),
            },
        )),
        "HASH-SLH-DSA-SHAKE-256F-WITH-SHAKE256" => Some((
            clean_name.into(),
            CryptoType::Algorithm {
                oid: "2.16.840.1.101.3.4.3.46",
                primitive: "signature",
                parameter_set: Some("SHAKE-256F"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: Some(5),
            },
        )),
        "SLH-DSA" | "SLHDSA" => Some((
            "SLH-DSA".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "signature",
                parameter_set: None,
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),

        // =========================================================
        // KEY DERIVATION FUNCTIONS (KDF)
        // =========================================================
        "HKDF" | "HKDFHMAC" => Some((
            "HKDF".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "kdf",
                parameter_set: None,
                functions: &["keyderive"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SUNTLS12PRF" => Some((
            "TLS12-PRF".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "kdf",
                parameter_set: None,
                functions: &["keyderive"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SUNTLSPRF" => Some((
            "TLS1-PRF".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "kdf",
                parameter_set: None,
                functions: &["keyderive"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "PBKDF2" | "PBKDF2HMAC" => Some((
            "PBKDF2".to_string(),
            CryptoType::Algorithm {
                oid: "1.2.840.113549.1.5.12",
                primitive: "kdf",
                parameter_set: None,
                functions: &["keyderive"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SCRYPT" => Some((
            "scrypt".to_string(),
            CryptoType::Algorithm {
                oid: "1.3.6.1.4.1.11591.4.11",
                primitive: "kdf",
                parameter_set: None,
                functions: &["keyderive"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "BCRYPT" | "BCRYPTPASSWORDENCODER" => Some((
            "bcrypt".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "kdf",
                parameter_set: None,
                functions: &["keyderive"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        // Argon2 (RFC 9106)
        "ARGON2" | "ARGON2ID" => Some((
            "Argon2id".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "kdf",
                parameter_set: None,
                functions: &["keyderive"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "ARGON2D" => Some((
            "Argon2d".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "kdf",
                parameter_set: None,
                functions: &["keyderive"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "ARGON2I" => Some((
            "Argon2i".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "kdf",
                parameter_set: None,
                functions: &["keyderive"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        // SP 800-108 Counter Mode KDF
        "KBKDF" | "KBKDFHMAC" => Some((
            "KBKDF".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "kdf",
                parameter_set: None,
                functions: &["keyderive"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),

        // =========================================================
        // RANDOM NUMBER GENERATORS
        // =========================================================
        // NIST SP 800-90A SHA-256 DRBG OID
        "SECURERANDOM" => Some((
            "SecureRandom".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "drbg",
                parameter_set: None,
                functions: &["generate"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SHA1PRNG" => Some((
            "SHA1PRNG".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "drbg",
                parameter_set: None,
                functions: &["generate"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        // =========================================================
        // JAVA SPECIFIC PROVIDERS
        // =========================================================
        "SUNEC" => Some((
            "SUNEC".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "pke",
                parameter_set: Some("256"),
                functions: &["sign", "verify"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "SUNJCE" => Some((
            "SUNJCE".to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "pke",
                parameter_set: None,
                functions: &["sign", "verify", "encrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),
        "PBEWITHSHAAND128BITAES-CBC-BC" | "PBEWITHSHA1ANDDESEDE" => Some((
            clean_name.to_string(),
            CryptoType::Algorithm {
                oid: "",
                primitive: "block-cipher",
                parameter_set: None,
                functions: &["encrypt", "decrypt"],
                classical_security_level: None,
                nist_quantum_security_level: None,
            },
        )),

        // =========================================================
        // RELATED CRYPTO MATERIAL
        // =========================================================
        "PRIVATEKEY" | "RSAPRIVATEKEY" => Some((
            clean_name.to_string(),
            CryptoType::Material {
                type_: "private-key",
            },
        )),
        "SECRETKEY" => Some((
            clean_name.to_string(),
            CryptoType::Material {
                type_: "secret-key",
            },
        )),
        "KEY" | "KEYPAIR" => Some((
            clean_name.to_string(),
            CryptoType::Material { type_: "key" },
        )),
        "X509CERTIFICATE" | "CERTIFICATE" | "CERT" => Some((
            clean_name.to_string(),
            CryptoType::Material {
                type_: "certificate",
            },
        )),
        "RSAPUBLICKEY" | "PUBLICKEY" => Some((
            clean_name.to_string(),
            CryptoType::Material {
                type_: "public-key",
            },
        )),

        _ => None,
    }?;
    Some(CatalogEntry {
        registry_name,
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(name: &str) -> Option<String> {
        lookup_algorithm(name)
            .unwrap_or_else(|| panic!("{name} is not in the catalog"))
            .1
            .into_properties()
            .oid
    }

    #[test]
    fn oids_name_the_algorithm_they_are_attached_to() {
        // Fortezza Skipjack (RFC 2876); `1.3.14.3.2.17` is the OIW Triple DES.
        assert_eq!(oid("SKIPJACK").as_deref(), Some("2.16.840.1.101.2.1.1.4"));
        // The GNU arc for Serpent; `1.3.6.1.4.1.11591.12.2` is the Tiger/192 hash.
        assert_eq!(oid("SERPENT").as_deref(), Some("1.3.6.1.4.1.11591.13.2"));
        // id-ecMQV (RFC 5480); `1.3.132.1.15` is an arc of one-pass MQV schemes with a KDF.
        assert_eq!(oid("ECMQV").as_deref(), Some("1.3.132.1.13"));
    }

    #[test]
    fn algorithms_without_a_registered_oid_have_none() {
        // These carried the OID of another algorithm, a digest variant the name does not
        // state, or an unregistered arc.
        for name in [
            "RC6", "XSALSA20", "ECIES", "HKDF", "BCRYPT", "ARGON2ID", "ARGON2D", "ARGON2I",
            "KBKDF", "SUNEC", "SUNJCE",
        ] {
            assert_eq!(oid(name), None, "{name}");
        }
    }
}
