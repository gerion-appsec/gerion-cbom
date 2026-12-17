// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! JVM algorithm names: JCA-style algorithm strings (`AES/GCM/NoPadding`, `SHA256withRSA`,
//! `PBKDF2WithHmacSHA256`), JCA curve names, liboqs-java mechanism names and the role of an
//! unresolved JCA factory argument.
//!
//! Pure functions. `parse_jca_string` is lenient about spelling, so a handler that knows the
//! exact algorithm should look it up in the catalog instead (substring normalisation would turn
//! `CMAC-AES` into a plain block cipher). Python handlers and the material readers use it as
//! well, through the public `crate::utils::parse_jca_string` re-export.

use crate::catalog::{CryptoType, lookup_algorithm, registry_entry};
use crate::model::{AlgorithmProperties, CryptoProperties};

/// The canonical catalog name and `CycloneDX` crypto properties of a JCA-style algorithm string
/// (`algorithm[/mode[/padding]]`, case-insensitive, surrounding quotes ignored).
///
/// A recognised base name gets the catalog entry with the mode and padding of the string. An
/// unrecognised name of at least three characters is returned upper-cased with the `unknown`
/// primitive; shorter strings and JCA provider names (`BC`, `SunJCE`) give `None`.
pub fn parse_jca_string(raw_algo: &str) -> Option<(String, CryptoProperties)> {
    let clean = raw_algo
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_uppercase()
        // `SHA512/256withRSA`, `HmacSHA512/224`: the truncated digest, not a mode.
        .replace("SHA512/", "SHA-512/");
    // `SHA256withECDSAinP1363Format` only changes how the signature is encoded.
    let clean = clean
        .strip_suffix("INP1363FORMAT")
        .map_or_else(|| clean.clone(), str::to_owned);

    if let Some(hash) = clean.strip_prefix("PBKDF2WITHHMAC")
        && !hash.is_empty()
    {
        let (_, entry) = lookup_algorithm("PBKDF2")?;
        return Some((
            format!("PBKDF2-{}", lookup_algorithm(hash)?.0),
            build_props(entry, &[]),
        ));
    }
    if clean == "RSASSA-PSS" || clean == "RSASSAPSS" {
        let (_, entry) = lookup_algorithm("RSASSAPSS")?;
        return Some(("RSASSA-PSS".into(), build_props(entry, &[])));
    }
    if clean == "OAEP" {
        let (_, entry) = lookup_algorithm("RSA-OAEP")?;
        return Some(("RSA-OAEP".into(), build_props(entry, &[])));
    }
    // `SHA256withRSA/PSS` (Bouncy Castle) is RSASSA-PSS over that digest.
    if let Some((hash, "RSA/PSS" | "RSAANDMGF1")) = clean.split_once("WITH")
        && let Some((digest, _)) = lookup_algorithm(hash)
    {
        let (_, entry) = lookup_algorithm("RSASSAPSS")?;
        return Some((format!("RSA-PSS-{digest}"), build_props(entry, &[])));
    }
    if let Some(digest) = clean
        .strip_prefix("HMAC")
        .filter(|digest| digest.starts_with("SHA-512/"))
        && let Some((digest, _)) = lookup_algorithm(digest)
    {
        let mut props = build_props(lookup_algorithm("HMACSHA512")?.1, &[]);
        props.oid = None;
        props
            .algorithm_properties
            .as_mut()?
            .parameter_set_identifier = None;
        return Some((format!("HMAC-{digest}"), props));
    }
    // `AESCMAC`, `DESedeCMAC`: CMAC over that cipher, which a substring match would take for
    // the cipher itself.
    if let Some(cipher) = clean.strip_suffix("CMAC").filter(|c| !c.is_empty())
        && let Some((cipher, _)) = lookup_algorithm(cipher.trim_end_matches('-'))
    {
        let (_, entry) = lookup_algorithm("CMAC")?;
        let cipher = cipher.split('-').next().unwrap_or(&cipher).to_owned();
        return Some((format!("CMAC-{cipher}"), build_props(entry, &[])));
    }
    // `HmacPBESHA256`: HMAC with a PKCS #12 password-derived key.
    if let Some(digest) = clean.strip_prefix("HMACPBE")
        && let Some((name, entry)) = lookup_algorithm(&format!("HMAC{digest}"))
    {
        return Some((name, build_props(entry, &[])));
    }
    if clean == "HSS/LMS" {
        let (name, entry) = lookup_algorithm(&clean)?;
        return Some((name, build_props(entry, &[])));
    }
    if let Some((hash, scheme)) = clean.split_once("WITH")
        && matches!(scheme, "DSA" | "ECDSA" | "RSA")
        && lookup_algorithm(hash).is_some()
    {
        if let Some((name, entry)) = lookup_algorithm(&clean) {
            return Some((name, build_props(entry, &[])));
        }
        let mut props = build_props(lookup_algorithm("DSA")?.1, &[]);
        props.oid = None;
        props.algorithm_properties.as_mut()?.crypto_functions =
            vec!["sign".into(), "verify".into()];
        // The registry spelling: `ECDSA-SHA3-256`, `DSA-SHA-256`, `RSA-PKCS1-1.5-SHA3-256`.
        let digest = lookup_algorithm(hash)?.0;
        let name = match scheme {
            "RSA" => format!("RSA-PKCS1-1.5-{digest}"),
            _ => format!("{scheme}-{digest}"),
        };
        return Some((name, props));
    }
    if let Some(hash) = clean.strip_prefix("HMACSHA3-")
        && matches!(hash, "224" | "256" | "384" | "512")
    {
        let mut props = build_props(lookup_algorithm("HMACSHA256")?.1, &[]);
        props.oid = None;
        props
            .algorithm_properties
            .as_mut()?
            .parameter_set_identifier = None;
        return Some((format!("HMAC-SHA3-{hash}"), props));
    }
    if let Some(scheme) = clean.strip_prefix("PBEWITH") {
        // `PBEWith<digest>And<cipher>`: password-based encryption with that cipher.
        let props = registry_entry(&clean).map_or_else(
            || {
                let cipher = scheme.rsplit("AND").next().unwrap_or(scheme);
                let mut props = unknown_algorithm();
                let primitive = if cipher.contains("RC4") {
                    "stream-cipher"
                } else if ["AES", "DES", "RC2", "TWOFISH", "CAMELLIA"]
                    .iter()
                    .any(|c| cipher.contains(c))
                {
                    "block-cipher"
                } else {
                    "unknown"
                };
                props.algorithm_properties.as_mut()?.primitive = Some(primitive.into());
                Some(props)
            },
            |entry| Some(entry.kind.into_properties()),
        )?;
        return Some((raw_algo.trim().trim_matches(['\'', '"']).into(), props));
    }
    if let Some(bits) = clean.strip_prefix("RSA-OAEP-")
        && matches!(bits, "256" | "384" | "512")
    {
        return Some((
            format!("RSA-OAEP-SHA-{bits}"),
            lookup_algorithm("RSA-OAEP")?.1.into_properties(),
        ));
    }
    // Ignore blacklist
    if [
        "BC",
        "SUN",
        "RANDOM",
        "DEFAULT",
        "SUNMSCAPI",
        "SUNJCE_PROVIDER",
        "SUNJCE",
    ]
    .contains(&clean.as_str())
    {
        return None;
    }

    // 1. First attempt: Direct Lookup
    let parts: Vec<&str> = clean.split('/').collect();
    let base_name = parts[0];

    if matches!(clean.as_str(), "SHA-512/224" | "SHA-512/256") {
        let (name, entry) = lookup_algorithm(&clean)?;
        return Some((name, build_props(entry, &[])));
    }

    // Check catalog directly
    if let Some(entry) = registry_entry(base_name) {
        let props = build_props(entry.kind, &parts);
        let mut registry_name = entry.registry_name;
        if registry_name.starts_with("AES")
            && let Some(mode) = parts.get(1)
        {
            registry_name = format!("{registry_name}-{mode}");
        }
        if registry_name == "RSA"
            && let Some(padding) = parts.get(2).filter(|p| p.starts_with("OAEP"))
        {
            registry_name = "RSA-OAEP".into();
            if let Some((hash, _)) = padding
                .strip_prefix("OAEPWITH")
                .and_then(|p| p.split_once("ANDMGF1"))
                && let Some((digest, _)) = lookup_algorithm(hash)
            {
                registry_name = format!("RSA-OAEP-{digest}");
            }
            let props = build_props(lookup_algorithm("RSA-OAEP")?.1, &parts);
            return Some((registry_name, props));
        }
        if registry_name == "RSA" && parts.get(2) == Some(&"PKCS1PADDING") {
            registry_name = "RSA-PKCS1-1.5".into();
        }
        return Some((registry_name, props));
    }

    // 2. Second attempt: Composite Names (Java style)
    let effective_algo = if clean.contains("AES") {
        if clean.contains("256") {
            "AES-256"
        } else if clean.contains("192") {
            "AES-192"
        } else {
            "AES"
        }
    } else if clean.contains("RSA") {
        "RSA"
    } else if clean.contains("CHACHA") {
        "CHACHA20"
    } else if clean.contains("WITH") {
        let splits: Vec<&str> = clean.split("WITH").collect();
        // Usually "DigestWITHKey" -> Key is the main algo (index 1), e.g. SHA1withRSA -> RSA
        if let Some(right) = splits.get(1) {
            right.split("AND").next().unwrap_or(right)
        } else {
            splits[0]
        }
    } else {
        base_name
    };

    // 3. Final Lookup with cleaned name
    if let Some((canonical_name, crypto_type)) = lookup_algorithm(effective_algo) {
        return Some((canonical_name, build_props(crypto_type, &parts)));
    }

    // If still not found, return Generic/Unknown but with the cleaned name
    (clean.len() >= 3).then(|| (clean, unknown_algorithm()))
}

fn unknown_algorithm() -> CryptoProperties {
    CryptoProperties {
        asset_type: "algorithm".into(),
        oid: None,
        algorithm_properties: Some(AlgorithmProperties {
            primitive: Some("unknown".into()),
            ..Default::default()
        }),
        related_crypto_material_properties: None,
        protocol_properties: None,
        certificate_properties: None,
    }
}

// Helper to construct the struct to avoid code duplication
fn build_props(crypto_type: CryptoType, parts: &[&str]) -> CryptoProperties {
    let mut props = crypto_type.into_properties();
    if let Some(algo) = props.algorithm_properties.as_mut() {
        algo.mode = parts.get(1).map(|mode| match *mode {
            "CBC" | "ECB" | "CCM" | "GCM" | "CFB" | "OFB" | "CTR" => mode.to_lowercase(),
            _ => "other".to_string(),
        });
        algo.padding = parts.get(2).map(|padding| {
            match *padding {
                "NOPADDING" => "raw",
                "PKCS5PADDING" => "pkcs5",
                "PKCS7PADDING" => "pkcs7",
                "PKCS1PADDING" => "pkcs1v15",
                p if p.starts_with("OAEP") && p.ends_with("PADDING") => "oaep",
                _ => "other",
            }
            .to_string()
        });
        // Block ciphers used in an AEAD mode are classified as "ae"
        if algo.primitive.as_deref() == Some("block-cipher")
            && matches!(
                parts.get(1).copied(),
                Some("GCM" | "CCM" | "OCB" | "EAX" | "SIV")
            )
        {
            algo.primitive = Some("ae".to_string());
        }
    }
    props
}

pub(super) fn normalize_jca_curve(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "secp192r1" | "prime192v1" | "p-192" | "p192" | "nistp192" => Some("nist/P-192"),
        "secp224r1" | "p-224" | "p224" | "nistp224" => Some("nist/P-224"),
        "secp256r1" | "prime256v1" | "p-256" | "p256" | "nistp256" => Some("nist/P-256"),
        "secp384r1" | "p-384" | "p384" | "nistp384" => Some("nist/P-384"),
        "secp521r1" | "p-521" | "p521" | "nistp521" => Some("nist/P-521"),
        "secp256k1" => Some("secg/secp256k1"),
        _ => None,
    }
}

pub(super) fn curve_classical_level(curve: &str) -> Option<u16> {
    match curve {
        "nist/P-256" | "secg/secp256k1" => Some(128),
        "nist/P-384" => Some(192),
        "nist/P-521" => Some(256),
        "nist/P-224" => Some(112),
        "nist/P-192" => Some(96),
        _ => None,
    }
}

pub(super) fn normalize_liboqs_name(raw: &str) -> Option<(String, &'static str)> {
    let clean = raw.trim().replace('_', "-").to_ascii_uppercase();
    if let Some((canonical, kind)) = lookup_algorithm(&clean)
        && let crate::catalog::CryptoType::Algorithm { primitive, .. } = kind
    {
        return Some((canonical, primitive));
    }
    // Map liboqs SLH_DSA_PURE_* naming to NIST FIPS 205 SLH-DSA-* names.
    if let Some(rest) = clean.strip_prefix("SLH-DSA-PURE-")
        && let Some((canonical, kind)) = lookup_algorithm(&format!("SLH-DSA-{rest}"))
        && let crate::catalog::CryptoType::Algorithm { primitive, .. } = kind
    {
        return Some((canonical, primitive));
    }
    None
}

/// Name role, `CycloneDX` primitive and implied function of an unresolved JCA factory call.
pub(super) fn jca_unresolved_role(
    class: &str,
) -> Option<(&'static str, &'static str, Option<&'static str>)> {
    Some(match class {
        "Cipher" => ("cipher", "unknown", None),
        "MessageDigest" => ("hash", "hash", None),
        "Mac" => ("mac", "mac", None),
        "Signature" => ("signature", "signature", None),
        "KeyGenerator" => ("key-generator", "unknown", Some("keygen")),
        "KeyPairGenerator" => ("key-pair-generator", "unknown", Some("keygen")),
        "KeyFactory" => ("key-factory", "unknown", None),
        "SecretKeyFactory" => ("secret-key-factory", "unknown", None),
        "KeyAgreement" => ("key-agreement", "key-agree", None),
        "SecureRandom" => ("random", "drbg", Some("generate")),
        "AlgorithmParameters" => ("algorithm-parameters", "unknown", None),
        "SSLContext" => ("protocol", "unknown", None),
        _ => return None,
    })
}
