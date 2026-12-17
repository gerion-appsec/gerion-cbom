// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Material naming, algorithm specialisation and per-schema normalisation.
//!
//! `material_name` names key material after its algorithm and size,
//! `specialize_linked_algorithms` splits an algorithm occurrence into one variant per key
//! size of the materials linked to it, and `normalize_algorithm_for_version` fills family,
//! mode and quantum-security fields and adapts them to `CycloneDX` 1.6 or 1.7. Position:
//! called by `resolve` after linking, before merging.

use std::collections::BTreeMap;

use crate::finding::{Confidence, Finding};
use crate::options::CycloneDxVersion;

use super::resolve::{AlgoOccurrence, MaterialOccurrence};

/// The name of a key of `bits` bits for `algorithm`, without repeating a size that the
/// algorithm's name already states (`RSA-2048`, `AES-256-GCM`, `HMAC-SHA-256`).
pub(super) fn material_name(algorithm: &str, bits: u32) -> String {
    let size = bits.to_string();
    let sized_aes = algorithm
        .strip_prefix("AES-")
        .is_some_and(|rest| rest.split('-').next() == Some(&size));
    // The curve in `EC-P-256` or `EC-secp256k1` gives the size.
    let on_curve = algorithm.starts_with("EC-");
    if sized_aes || on_curve || algorithm.ends_with(&format!("-{bits}")) {
        algorithm.into()
    } else {
        format!("{algorithm}-{bits}")
    }
}

/// Put the curve in the name of an elliptic-curve algorithm (`EC-P-256`, `ECDSA-P-256-SHA-256`),
/// so that two curves are two names. Runs after the keys are linked, because a key finds its
/// algorithm by the name it was emitted with.
pub(super) fn name_curves(algorithms: &mut [AlgoOccurrence]) {
    for algorithm in algorithms {
        let Some(curve) = algorithm.identity.curve.as_deref() else {
            continue;
        };
        // `nist/P-256`, `secg/secp256k1`, `brainpool/brainpoolP256r1`.
        let curve = curve.rsplit('/').next().unwrap_or(curve);
        let name = &algorithm.identity.name;
        let (scheme, rest) = name.split_once('-').unwrap_or((name, ""));
        if !matches!(scheme, "EC" | "ECDSA" | "ECDH" | "ECIES") || rest.starts_with(curve) {
            continue;
        }
        let named = if rest.is_empty() {
            format!("{scheme}-{curve}")
        } else {
            format!("{scheme}-{curve}-{rest}")
        };
        algorithm.identity.name.clone_from(&named);
        algorithm.finding.name = named;
    }
}

pub(super) fn specialize_linked_algorithms(
    algorithms: &mut Vec<AlgoOccurrence>,
    materials: &[MaterialOccurrence],
    links: &mut [Option<(usize, bool)>],
) {
    // One source expression may be the nearest candidate for keys of several sizes.
    let mut variants = BTreeMap::<usize, BTreeMap<Option<u32>, Vec<usize>>>::new();
    for (index, (material, link)) in materials.iter().zip(links.iter()).enumerate() {
        if let Some((algorithm, _)) = link {
            variants
                .entry(*algorithm)
                .or_default()
                .entry(material.size)
                .or_default()
                .push(index);
        }
    }
    for (original, sizes) in variants {
        let template = algorithms[original].clone();
        let mut targets = BTreeMap::new();
        for (size, material_indices) in sizes {
            let mut variant = template.clone();
            if let Some(size) = size {
                variant.finding.apply_key_size(size);
                variant.identity.name.clone_from(&variant.finding.name);
                variant.identity.parameter_set = variant
                    .finding
                    .properties
                    .as_ref()
                    .and_then(|p| p.algorithm_properties.as_ref())
                    .and_then(|p| p.parameter_set_identifier.clone());
                if variant.identity != template.identity
                    && material_indices
                        .iter()
                        .all(|index| links[*index].is_some_and(|(_, direct)| !direct))
                {
                    variant.finding.location.confidence = Confidence::Proximity;
                }
            }
            let target = if let Some(target) = targets.get(&variant.identity) {
                *target
            } else {
                let target = if targets.is_empty() {
                    original
                } else {
                    algorithms.len()
                };
                targets.insert(variant.identity.clone(), target);
                if target == original {
                    algorithms[original] = variant;
                } else {
                    algorithms.push(variant);
                }
                target
            };
            for index in material_indices {
                if let Some((ref mut algorithm, _)) = links[index] {
                    *algorithm = target;
                }
            }
        }
    }
}

/// The curve that the name of an ECDSA scheme states (`ECDSA-P-256-SHA-256`).
fn named_curve(name: &str) -> Option<&'static str> {
    let rest = name.strip_prefix("ECDSA-")?;
    [
        ("P-256", "nist/P-256"),
        ("P-384", "nist/P-384"),
        ("P-521", "nist/P-521"),
        ("secp256k1", "secg/secp256k1"),
    ]
    .into_iter()
    .find_map(|(prefix, curve)| rest.starts_with(prefix).then_some(curve))
}

/// The block modes that a registry name may carry, in their name spelling.
const NAMED_MODES: &[&str] = &["ECB", "CBC", "GCM", "CCM", "CTR", "CFB", "OFB"];

/// Whether the `CycloneDX` registry name of a block-cipher family carries the mode, and then
/// whether it also carries the padding (`AES[-128][-CBC][-{padding}]`, `3DES[-{keyLength}][-{mode}]`).
pub(super) fn block_cipher_name_slots(family: &str) -> Option<bool> {
    match family {
        "AES" | "Blowfish" | "Twofish" | "CAMELLIA" | "ARIA" | "SEED" | "Serpent" | "SM4"
        | "Skipjack" => Some(true),
        "3DES" | "DES" | "IDEA" | "RC2" | "RC5" | "RC6" | "CAST5" | "CAST6" => Some(false),
        _ => None,
    }
}

/// The name spelling of a padding that a name carries. Only a padding that matters for the
/// mode is named: a stream or authenticated mode does not pad.
pub(super) fn named_padding<'a>(mode: Option<&str>, padding: Option<&'a str>) -> Option<&'a str> {
    if !matches!(mode, Some("ecb" | "cbc")) {
        return None;
    }
    match padding? {
        "pkcs5" => Some("PKCS5"),
        "pkcs7" => Some("PKCS7"),
        "raw" => Some("NoPadding"),
        _ => None,
    }
}

/// Add the mode, and the padding when the registry name has room for it, to a block-cipher
/// name, so that two modes or two paddings of one cipher are two names (`3DES-CBC`,
/// `AES-256-CBC-PKCS5`). A mode the name states and the properties do not is copied to them.
fn name_block_cipher(finding: &mut Finding) {
    let Some(algo) = finding
        .properties
        .as_mut()
        .and_then(|p| p.algorithm_properties.as_mut())
        .filter(|algo| algo.primitive.as_deref() != Some("unknown"))
    else {
        return;
    };
    let Some(padding_slot) = crate::family::family(&finding.name).and_then(block_cipher_name_slots)
    else {
        return;
    };
    let name = &mut finding.name;
    if algo.mode.is_none() {
        algo.mode = name
            .split('-')
            .find(|part| NAMED_MODES.contains(part))
            .map(str::to_ascii_lowercase);
    }
    let Some(mode) = algo
        .mode
        .as_deref()
        .map(str::to_ascii_uppercase)
        .filter(|mode| NAMED_MODES.contains(&mode.as_str()))
    else {
        return;
    };
    if !name.split('-').any(|part| part == mode) {
        name.push('-');
        name.push_str(&mode);
    }
    if padding_slot
        && let Some(padding) = named_padding(algo.mode.as_deref(), algo.padding.as_deref())
        && !name.ends_with(&format!("-{padding}"))
    {
        name.push('-');
        name.push_str(padding);
    }
}

/// Names that the `CycloneDX` cryptography registry spells in mixed or lower case, by their
/// upper-case spelling.
const REGISTRY_SPELLINGS: [(&str, &str); 13] = [
    ("BLAKE2B", "BLAKE2b"),
    ("BLAKE2S", "BLAKE2s"),
    ("BLOWFISH", "Blowfish"),
    ("CHACHA20", "ChaCha20"),
    ("ELGAMAL", "ElGamal"),
    ("POLY1305", "Poly1305"),
    ("SERPENT", "Serpent"),
    ("SIPHASH", "SipHash"),
    ("SKIPJACK", "Skipjack"),
    ("TWOFISH", "Twofish"),
    ("WHIRLPOOL", "Whirlpool"),
    ("X25519", "x25519"),
    ("X448", "x448"),
];

/// Spell a name as the registry does, whichever library or spelling the code used:
/// `TWOFISH-CBC` is `Twofish-CBC`, `RSASSA-PSS` (the family) is `RSA-PSS`.
pub(super) fn registry_spelling(name: &str) -> String {
    let upper = name.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("RSASSA-PSS")
        && (rest.is_empty() || rest.starts_with('-'))
    {
        return format!("RSA-PSS{}", &name["RSASSA-PSS".len()..]);
    }
    name.split('-')
        .map(|part| {
            let upper = part.to_ascii_uppercase();
            REGISTRY_SPELLINGS
                .iter()
                .find(|(key, _)| *key == upper)
                .map_or(part, |(_, spelling)| spelling)
        })
        .collect::<Vec<_>>()
        .join("-")
}

pub(super) fn normalize_algorithm_for_version(finding: &mut Finding, version: CycloneDxVersion) {
    finding.name = registry_spelling(&finding.name);
    name_block_cipher(finding);
    if let Some(size) = finding
        .name
        .strip_prefix("AES-")
        .and_then(|s| s.split('-').next()?.parse().ok())
    {
        finding.apply_key_size(size);
    }
    let Some(algo) = finding
        .properties
        .as_mut()
        .and_then(|p| p.algorithm_properties.as_mut())
    else {
        return;
    };
    if algo.elliptic_curve.is_none() {
        algo.elliptic_curve = named_curve(&finding.name).map(str::to_owned);
    }
    if algo.primitive.as_deref() != Some("unknown") {
        let family = crate::family::family(&finding.name);
        if matches!(
            family,
            Some(
                "FFDH"
                    | "DSA"
                    | "ECDH"
                    | "ECDSA"
                    | "EdDSA"
                    | "ElGamal"
                    | "ECIES"
                    | "RSAES-OAEP"
                    | "RSAES-PKCS1"
                    | "RSASSA-PKCS1"
                    | "RSASSA-PSS"
            )
        ) || finding.name.starts_with("RSA-")
        {
            algo.nist_quantum_security_level = Some(0);
        }
        if version == CycloneDxVersion::V1_7 {
            algo.algorithm_family = family.map(str::to_owned);
        }
    }
    if version == CycloneDxVersion::V1_6 {
        algo.curve = algo.elliptic_curve.take();
        if algo.primitive.as_deref() == Some("key-wrap") {
            algo.primitive = Some("other".into());
        }
    }
}
