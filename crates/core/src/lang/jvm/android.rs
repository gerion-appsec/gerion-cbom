// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Android keystore and `AndroidX` Security handlers.
//!
//! - `KeyProperties` constants are the JCA strings they stand for (`KEY_ALGORITHM_AES` is
//!   `"AES"`, `BLOCK_MODE_GCM` is `"GCM"`), so `KeyGenerator.getInstance(KEY_ALGORITHM_AES, …)`
//!   and `"$ALG/$MODE/$PADDING"` resolve like their literals.
//! - A keystore key specification (`KeyGenParameterSpec.Builder`, `KeyProtection.Builder`) is a
//!   [`KeystoreSpec`] value. Its key is reported at the builder and at the mode and padding
//!   constants written in its setters, once the algorithm is known: from the `KeyGenerator` or
//!   `KeyPairGenerator` it initialises, from `setAlgorithmParameterSpec`, or from the mode,
//!   padding and size alone (only AES has GCM and CTR, and a 128, 192 or 256-bit CBC or ECB
//!   key; only RSA has the RSA paddings). Digest constants are their hash.
//! - `AndroidX` Security: the master key (`MasterKey.Builder`, `MasterKeys.getOrCreate`) is an
//!   AES-256-GCM key; the key and value schemes of `EncryptedSharedPreferences` and the file
//!   scheme of `EncryptedFile` are AES-256-SIV, AES-256-GCM and AES-256-GCM with HKDF, each a
//!   keyset (secret key) created where the preferences or the file are built.
//!
//! `jca::java_call_site` and `libraries::library_constant` call these handlers; each returns
//! `None` when the call or constant is not one of these APIs.

use super::names::{normalize_jca_curve, parse_jca_string};
use super::{CallSite, JvmAnalysis, JvmSyntax};
use crate::ecosystem::maven;
use crate::finding::{Confidence, Finding};
use crate::lang::semantic::{CoreAccess, Emission, KeystoreSpec, Value};
use crate::model::CryptoProperties;
use tree_sitter::Node;

/// The package of the Android keystore API.
const KEYSTORE: &str = "android.security.keystore";
/// The package of `AndroidX` Security Crypto.
const ANDROIDX: &str = "androidx.security.crypto";

/// The string value of the `KeyProperties` constant `name` (Android API reference); `None` for
/// the integer constants (purposes, authenticators) and unknown names.
pub(super) fn key_property(name: &str) -> Option<&'static str> {
    Some(match name {
        "KEY_ALGORITHM_AES" => "AES",
        "KEY_ALGORITHM_3DES" => "DESede",
        "KEY_ALGORITHM_EC" => "EC",
        "KEY_ALGORITHM_RSA" => "RSA",
        "KEY_ALGORITHM_XDH" => "XDH",
        "KEY_ALGORITHM_HMAC_SHA1" => "HmacSHA1",
        "KEY_ALGORITHM_HMAC_SHA224" => "HmacSHA224",
        "KEY_ALGORITHM_HMAC_SHA256" => "HmacSHA256",
        "KEY_ALGORITHM_HMAC_SHA384" => "HmacSHA384",
        "KEY_ALGORITHM_HMAC_SHA512" => "HmacSHA512",
        "BLOCK_MODE_ECB" => "ECB",
        "BLOCK_MODE_CBC" => "CBC",
        "BLOCK_MODE_CTR" => "CTR",
        "BLOCK_MODE_GCM" => "GCM",
        "ENCRYPTION_PADDING_NONE" => "NoPadding",
        "ENCRYPTION_PADDING_PKCS7" => "PKCS7Padding",
        "ENCRYPTION_PADDING_RSA_PKCS1" => "PKCS1Padding",
        "ENCRYPTION_PADDING_RSA_OAEP" => "OAEPPadding",
        "SIGNATURE_PADDING_RSA_PKCS1" => "PKCS1",
        "SIGNATURE_PADDING_RSA_PSS" => "PSS",
        "DIGEST_NONE" => "NONE",
        "DIGEST_MD5" => "MD5",
        "DIGEST_SHA1" => "SHA-1",
        "DIGEST_SHA224" => "SHA-224",
        "DIGEST_SHA256" => "SHA-256",
        "DIGEST_SHA384" => "SHA-384",
        "DIGEST_SHA512" => "SHA-512",
        _ => return None,
    })
}

/// JCA transformations with their key size.
type Transformations = &'static [(&'static str, Option<u32>)];

/// The algorithms (JCA transformation and key size) of an `AndroidX` Security scheme constant
/// `Owner.NAME`, with the bits of the keyset it creates; `None` for any other constant.
pub(super) fn androidx_scheme(owner: &str, name: &str) -> Option<(Transformations, u32)> {
    const GCM: &[(&str, Option<u32>)] = &[("AES/GCM/NoPadding", Some(256))];
    Some(match (owner, name) {
        ("KeyScheme" | "PrefValueEncryptionScheme", "AES256_GCM")
        | ("MasterKeys", "AES256_GCM_SPEC") => (GCM, 256),
        // Tink's AES256_SIV keyset holds two 256-bit AES keys (RFC 5297).
        ("PrefKeyEncryptionScheme", "AES256_SIV") => (&[("AES/SIV/NoPadding", Some(256))], 512),
        ("FileEncryptionScheme", "AES256_GCM_HKDF_4KB") => {
            (&[("AES/GCM/NoPadding", Some(256)), ("HKDF", None)], 256)
        }
        _ => return None,
    })
}

/// The JCA family of a key algorithm's canonical name, for the specification's transformation.
fn family_of(name: &str) -> Option<&'static str> {
    match name.split('-').next().unwrap_or(name) {
        "AES" => Some("AES"),
        "3DES" => Some("DESede"),
        "RSA" => Some("RSA"),
        "EC" | "ECDSA" => Some("EC"),
        _ => None,
    }
}

/// The JCA family that the specification alone determines: AES for GCM or CTR, or for CBC or
/// ECB with an AES key size; Triple DES for CBC or ECB with 168 bits; RSA for an RSA padding.
/// `None` when it does not determine one.
fn inferred_family(spec: &KeystoreSpec) -> Option<&'static str> {
    let has_mode = |modes: &[&str]| spec.modes.iter().any(|m| modes.contains(&m.as_str()));
    if has_mode(&["GCM", "CTR"]) {
        return Some("AES");
    }
    if has_mode(&["CBC", "ECB"]) {
        return match spec.size {
            Some(128 | 192 | 256) => Some("AES"),
            Some(168) => Some("DESede"),
            _ => None,
        };
    }
    spec.paddings
        .iter()
        .any(|p| matches!(p.as_str(), "OAEPPadding" | "PKCS1Padding" | "PSS" | "PKCS1"))
        .then_some("RSA")
}

/// The JCA string of the specified key in `family`: the first mode and padding for a block
/// cipher, the encryption padding for RSA, the family otherwise.
fn spec_transformation(family: &str, spec: &KeystoreSpec) -> String {
    match family {
        "AES" | "DESede" => match (spec.modes.first(), spec.paddings.first()) {
            (Some(mode), Some(padding)) => format!("{family}/{mode}/{padding}"),
            (Some(mode), None) => format!("{family}/{mode}/NoPadding"),
            _ => family.into(),
        },
        "RSA" => spec
            .paddings
            .iter()
            .find(|p| matches!(p.as_str(), "OAEPPadding" | "PKCS1Padding"))
            .map_or_else(|| "RSA".into(), |p| format!("RSA/ECB/{p}")),
        _ => family.into(),
    }
}

impl<S: JvmSyntax> JvmAnalysis<'_, S> {
    /// A `KeyProperties` constant (its JCA string) or an `AndroidX` Security scheme constant
    /// (its algorithms, emitted at `n`). `None` for any other constant.
    pub(super) fn android_constant(
        &mut self,
        n: Node,
        path: &str,
        short_class: &str,
        name: &str,
    ) -> Option<Value> {
        if short_class == "KeyProperties" && self.is_class_of(path, KEYSTORE) {
            return key_property(name).map(|v| Value::Literal(v.into()));
        }
        let (algorithms, _) = androidx_scheme(short_class, name)?;
        if !self.is_class_of(path, ANDROIDX) {
            return None;
        }
        if self.is_inside_java_assertion(n) {
            return Some(Value::Unknown);
        }
        let symbol = format!("{short_class}.{name}");
        let mut first = None;
        for (transformation, bits) in algorithms {
            let finding =
                self.jca_algorithm(n, &symbol, transformation, *bits, maven::ANDROIDX_SECURITY);
            first.get_or_insert_with(|| finding.name.clone());
        }
        first.map(Value::Algorithm)
    }

    /// Emits the JCA algorithm `transformation` at `n`, specialised to `bits`, and returns it.
    fn jca_algorithm(
        &mut self,
        n: Node,
        symbol: &str,
        transformation: &str,
        bits: Option<u32>,
        provider: &str,
    ) -> &mut Finding {
        let (name, props) = parse_jca_string(transformation).unwrap_or_else(|| {
            (
                transformation.into(),
                CryptoProperties::from_material("unknown"),
            )
        });
        let finding = self.emit(
            n,
            Emission {
                symbol,
                name,
                props,
                parent: None,
                provider: Some(provider.into()),
            },
        );
        if let Some(bits) = bits {
            finding.apply_key_size(bits);
        }
        finding
    }

    /// The secret key (keyset) of `bits` that belongs to the algorithm `algorithm`, emitted at
    /// `n` as related material.
    fn secret_key(&mut self, n: Node, symbol: &str, algorithm: String, bits: Option<u32>) {
        let mut props = CryptoProperties::from_material("secret-key");
        if let Some(material) = props.related_crypto_material_properties.as_mut() {
            material.size = bits;
        }
        self.emit(
            n,
            Emission {
                symbol,
                name: "secret-key".into(),
                props,
                parent: Some(algorithm),
                provider: Some(maven::ANDROIDX_SECURITY.into()),
            },
        );
    }

    /// The Android keystore and `AndroidX` Security calls and constructors. `None` when the call
    /// is none of them.
    pub(super) fn handle_android_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        class_path: &str,
        class: &str,
    ) -> Option<Value> {
        if call.constructor {
            let owner = class_path
                .strip_suffix(".Builder")
                .and_then(|o| o.rsplit('.').next());
            return match owner {
                Some(spec @ ("KeyGenParameterSpec" | "KeyProtection"))
                    if self.is_class_of(class_path, KEYSTORE) =>
                {
                    let anchor = self.placeholder_finding(target, &format!("{spec}.Builder"));
                    Some(Value::KeystoreSpec(Box::new(KeystoreSpec {
                        sites: vec![anchor],
                        ..KeystoreSpec::default()
                    })))
                }
                Some("MasterKey") if self.is_class_of(class_path, ANDROIDX) => {
                    self.master_key(target, "MasterKey.Builder");
                    Some(Value::Unknown)
                }
                Some("EncryptedFile") if self.is_class_of(class_path, ANDROIDX) => {
                    self.keysets(target, "EncryptedFile.Builder", &call.args);
                    Some(Value::Unknown)
                }
                _ => None,
            };
        }
        if !self.is_class_of(class_path, ANDROIDX) {
            return None;
        }
        match (class, call.method) {
            ("MasterKeys", "getOrCreate") => {
                self.master_key(call.name.unwrap_or(target), "MasterKeys.getOrCreate");
                Some(Value::Unknown)
            }
            ("EncryptedSharedPreferences", "create") => {
                self.keysets(
                    call.name.unwrap_or(target),
                    "EncryptedSharedPreferences.create",
                    &call.args,
                );
                Some(Value::Unknown)
            }
            _ => None,
        }
    }

    /// The AES-256-GCM master key in the Android keystore, with its algorithm, at `n`.
    fn master_key(&mut self, n: Node, symbol: &str) {
        let finding = self.jca_algorithm(
            n,
            symbol,
            "AES/GCM/NoPadding",
            Some(256),
            maven::ANDROIDX_SECURITY,
        );
        finding.observe("keygen");
        let algorithm = finding.name.clone();
        self.secret_key(n, symbol, algorithm, Some(256));
    }

    /// One keyset at `n` for each `AndroidX` Security scheme among `args` (an AES-256 algorithm
    /// value): its algorithm and its secret key, at the same site so the key names it. A SIV
    /// keyset holds two 256-bit keys.
    fn keysets(&mut self, n: Node, symbol: &str, args: &[Node]) {
        for arg in args {
            let Value::Algorithm(algorithm) = self.value(*arg) else {
                continue;
            };
            let (transformation, bits) = match algorithm.as_str() {
                "AES-256-SIV" => ("AES/SIV/NoPadding", 512),
                "AES-256-GCM" => ("AES/GCM/NoPadding", 256),
                _ => continue,
            };
            let finding = self.jca_algorithm(
                n,
                symbol,
                transformation,
                Some(256),
                maven::ANDROIDX_SECURITY,
            );
            finding.observe("keygen");
            let name = finding.name.clone();
            self.secret_key(n, symbol, name, Some(bits));
        }
    }

    /// A finding at `n` that stands for an asset not yet known: suppressed until a later call
    /// rewrites it. Returns its index.
    pub(super) fn placeholder_finding(&mut self, n: Node, symbol: &str) -> usize {
        self.emit(
            n,
            Emission {
                symbol,
                name: String::new(),
                props: CryptoProperties::from_material("unknown"),
                parent: None,
                provider: None,
            },
        );
        let index = self.core.findings.len() - 1;
        self.core.suppressed_findings.insert(index);
        index
    }

    /// A call on a keystore key specification: the setters update it (a mode or padding
    /// constant written in the call becomes one of its sites; a digest constant is its hash),
    /// `build` keeps it. The receiver name is rebound to the updated specification.
    pub(super) fn keystore_spec_call(
        &mut self,
        call: &CallSite<'_>,
        target: Node,
        mut spec: KeystoreSpec,
    ) -> Value {
        let args = call.args.as_slice();
        let strings = |this: &Self, arg: Node| match this.value(arg) {
            Value::Literal(s) => vec![s],
            Value::LiteralSet(items) => items,
            _ => Vec::new(),
        };
        match call.method {
            "setBlockModes" | "setEncryptionPaddings" | "setSignaturePaddings" => {
                for arg in args {
                    let values = strings(self, *arg);
                    if values.is_empty() {
                        continue;
                    }
                    if !S::is_name(*arg) {
                        let site = self.placeholder_finding(*arg, call.method);
                        spec.sites.push(site);
                    }
                    if call.method == "setBlockModes" {
                        spec.modes.extend(values);
                    } else {
                        spec.paddings.extend(values);
                    }
                }
            }
            "setDigests" => {
                for arg in args {
                    for digest in strings(self, *arg) {
                        let Some((name, props)) = parse_jca_string(&digest) else {
                            continue;
                        };
                        if digest == "NONE" {
                            continue;
                        }
                        let finding = self.emit(
                            *arg,
                            Emission {
                                symbol: "KeyGenParameterSpec.Builder.setDigests",
                                name,
                                props,
                                parent: None,
                                provider: None,
                            },
                        );
                        finding.observe("digest");
                        if S::is_name(*arg) {
                            finding.location.confidence = Confidence::Resolved;
                        }
                    }
                }
            }
            "setKeySize" => {
                if let Some(Value::Integer(bits)) = args.first().map(|a| self.value(*a)) {
                    spec.size = Some(bits);
                }
            }
            "setAlgorithmParameterSpec" => match args.first().map(|a| self.value(*a)) {
                Some(Value::Curve(curve)) => {
                    spec.algorithm = Some("EC".into());
                    spec.curve = Some(curve);
                }
                Some(Value::Integer(bits)) => {
                    spec.algorithm = Some("RSA".into());
                    spec.size = Some(bits);
                }
                _ => {}
            },
            _ => {}
        }
        self.refresh_keystore_spec(&spec, None);
        let value = Value::KeystoreSpec(Box::new(spec));
        if self.rebinds(target) {
            self.rebind(target, value.clone());
        }
        value
    }

    /// Rewrites the sites of `spec` as its key: the algorithm of the generator finding
    /// `generator` when given, else the one the specification names or determines. The sites
    /// stay suppressed while no algorithm is known.
    pub(super) fn refresh_keystore_spec(&mut self, spec: &KeystoreSpec, generator: Option<usize>) {
        let generator = generator.map(|g| self.core.findings[g].clone());
        let family = generator
            .as_ref()
            .map(|g| family_of(&g.name))
            .unwrap_or_else(|| {
                spec.algorithm
                    .as_deref()
                    .and_then(family_of)
                    .or_else(|| inferred_family(spec))
            });
        let (name, mut props, confidence) = match (family, &generator) {
            (Some(family), _) => {
                let Some((name, props)) = parse_jca_string(&spec_transformation(family, spec))
                else {
                    return;
                };
                let confidence = if generator.is_some() || spec.algorithm.is_some() {
                    Confidence::Resolved
                } else {
                    Confidence::Proximity
                };
                (name, props, confidence)
            }
            // A generator of another algorithm (HMAC, XDH): its own name and properties.
            (None, Some(g)) => match &g.properties {
                Some(props) => (g.name.clone(), props.clone(), Confidence::Resolved),
                None => return,
            },
            (None, None) => {
                for site in &spec.sites {
                    self.core.suppressed_findings.insert(*site);
                }
                return;
            }
        };
        let curve = spec
            .curve
            .clone()
            .or_else(|| {
                generator.as_ref().and_then(|g| {
                    g.properties
                        .as_ref()?
                        .algorithm_properties
                        .as_ref()?
                        .elliptic_curve
                        .clone()
                })
            })
            .and_then(|c| normalize_jca_curve(&c).map(str::to_string).or(Some(c)));
        if let Some(algorithm) = props.algorithm_properties.as_mut()
            && curve.is_some()
        {
            algorithm.elliptic_curve = curve;
        }
        let bits = spec.size.or_else(|| {
            generator.as_ref().and_then(|g| {
                g.name
                    .strip_prefix("AES-")
                    .and_then(|s| s.split('-').next()?.parse().ok())
            })
        });
        for site in &spec.sites {
            let finding = &mut self.core.findings[*site];
            finding.name.clone_from(&name);
            finding.properties = Some(props.clone());
            finding.location.confidence = confidence;
            if let Some(bits) = bits {
                finding.apply_key_size(bits);
            }
            self.core.suppressed_findings.remove(site);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(modes: &[&str], paddings: &[&str], size: Option<u32>) -> KeystoreSpec {
        KeystoreSpec {
            modes: modes.iter().map(|m| (*m).into()).collect(),
            paddings: paddings.iter().map(|p| (*p).into()).collect(),
            size,
            ..KeystoreSpec::default()
        }
    }

    #[test]
    fn key_properties_are_their_jca_strings() {
        assert_eq!(key_property("KEY_ALGORITHM_AES"), Some("AES"));
        assert_eq!(key_property("KEY_ALGORITHM_3DES"), Some("DESede"));
        assert_eq!(
            key_property("KEY_ALGORITHM_HMAC_SHA256"),
            Some("HmacSHA256")
        );
        assert_eq!(key_property("BLOCK_MODE_GCM"), Some("GCM"));
        assert_eq!(
            key_property("ENCRYPTION_PADDING_PKCS7"),
            Some("PKCS7Padding")
        );
        assert_eq!(
            key_property("ENCRYPTION_PADDING_RSA_OAEP"),
            Some("OAEPPadding")
        );
        assert_eq!(key_property("DIGEST_SHA256"), Some("SHA-256"));
        assert_eq!(key_property("PURPOSE_ENCRYPT"), None);
        assert_eq!(key_property("AUTH_BIOMETRIC_STRONG"), None);
    }

    #[test]
    fn a_specification_determines_its_family_only_when_unambiguous() {
        assert_eq!(
            inferred_family(&spec(&["GCM"], &["NoPadding"], None)),
            Some("AES")
        );
        assert_eq!(inferred_family(&spec(&["CTR"], &[], None)), Some("AES"));
        assert_eq!(
            inferred_family(&spec(&["CBC"], &["PKCS7Padding"], Some(256))),
            Some("AES")
        );
        assert_eq!(
            inferred_family(&spec(&["CBC"], &["PKCS7Padding"], Some(168))),
            Some("DESede")
        );
        assert_eq!(
            inferred_family(&spec(&["CBC"], &["PKCS7Padding"], None)),
            None
        );
        assert_eq!(
            inferred_family(&spec(&[], &["OAEPPadding"], None)),
            Some("RSA")
        );
        assert_eq!(
            inferred_family(&spec(&[], &["PSS"], Some(2048))),
            Some("RSA")
        );
        assert_eq!(inferred_family(&spec(&[], &[], Some(256))), None);
    }

    #[test]
    fn transformations_take_the_first_mode_and_padding() {
        let gcm = spec(&["GCM"], &["NoPadding"], None);
        assert_eq!(spec_transformation("AES", &gcm), "AES/GCM/NoPadding");
        assert_eq!(
            spec_transformation("AES", &spec(&["CBC"], &[], None)),
            "AES/CBC/NoPadding"
        );
        assert_eq!(spec_transformation("AES", &spec(&[], &[], None)), "AES");
        let rsa = spec(&[], &["PSS", "OAEPPadding"], None);
        assert_eq!(spec_transformation("RSA", &rsa), "RSA/ECB/OAEPPadding");
        assert_eq!(
            spec_transformation("RSA", &spec(&[], &["PSS"], None)),
            "RSA"
        );
        assert_eq!(spec_transformation("EC", &gcm), "EC");
        assert_eq!(family_of("AES-256"), Some("AES"));
        assert_eq!(family_of("3DES"), Some("DESede"));
        assert_eq!(family_of("HMAC-SHA-256"), None);
    }

    #[test]
    fn androidx_schemes_name_their_algorithms_and_keyset_sizes() {
        let (algorithms, bits) = androidx_scheme("PrefKeyEncryptionScheme", "AES256_SIV").unwrap();
        assert_eq!(algorithms, &[("AES/SIV/NoPadding", Some(256))]);
        assert_eq!(bits, 512);
        let (algorithms, _) =
            androidx_scheme("FileEncryptionScheme", "AES256_GCM_HKDF_4KB").unwrap();
        assert_eq!(algorithms.len(), 2);
        assert!(androidx_scheme("KeyScheme", "AES256_GCM").is_some());
        assert!(androidx_scheme("MasterKeys", "AES256_GCM_SPEC").is_some());
        assert!(androidx_scheme("MasterKey", "DEFAULT_MASTER_KEY_ALIAS").is_none());
    }
}
