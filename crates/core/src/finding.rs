// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Findings: one detected asset, library or property ([`Finding`], tagged by [`FindingKind`])
//! with its [`FileLocation`] and [`Confidence`].
//!
//! Findings are the hand-off between the language plugins and the exporter (`export_bom`),
//! which merges them into components. `drop_superseded_unresolved` removes an unresolved asset once the
//! same call site was resolved.

use crate::model::CryptoProperties;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// What a [`Finding`] reports. Serializes to the CycloneDX-facing strings that the exporter and
/// the Python callers read from the `type` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingKind {
    /// A cryptographic asset: an algorithm, key, certificate, protocol or related material.
    #[serde(rename = "cryptographic-asset")]
    Asset,
    /// A cryptographic library, found from an import or a build file.
    #[serde(rename = "library")]
    Library,
    /// A property attached to an existing asset instead of a component of its own.
    #[serde(rename = "property")]
    Property,
}

/// One detected asset, library or property with its [`FileLocation`]; the hand-off between the
/// language plugins and the exporter.
///
/// It serializes (camelCase) only for the in-memory `scan_code_str` API; the BOM is built from
/// it by the exporter.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// For key material: the algorithm it was created with, which the exporter links it to.
    #[serde(skip)]
    pub direct_algorithm: Option<AlgorithmLink>,
    /// PURL of the library that provides the asset, if known; the exporter adds the asset to
    /// that library's `provides`.
    #[serde(skip)]
    pub provider_purl: Option<String>,
    /// The asset's catalog name (`AES-256-GCM`), material name or library name.
    pub name: String,
    /// A short human-readable description (`Detected usage of algorithm: AES`).
    pub description: String,
    /// The `CycloneDX` crypto properties of an asset (`cryptoProperties`); `None` for
    /// libraries and properties.
    #[serde(rename = "cryptoProperties")]
    pub properties: Option<CryptoProperties>,
    /// Where the finding is in the scanned tree.
    pub location: FileLocation,
    /// What the finding reports, serialized as `type`.
    #[serde(rename = "type")]
    pub kind: FindingKind,
    /// The unversioned PURL of a library finding.
    pub purl: Option<String>,
}

/// The algorithm finding that a key belongs to, in the key's own file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmLink {
    /// The name the algorithm was emitted with.
    pub name: String,
    /// The line and offset of the algorithm; `None` when they are the key's own.
    pub site: Option<(usize, usize)>,
}

impl From<String> for AlgorithmLink {
    /// The algorithm `name` at the key's own site.
    fn from(name: String) -> Self {
        Self { name, site: None }
    }
}

/// How directly a finding was established, ordered from weakest to strongest. It becomes the
/// occurrence and identity confidence in the BOM ([`Confidence::value`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// Inferred from nearby code: a value reached through a call, a ternary branch or an
    /// unresolved call site (0.4).
    Proximity,
    /// A configuration default, such as a settings attribute guarded against `None` (0.6).
    ConfigurationDefault,
    /// Resolved through a constant, binding or attribute elsewhere in the project (0.8).
    Resolved,
    /// Written at the site itself (1.0).
    #[default]
    Direct,
}

impl Confidence {
    /// The confidence as written in the BOM: 1.0, 0.8, 0.6 or 0.4.
    pub fn value(self) -> f32 {
        match self {
            Self::Direct => 1.0,
            Self::Resolved => 0.8,
            Self::ConfigurationDefault => 0.6,
            Self::Proximity => 0.4,
        }
    }
}

/// Where a finding is: the site in the scanned tree and how it was established.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileLocation {
    /// The API used at the site (`Cipher.getInstance`), exported as the occurrence `symbol`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// How the finding was established; not serialized.
    #[serde(skip)]
    pub confidence: Confidence,
    /// The file, relative to the scan root with `/` separators.
    pub path: String,
    /// 1-based line of the site.
    pub line: usize,
    /// 0-based column of the site within its line, in bytes.
    pub offset: usize,
    /// The matched source text, or a note such as `loads <path>`, exported as the occurrence
    /// `additionalContext`.
    pub snippet: Option<String>,
}

/// Name prefix of an algorithm whose identifier is chosen at runtime.
pub const UNRESOLVED_PREFIX: &str = "unresolved-";

impl Finding {
    /// An algorithm asset for a known crypto call whose algorithm could not be resolved.
    pub fn is_unresolved(&self) -> bool {
        self.kind == FindingKind::Asset && self.name.starts_with(UNRESOLVED_PREFIX)
    }

    /// Records `function` (`encrypt`, `sign`, ...) as the one crypto function observed at this
    /// site, replacing the catalog's defaults. No effect on a finding without algorithm
    /// properties.
    pub fn observe(&mut self, function: &str) {
        if let Some(algo) = self
            .properties
            .as_mut()
            .and_then(|p| p.algorithm_properties.as_mut())
        {
            algo.crypto_functions = vec![function.into()];
            algo.observed_functions = true;
        }
    }

    /// Specialize only schemes whose parameter is a key length. A digest length
    /// or PQ parameter set is never a size inferred from nearby key material.
    pub fn apply_key_size(&mut self, bits: u32) {
        let Some(props) = self.properties.as_mut() else {
            return;
        };
        let Some(algo) = props.algorithm_properties.as_mut() else {
            return;
        };
        let base = self.name.split('-').next().unwrap_or(&self.name);
        match base {
            "AES" if matches!(bits, 128 | 192 | 256) => {
                let suffix = self.name.strip_prefix("AES").unwrap_or("");
                let suffix = if let Some(size) = suffix
                    .strip_prefix('-')
                    .and_then(|s| s.split('-').next())
                    .and_then(|s| s.parse::<u32>().ok())
                {
                    if size != bits {
                        return;
                    }
                    suffix.trim_start_matches(&format!("-{bits}"))
                } else {
                    suffix
                };
                // NIST AES OIDs encode both the key length and mode.
                // The padding that may follow the mode (`-CBC-PKCS5`) does not change the OID.
                let mut parts = suffix.strip_prefix('-').unwrap_or("").split('-');
                let mode = match (parts.next(), parts.next()) {
                    // GCM-SIV is a mode of its own, with no NIST arc.
                    (Some("GCM"), Some("SIV")) => None,
                    (mode, _) => mode,
                };
                let mode_arc = match mode {
                    Some("ECB") => Some(1),
                    Some("CBC") => Some(2),
                    Some("OFB") => Some(3),
                    Some("CFB") => Some(4),
                    Some("KeyWrap") => Some(5),
                    Some("GCM") => Some(6),
                    Some("CCM") => Some(7),
                    _ => None,
                };
                // A mode without a NIST arc (CTR) or no mode at all has only the AES OID.
                props.oid = Some(mode_arc.map_or_else(
                    || "2.16.840.1.101.3.4.1".to_owned(),
                    |arc| {
                        let offset = (bits - 128) / 64 * 20;
                        format!("2.16.840.1.101.3.4.1.{}", offset + arc)
                    },
                ));
                self.name = format!("AES-{bits}{suffix}");
                algo.classical_security_level = u16::try_from(bits).ok();
                algo.nist_quantum_security_level = Some(match bits {
                    128 => 1,
                    192 => 3,
                    _ => 5,
                });
            }
            "RSA" | "DSA" | "DH" => {
                // `RSA-2048` states its size even when no parameter set was recorded. A longer name
                // may end in a digest size (`RSA-PKCS1-1.5-SHA-512`), so it needs the parameter set.
                let sized = self.name == format!("{base}-{bits}")
                    || (algo.parameter_set_identifier.as_deref() == Some(&bits.to_string())
                        && self.name.ends_with(&format!("-{bits}")));
                if !sized {
                    self.name = format!("{}-{bits}", self.name);
                }
                algo.classical_security_level = match bits {
                    15360.. => Some(256),
                    7680.. => Some(192),
                    3072.. => Some(128),
                    2048.. => Some(112),
                    1024.. => Some(80),
                    _ => None,
                };
                algo.nist_quantum_security_level = Some(0);
            }
            _ => return,
        }
        algo.parameter_set_identifier = Some(bits.to_string());
    }
}

/// Call sites (path, line, symbol) whose unresolved asset must stay beside a resolved one,
/// because some caller passes a value that stays unresolved. Project passes return them and
/// [`drop_superseded_unresolved`] reads them.
pub(crate) type KeepSites = HashSet<(String, usize, Option<String>)>;

/// Drop an unresolved asset when the same call site was later resolved, for
/// example by cross-file constant resolution, so each call reports one identity.
/// Sites in `keep` retain it: some caller passes a value that stays unresolved.
pub fn drop_superseded_unresolved(
    findings: &mut Vec<Finding>,
    keep: &HashSet<(String, usize, Option<String>)>,
) {
    let resolved: HashSet<(String, usize, Option<String>)> = findings
        .iter()
        .filter(|f| f.kind == FindingKind::Asset && !f.is_unresolved())
        .map(|f| {
            (
                f.location.path.clone(),
                f.location.line,
                f.location.symbol.clone(),
            )
        })
        .collect();
    findings.retain(|f| {
        if !f.is_unresolved() {
            return true;
        }
        let site = (
            f.location.path.clone(),
            f.location.line,
            f.location.symbol.clone(),
        );
        !resolved.contains(&site) || keep.contains(&site)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_kind_round_trips_to_the_json_strings() {
        for (kind, text) in [
            (FindingKind::Asset, "\"cryptographic-asset\""),
            (FindingKind::Library, "\"library\""),
            (FindingKind::Property, "\"property\""),
        ] {
            assert_eq!(serde_json::to_string(&kind).unwrap(), text);
            assert_eq!(serde_json::from_str::<FindingKind>(text).unwrap(), kind);
        }
    }

    #[test]
    fn finding_serializes_the_kind_as_type() {
        let finding = Finding {
            direct_algorithm: None,
            provider_purl: None,
            kind: FindingKind::Library,
            name: "x".into(),
            description: String::new(),
            properties: None,
            purl: None,
            location: FileLocation {
                symbol: None,
                confidence: Confidence::Direct,
                path: "a".into(),
                line: 1,
                offset: 0,
                snippet: None,
            },
        };
        let json = serde_json::to_value(&finding).unwrap();
        assert_eq!(json["type"], "library");
        assert!(json.get("kind").is_none());
    }

    #[test]
    fn aes_gcm_siv_keeps_the_aes_arc() {
        // RFC 8452 defines no OID for GCM-SIV; `.46` would be AES-256-GCM.
        let (name, kind) = crate::catalog::lookup_algorithm("AES").unwrap();
        let mut finding = Finding {
            direct_algorithm: None,
            provider_purl: None,
            kind: FindingKind::Asset,
            name: format!("{name}-GCM-SIV"),
            description: String::new(),
            properties: Some(kind.into_properties()),
            purl: None,
            location: FileLocation {
                symbol: None,
                confidence: Confidence::Direct,
                path: "a".into(),
                line: 1,
                offset: 0,
                snippet: None,
            },
        };
        finding.apply_key_size(256);
        assert_eq!(finding.name, "AES-256-GCM-SIV");
        assert_eq!(
            finding.properties.unwrap().oid.as_deref(),
            Some("2.16.840.1.101.3.4.1")
        );
    }
}
