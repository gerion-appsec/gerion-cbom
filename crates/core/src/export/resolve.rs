// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Occurrence resolution: splits findings by asset type and links materials to algorithms.
//!
//! `resolve_findings` sorts findings into algorithm and material occurrences, protocols,
//! certificates, libraries and properties, normalises algorithms for the target schema and
//! links each key-material occurrence to an algorithm occurrence before any merging
//! (`link_materials_per_occurrence`: a direct link at the same site, else the nearest
//! compatible algorithm in the file). `name_findings` exposes the same naming for the
//! in-memory scan API. Position: first step of `export_bom`, before `graph` merges the
//! occurrences.

use std::cmp::Reverse;
use std::collections::HashMap;

use crate::finding::{Confidence, Finding, FindingKind};
use crate::material::{TRUST_ANCHORS_KIND, material_kind};
use crate::options::CycloneDxVersion;

use super::identity::AlgoIdentity;
use super::naming::{
    material_name, name_curves, normalize_algorithm_for_version, specialize_linked_algorithms,
};

#[derive(Debug, Clone)]
pub(super) struct AlgoOccurrence {
    pub(super) identity: AlgoIdentity,
    pub(super) path: String,
    pub(super) line: usize,
    pub(super) offset: usize,
    pub(super) primitive: Option<String>,
    pub(super) is_key_wrap: bool,
    pub(super) functions: Vec<String>,
    pub(super) finding: Finding,
}

#[derive(Debug)]
pub(super) struct MaterialOccurrence {
    pub(super) path: String,
    pub(super) line: usize,
    pub(super) offset: usize,
    pub(super) mat_type: String,
    pub(super) size: Option<u32>,
    pub(super) format: Option<String>,
    pub(super) direct_algorithm: Option<String>,
    pub(super) finding: Finding,
}

#[derive(Debug)]
pub(super) struct ResolvedFindings {
    pub(super) library_findings: Vec<Finding>,
    pub(super) protocol_findings: Vec<Finding>,
    pub(super) cert_findings: Vec<Finding>,
    pub(super) property_findings: Vec<Finding>,
    pub(super) algo_occurrences: Vec<AlgoOccurrence>,
    pub(super) material_occurrences: Vec<MaterialOccurrence>,
    pub(super) material_links: Vec<Option<(usize, bool)>>,
    pub(super) trust_anchor_findings: Vec<Finding>,
}

pub(super) fn resolve_findings(
    findings: Vec<Finding>,
    version: CycloneDxVersion,
) -> ResolvedFindings {
    let mut library_findings = Vec::new();
    let mut trust_anchor_findings = Vec::new();
    let mut algo_occurrences = Vec::new();
    let mut material_occurrences = Vec::new();
    let mut protocol_findings = Vec::new();
    let mut cert_findings = Vec::new();
    let mut property_findings = Vec::new();

    for mut finding in findings {
        if finding.kind == FindingKind::Library {
            library_findings.push(finding);
            continue;
        }
        if finding.kind == FindingKind::Property {
            property_findings.push(finding);
            continue;
        }
        let asset_type = finding
            .properties
            .as_ref()
            .map(|p| p.asset_type.as_str())
            .unwrap_or("");
        match asset_type {
            "algorithm" => {
                normalize_algorithm_for_version(&mut finding, version);
                let algo_props = finding
                    .properties
                    .as_ref()
                    .and_then(|p| p.algorithm_properties.as_ref());
                let primitive = algo_props.and_then(|a| a.primitive.clone());
                let is_key_wrap = primitive.as_deref() == Some("key-wrap")
                    || finding.name.ends_with("-KeyWrap")
                    || finding.name == "RFC3394";
                let functions = algo_props
                    .map(|a| a.crypto_functions.clone())
                    .unwrap_or_default();
                let identity = AlgoIdentity {
                    name: finding.name.clone(),
                    primitive: primitive.clone(),
                    mode: algo_props.and_then(|a| a.mode.clone()),
                    padding: algo_props.and_then(|a| a.padding.clone()),
                    parameter_set: algo_props.and_then(|a| a.parameter_set_identifier.clone()),
                    curve: algo_props
                        .and_then(|a| a.elliptic_curve.clone().or_else(|| a.curve.clone())),
                }
                .canonical();
                algo_occurrences.push(AlgoOccurrence {
                    identity,
                    path: finding.location.path.clone(),
                    line: finding.location.line,
                    offset: finding.location.offset,
                    primitive,
                    is_key_wrap,
                    functions,
                    finding,
                });
            }
            "related-crypto-material" => {
                if material_kind(finding.properties.as_ref()) == Some(TRUST_ANCHORS_KIND) {
                    trust_anchor_findings.push(finding);
                    continue;
                }
                let Some(mat) = finding
                    .properties
                    .as_ref()
                    .and_then(|p| p.related_crypto_material_properties.as_ref())
                else {
                    continue;
                };
                let mat_type = mat.type_.clone();
                let size = mat.size;
                let format = mat.format.clone();
                let direct_algorithm = finding.direct_algorithm.clone();
                material_occurrences.push(MaterialOccurrence {
                    path: finding.location.path.clone(),
                    line: finding.location.line,
                    offset: finding.location.offset,
                    mat_type,
                    size,
                    format,
                    direct_algorithm,
                    finding,
                });
            }
            "protocol" => protocol_findings.push(finding),
            "certificate" => cert_findings.push(finding),
            _ => {}
        }
    }

    // Per-occurrence material -> algorithm linking BEFORE merging.
    let mut material_links =
        link_materials_per_occurrence(&algo_occurrences, &material_occurrences);
    // Keystores and credentials name what they are and link no algorithm.
    for (mat, link) in material_occurrences.iter().zip(material_links.iter_mut()) {
        if material_kind(mat.finding.properties.as_ref()).is_some() {
            *link = None;
        }
    }
    specialize_linked_algorithms(
        &mut algo_occurrences,
        &material_occurrences,
        &mut material_links,
    );
    name_curves(&mut algo_occurrences);

    for (mat, link) in material_occurrences.iter_mut().zip(&material_links) {
        if material_kind(mat.finding.properties.as_ref()).is_some() {
            continue;
        }
        let algorithm = link.map(|(idx, _)| algo_occurrences[idx].identity.name.as_str());
        mat.finding.name = match (algorithm, mat.size) {
            // The type is always in the name: a private and a public key of one algorithm
            // and size are two names (`RSA-2048-private-key`, `RSA-2048-public-key`).
            (Some(algo), Some(bits)) => format!("{}-{}", material_name(algo, bits), mat.mat_type),
            (Some(algo), None) => format!("{algo}-{}", mat.mat_type),
            (None, Some(bits)) => format!("{}-{bits}", mat.mat_type),
            (None, None) => mat.mat_type.clone(),
        };
        if let Some((idx, direct)) = link {
            mat.finding.location.confidence = if *direct {
                algo_occurrences[*idx].finding.location.confidence
            } else {
                Confidence::Proximity
            };
        }
    }
    ResolvedFindings {
        library_findings,
        protocol_findings,
        cert_findings,
        property_findings,
        algo_occurrences,
        material_occurrences,
        material_links,
        trust_anchor_findings,
    }
}

/// Apply the same occurrence-level naming and material resolution as the BOM,
/// preserving individual findings for the in-memory scan API.
pub fn name_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let resolved = resolve_findings(findings, CycloneDxVersion::V1_7);
    let mut findings: Vec<_> = resolved
        .algo_occurrences
        .into_iter()
        .map(|a| a.finding)
        .collect();
    findings.extend(resolved.material_occurrences.into_iter().map(|m| m.finding));
    findings.extend(resolved.protocol_findings);
    findings.extend(resolved.cert_findings);
    findings.extend(resolved.property_findings);
    findings.extend(resolved.library_findings);
    findings
}

fn link_materials_per_occurrence(
    algo_occurrences: &[AlgoOccurrence],
    material_occurrences: &[MaterialOccurrence],
) -> Vec<Option<(usize, bool)>> {
    let mut direct_lookup: HashMap<(String, usize, usize, String), usize> = HashMap::new();
    let mut file_algos: HashMap<&str, Vec<usize>> = HashMap::new();

    for (idx, algo) in algo_occurrences.iter().enumerate() {
        direct_lookup.insert(
            (
                algo.path.clone(),
                algo.line,
                algo.offset,
                algo.finding.name.clone(),
            ),
            idx,
        );
        // An algorithm chosen at runtime never names nearby key material.
        if !algo.finding.is_unresolved() {
            file_algos.entry(algo.path.as_str()).or_default().push(idx);
        }
    }

    material_occurrences
        .iter()
        .map(|mat| {
            if let Some(direct_name) = &mat.direct_algorithm
                && let Some(&algo_idx) = direct_lookup.get(&(
                    mat.path.clone(),
                    mat.line,
                    mat.offset,
                    direct_name.clone(),
                ))
            {
                return Some((algo_idx, true));
            }
            let candidates = file_algos.get(mat.path.as_str())?;
            candidates
                .iter()
                .enumerate()
                .filter_map(|(order, &algo_idx)| {
                    let algo = &algo_occurrences[algo_idx];
                    let prim = algo.primitive.as_deref()?;
                    if let Some(size) = mat.size
                        && matches!(
                            algo.identity.name.split('-').next(),
                            Some("AES" | "RSA" | "DH" | "DSA")
                        )
                        && let Some(known) = algo
                            .identity
                            .parameter_set
                            .as_deref()
                            .and_then(|p| p.parse::<u32>().ok())
                        && known != size
                    {
                        return None;
                    }
                    let is_asymmetric = matches!(prim, "pke" | "kem" | "key-agree")
                        || (prim == "signature"
                            && algo
                                .functions
                                .iter()
                                .any(|f| f == "keygen" || f == "generate"));
                    let is_symmetric = matches!(
                        prim,
                        "ae" | "block-cipher"
                            | "stream-cipher"
                            | "mac"
                            | "kdf"
                            | "key-wrap"
                            | "combiner"
                            | "hash"
                    ) || algo.is_key_wrap;

                    let capability_ok = match mat.mat_type.as_str() {
                        "private-key" | "public-key" => is_asymmetric,
                        "secret-key" => is_symmetric,
                        "key" => is_asymmetric || is_symmetric,
                        _ => false,
                    };
                    if !capability_ok {
                        return None;
                    }
                    let distance = i64::try_from(mat.line.abs_diff(algo.line)).unwrap_or(i64::MAX);
                    let proximity = 10000 - distance;
                    let keygen_bonus = if algo
                        .functions
                        .iter()
                        .any(|f| f == "keygen" || f == "generate" || f == "encrypt")
                    {
                        1000
                    } else {
                        0
                    };
                    Some((algo_idx, proximity + keygen_bonus, order))
                })
                .max_by_key(|(_, score, order)| (*score, Reverse(*order)))
                .map(|(algo_idx, _, _)| (algo_idx, false))
        })
        .collect()
}
