// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Components and the dependency graph.
//!
//! `build_assets_and_graph` merges the resolved occurrences into one component per library
//! PURL, algorithm, material, protocol and certificate identity, assigns `bom-ref`s, then
//! links them: libraries provide algorithms, materials and certificates reference their
//! algorithms, credentials depend on the certificates and keys of the files they load and
//! trust-anchor sites join the certificates they name. Components and dependencies come out
//! sorted by reference. Position: after `resolve`, before the metadata is assembled.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::config_files::enabled_entries;
use crate::ecosystem::{ManifestVersions, library_version};
use crate::finding::Finding;
use crate::material::{CREDENTIAL_KIND, KEYSTORE_KIND, material_kind};
use crate::model::{
    AssetReference, CertificateProperties, Component, CryptoProperties, Dependency, Evidence,
    Identity, IdentityMethod, Occurrence, Property, RelatedCryptoMaterialProperties,
};
use crate::options::CycloneDxVersion;
use crate::pipeline::loaded_files::{LOADS_SEPARATOR, loaded_files};

use super::identity::{
    AlgoIdentity, CertIdentity, MaterialIdentity, ProtocolIdentity, assign_unique_ref,
    bounded_slug, slugify,
};
use super::naming::material_name;
use super::resolve::{ResolvedFindings, resolve_findings};

#[derive(Debug)]
struct MergedAlgo {
    properties: CryptoProperties,
    entries: Vec<(Occurrence, String)>,
    providers: BTreeSet<String>,
    /// The paddings that the occurrences state; the component states one only if they agree.
    paddings: BTreeSet<String>,
}

#[derive(Debug)]
struct MergedMaterial {
    name: String,
    algo_name: Option<String>,
    has_direct_link: bool,
    entries: Vec<(Occurrence, String)>,
}

#[derive(Debug)]
struct MergedLibrary {
    name: String,
    entries: Vec<(Occurrence, String)>,
}

#[derive(Debug)]
struct MergedProtocol {
    properties: CryptoProperties,
    entries: Vec<(Occurrence, String)>,
    providers: BTreeSet<String>,
}

#[derive(Debug)]
struct MergedCert {
    properties: CryptoProperties,
    entries: Vec<(Occurrence, String)>,
}

fn unresolved_property(name: &str) -> Option<Vec<Property>> {
    name.starts_with(crate::finding::UNRESOLVED_PREFIX)
        .then(|| {
            vec![Property {
                name: "gerion:cbom:unresolved".into(),
                value: "true".into(),
            }]
        })
}

/// Version, versioned PURL and `manifest-analysis` identity of a library whose
/// manifests declare exactly one version.
fn versioned_library(
    purl: &str,
    versions: &ManifestVersions,
) -> (Option<String>, String, Vec<Identity>) {
    let Some((versioned, version, manifests)) = library_version(purl, versions) else {
        return (None, purl.to_string(), Vec::new());
    };
    let identity = Identity {
        field: "version".into(),
        confidence: 1.0,
        concluded_value: Some(version.clone()),
        methods: vec![IdentityMethod {
            technique: "manifest-analysis".into(),
            confidence: 1.0,
            value: Some(manifests.join(", ")),
        }],
    };
    (Some(version), versioned, vec![identity])
}

/// A site of a finding: path, line and offset.
type Site = (String, usize, usize);

fn site_of(finding: &Finding) -> Site {
    (
        finding.location.path.clone(),
        finding.location.line,
        finding.location.offset,
    )
}

/// Certificate properties for the schema, with the references to the signature
/// algorithm and subject public key found at the certificate's site.
fn certificate_properties(
    mut props: CertificateProperties,
    version: CycloneDxVersion,
    signature_ref: Option<String>,
    key_ref: Option<String>,
) -> CertificateProperties {
    props.signature_algorithm_ref.clone_from(&signature_ref);
    props.subject_public_key_ref.clone_from(&key_ref);
    if version == CycloneDxVersion::V1_7 {
        props.certificate_file_extension = props.certificate_extension.take();
        props.related_cryptographic_assets = signature_ref
            .map(|r| AssetReference {
                kind: "algorithm".into(),
                reference: r,
            })
            .into_iter()
            .chain(key_ref.map(|r| AssetReference {
                kind: "publicKey".into(),
                reference: r,
            }))
            .collect();
    } else {
        props.serial_number = None;
    }
    props
}

pub(super) fn build_assets_and_graph(
    findings: Vec<Finding>,
    version: CycloneDxVersion,
    app_ref: &str,
    manifest_versions: &ManifestVersions,
) -> (Vec<Component>, Vec<Dependency>) {
    let ResolvedFindings {
        library_findings,
        protocol_findings,
        cert_findings,
        property_findings: _,
        algo_occurrences,
        material_occurrences,
        material_links,
        trust_anchor_findings,
    } = resolve_findings(findings, version);
    // Certificate, key and keystore files that were read, for code sites that load them.
    let material_files: BTreeSet<String> = cert_findings
        .iter()
        .chain(material_occurrences.iter().map(|m| &m.finding))
        .filter(|f| {
            matches!(
                f.location.symbol.as_deref(),
                Some("certificate file" | "key file" | "keystore file")
            )
        })
        .map(|f| f.location.path.clone())
        .collect();
    let mut used_refs = HashSet::new();
    used_refs.insert(app_ref.to_string());

    // 1. Merge libraries by PURL.
    let mut merged_libs: BTreeMap<String, MergedLibrary> = BTreeMap::new();
    for finding in library_findings {
        let Some(purl) = finding.purl.clone() else {
            continue;
        };
        let occ = finding_to_occurrence(&finding);
        let entry = merged_libs.entry(purl).or_insert_with(|| MergedLibrary {
            name: finding.name.clone(),
            entries: Vec::new(),
        });
        entry.entries.push((occ, finding.description));
    }

    let mut present_library_purls = BTreeSet::new();
    let mut components = Vec::new();
    for (purl, mut lib) in merged_libs {
        sort_entries(&mut lib.entries);
        let description = lib.entries.first().map(|(_, d)| d.clone());
        let occurrences = lib.entries.into_iter().map(|(o, _)| o).collect();
        let bom_ref = assign_unique_ref(purl.clone(), &mut used_refs);
        present_library_purls.insert(bom_ref.clone());
        let (lib_version, versioned_purl, identity) = versioned_library(&purl, manifest_versions);
        components.push(Component {
            bom_ref: Some(bom_ref),
            type_: "library".to_string(),
            name: lib.name,
            version: lib_version,
            purl: Some(versioned_purl),
            description,
            crypto_properties: None,
            evidence: Some(Evidence {
                identity,
                occurrences,
            }),
            properties: None,
        });
    }

    // 2. Merge algorithms by AlgoIdentity.
    let mut merged_algos: BTreeMap<AlgoIdentity, MergedAlgo> = BTreeMap::new();
    for algo_occ in &algo_occurrences {
        let occ = finding_to_occurrence(&algo_occ.finding);
        let entry = merged_algos
            .entry(algo_occ.identity.clone())
            .or_insert_with(|| MergedAlgo {
                properties: algo_occ.finding.properties.clone().unwrap(),
                entries: Vec::new(),
                providers: BTreeSet::new(),
                paddings: BTreeSet::new(),
            });
        if entry.properties.oid.is_none()
            && let Some(oid) = algo_occ
                .finding
                .properties
                .as_ref()
                .and_then(|p| p.oid.as_ref())
        {
            entry.properties.oid = Some(oid.clone());
        }
        if let Some(target) = entry.properties.algorithm_properties.as_mut()
            && let Some(source) = algo_occ
                .finding
                .properties
                .as_ref()
                .and_then(|p| p.algorithm_properties.as_ref())
        {
            // Occurrences of one algorithm may state more or less of it.
            if target.mode.is_none() {
                target.mode.clone_from(&source.mode);
            }
            if let Some(padding) = &source.padding {
                entry.paddings.insert(padding.clone());
            }
            if source.observed_functions && !target.observed_functions {
                target.crypto_functions.clear();
                target.observed_functions = true;
            }
            if source.observed_functions == target.observed_functions {
                for function in &source.crypto_functions {
                    if !target.crypto_functions.contains(function) {
                        target.crypto_functions.push(function.clone());
                    }
                }
                target.crypto_functions.sort();
            }
        }
        if let Some(purl) = &algo_occ.finding.provider_purl {
            entry.providers.insert(purl.clone());
        }
        entry
            .entries
            .push((occ, algo_occ.finding.description.clone()));
    }

    let mut algo_items: Vec<(String, AlgoIdentity, MergedAlgo)> = merged_algos
        .into_iter()
        .map(|(identity, merged)| {
            let base_ref = match merged.properties.oid.as_deref() {
                Some(oid) if !oid.is_empty() => {
                    format!("crypto/algorithm/{}@{oid}", slugify(&identity.name))
                }
                _ => format!("crypto/algorithm/{}", slugify(&identity.name)),
            };
            (base_ref, identity, merged)
        })
        .collect();
    algo_items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut algo_id_to_ref: HashMap<AlgoIdentity, (String, String)> = HashMap::new();
    let mut algo_site_refs: HashMap<(Site, String), String> = HashMap::new();
    let mut lib_provides: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (base_ref, identity, mut merged) in algo_items {
        let bom_ref = assign_unique_ref(base_ref, &mut used_refs);
        if let Some(algo) = merged.properties.algorithm_properties.as_mut() {
            algo.padding = (merged.paddings.len() == 1)
                .then(|| merged.paddings.pop_first())
                .flatten();
        }
        sort_entries(&mut merged.entries);
        let description = merged.entries.first().map(|(_, d)| d.clone());
        let occurrences = merged.entries.into_iter().map(|(o, _)| o).collect();
        for purl in merged.providers {
            if present_library_purls.contains(&purl) {
                lib_provides
                    .entry(purl)
                    .or_default()
                    .insert(bom_ref.clone());
            }
        }
        algo_id_to_ref.insert(identity.clone(), (bom_ref.clone(), identity.name.clone()));
        let properties = unresolved_property(&identity.name);
        components.push(Component {
            bom_ref: Some(bom_ref),
            type_: "cryptographic-asset".to_string(),
            name: identity.name,
            version: None,
            purl: None,
            description,
            crypto_properties: Some(merged.properties),
            evidence: Some(Evidence::from_crypto_occurrences(occurrences)),
            properties,
        });
    }

    for algo_occ in &algo_occurrences {
        if let Some((aref, _)) = algo_id_to_ref.get(&algo_occ.identity) {
            algo_site_refs.insert(
                (site_of(&algo_occ.finding), algo_occ.finding.name.clone()),
                aref.clone(),
            );
        }
    }

    // 3. Merge materials by (material type, referenced algorithm, size, format); keystores
    // by their store type.
    let mut material_sites: Vec<(Site, String, MaterialIdentity)> = Vec::new();
    let mut merged_materials: BTreeMap<MaterialIdentity, MergedMaterial> = BTreeMap::new();
    for (mat_occ, link) in material_occurrences.into_iter().zip(material_links) {
        let (algo_ref, algo_name, is_direct) = match link {
            Some((algo_idx, is_direct)) => {
                let identity = &algo_occurrences[algo_idx].identity;
                let (aref, aname) = &algo_id_to_ref[identity];
                (Some(aref.clone()), Some(aname.clone()), is_direct)
            }
            None => (None, None, false),
        };
        let kind = material_kind(mat_occ.finding.properties.as_ref())
            .map(|k| (k.to_string(), mat_occ.finding.name.clone()));
        let files = match &kind {
            Some((k, _)) if k == CREDENTIAL_KIND => loaded_files(&mat_occ.finding)
                .into_iter()
                .filter(|f| material_files.contains(f))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            _ => Vec::new(),
        };
        let identity = MaterialIdentity {
            mat_type: mat_occ.mat_type,
            algo_ref,
            size: mat_occ.size,
            format: mat_occ.format,
            kind,
            files,
        };
        material_sites.push((
            site_of(&mat_occ.finding),
            identity.mat_type.clone(),
            identity.clone(),
        ));
        let occ = finding_to_occurrence(&mat_occ.finding);
        let entry = merged_materials
            .entry(identity)
            .or_insert_with(|| MergedMaterial {
                name: mat_occ.finding.name,
                algo_name,
                has_direct_link: false,
                entries: Vec::new(),
            });
        entry.has_direct_link |= is_direct;
        entry.entries.push((occ, mat_occ.finding.description));
    }

    let mut material_items: Vec<(String, MaterialIdentity, MergedMaterial)> = merged_materials
        .into_iter()
        .map(|(identity, merged)| {
            let mat_slug = slugify(&identity.mat_type);
            let kind = identity.kind.as_ref().map(|(k, _)| k.as_str());
            let base_ref = match (merged.algo_name.as_deref(), identity.size) {
                _ if kind == Some(KEYSTORE_KIND) => match identity.format.as_deref() {
                    Some(store) => format!("crypto/keystore/{}", bounded_slug(store)),
                    None => "crypto/keystore/unresolved".to_string(),
                },
                // A credential is named by the files it loads, so its reference does not
                // depend on other credentials; unresolved ones merge into one.
                _ if kind == Some(CREDENTIAL_KIND) => {
                    let base = format!(
                        "crypto/credential/tls-{}",
                        slugify(identity.format.as_deref().unwrap_or("pem"))
                    );
                    if identity.files.is_empty() {
                        base
                    } else {
                        format!("{base}-{}", bounded_slug(&identity.files.join(" ")))
                    }
                }
                (Some(algo), Some(size)) => {
                    format!("crypto/{mat_slug}/{}", slugify(&material_name(algo, size)))
                }
                (Some(algo), None) => format!("crypto/{mat_slug}/{}", slugify(algo)),
                (None, Some(size)) => format!("crypto/{mat_slug}/unknown-{size}"),
                (None, None) => format!("crypto/{mat_slug}"),
            };
            let base_ref = match identity.format.as_deref() {
                Some(format) if kind.is_none() => {
                    let separator = if base_ref.matches('/').count() > 1 {
                        '-'
                    } else {
                        '/'
                    };
                    format!("{base_ref}{separator}{}", slugify(format))
                }
                _ => base_ref,
            };
            (base_ref, identity, merged)
        })
        .collect();
    material_items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut material_deps: Vec<Dependency> = Vec::new();
    let mut material_refs: HashMap<MaterialIdentity, String> = HashMap::new();
    let mut credentials: Vec<(String, Vec<String>)> = Vec::new();
    for (base_ref, identity, mut merged) in material_items {
        let bom_ref = assign_unique_ref(base_ref, &mut used_refs);
        material_refs.insert(identity.clone(), bom_ref.clone());
        sort_entries(&mut merged.entries);
        let kind = identity.kind.as_ref().map(|(k, _)| k.clone());
        let description = match kind.as_deref() {
            Some(KEYSTORE_KIND) => Some(match identity.format.as_deref() {
                Some(store) => format!("{store} keystore"),
                None => "Keystore of an unresolved type".to_string(),
            }),
            Some(CREDENTIAL_KIND) => Some(
                "TLS certificate chain and private key (ssl.SSLContext.load_cert_chain)".into(),
            ),
            _ => merged.entries.first().map(|(_, d)| d.clone()),
        };
        if kind.as_deref() == Some(CREDENTIAL_KIND) {
            credentials.push((bom_ref.clone(), identity.files.clone()));
        }
        let occurrences = merged.entries.into_iter().map(|(o, _)| o).collect();
        let related_cryptographic_assets = if version == CycloneDxVersion::V1_7
            && merged.has_direct_link
            && let Some(aref) = &identity.algo_ref
        {
            vec![AssetReference {
                kind: "algorithm".to_string(),
                reference: aref.clone(),
            }]
        } else {
            Vec::new()
        };
        if let Some(aref) = &identity.algo_ref {
            material_deps.push(Dependency {
                ref_: bom_ref.clone(),
                depends_on: vec![aref.clone()],
                provides: Vec::new(),
            });
        }
        let mut properties = unresolved_property(&merged.name);
        if kind.as_deref() == Some(CREDENTIAL_KIND) && identity.files.is_empty() {
            properties = unresolved_property(crate::finding::UNRESOLVED_PREFIX);
        }
        if let Some(kind) = &kind {
            properties.get_or_insert_with(Vec::new).push(Property {
                name: "gerion:cbom:material-kind".into(),
                value: kind.clone(),
            });
        }
        components.push(Component {
            bom_ref: Some(bom_ref),
            type_: "cryptographic-asset".to_string(),
            name: merged.name,
            version: None,
            purl: None,
            description,
            crypto_properties: Some(CryptoProperties {
                asset_type: "related-crypto-material".to_string(),
                oid: None,
                algorithm_properties: None,
                related_crypto_material_properties: Some(RelatedCryptoMaterialProperties {
                    related_cryptographic_assets,
                    type_: identity.mat_type,
                    id: None,
                    algorithm_ref: identity.algo_ref,
                    size: identity.size,
                    format: identity.format,
                    kind: None,
                }),
                protocol_properties: None,
                certificate_properties: None,
            }),
            evidence: Some(Evidence::from_crypto_occurrences(occurrences)),
            properties,
        });
    }

    // 4. Merge protocols.
    let mut merged_protocols: BTreeMap<ProtocolIdentity, MergedProtocol> = BTreeMap::new();
    for finding in protocol_findings {
        let Some(props) = finding.properties.clone() else {
            continue;
        };
        let Some(proto) = props.protocol_properties.as_ref() else {
            continue;
        };
        let identity = ProtocolIdentity {
            type_: proto.type_.clone(),
            version: proto.version.clone(),
            name: finding.name.clone(),
            suites: proto.cipher_suites.iter().map(|c| c.name.clone()).collect(),
            cipher_string: proto.cipher_string.clone(),
        };
        let occ = finding_to_occurrence(&finding);
        let entry = merged_protocols
            .entry(identity)
            .or_insert_with(|| MergedProtocol {
                properties: props,
                entries: Vec::new(),
                providers: BTreeSet::new(),
            });
        if let Some(purl) = finding.provider_purl {
            entry.providers.insert(purl);
        }
        entry.entries.push((occ, finding.description));
    }

    let mut protocol_items: Vec<(String, ProtocolIdentity, MergedProtocol)> = merged_protocols
        .into_iter()
        .map(|(identity, merged)| {
            let base_ref = match identity.version.as_deref() {
                Some(v) if !v.is_empty() => {
                    format!(
                        "crypto/protocol/{}-{}",
                        slugify(&identity.type_),
                        slugify(v)
                    )
                }
                _ => format!("crypto/protocol/{}", slugify(&identity.type_)),
            };
            let keywords: Vec<String> = identity
                .cipher_string
                .as_deref()
                .map(|s| {
                    let entries: Vec<String> = s.split(':').map(String::from).collect();
                    enabled_entries(&entries)
                })
                .unwrap_or_default();
            let entries = if identity.suites.is_empty() {
                keywords.as_slice()
            } else {
                identity.suites.as_slice()
            };
            let base_ref = match entries {
                [] => base_ref,
                [suite] => format!("{base_ref}-{}", bounded_slug(suite)),
                [suite, rest @ ..] => {
                    format!("{base_ref}-{}-and-{}-more", bounded_slug(suite), rest.len())
                }
            };
            (base_ref, identity, merged)
        })
        .collect();
    protocol_items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    for (base_ref, identity, mut merged) in protocol_items {
        let bom_ref = assign_unique_ref(base_ref, &mut used_refs);
        sort_entries(&mut merged.entries);
        let description = merged.entries.first().map(|(_, d)| d.clone());
        let occurrences = merged.entries.into_iter().map(|(o, _)| o).collect();
        for purl in merged.providers {
            if present_library_purls.contains(&purl) {
                lib_provides
                    .entry(purl)
                    .or_default()
                    .insert(bom_ref.clone());
            }
        }
        // `dtls` is a protocol type from CycloneDX 1.7 on.
        if version == CycloneDxVersion::V1_6
            && let Some(proto) = merged.properties.protocol_properties.as_mut()
            && proto.type_ == "dtls"
        {
            proto.type_ = "other".into();
        }
        let mut properties = unresolved_property(&identity.name);
        if let Some(cipher_string) = identity.cipher_string.clone() {
            properties.get_or_insert_with(Vec::new).push(Property {
                name: "gerion:cbom:cipher-string".into(),
                value: cipher_string,
            });
        }
        components.push(Component {
            bom_ref: Some(bom_ref),
            type_: "cryptographic-asset".to_string(),
            name: identity.name,
            version: None,
            purl: None,
            description,
            crypto_properties: Some(merged.properties),
            evidence: Some(Evidence::from_crypto_occurrences(occurrences)),
            properties,
        });
    }

    // 5. Merge certificates.
    let mut merged_certs: BTreeMap<CertIdentity, MergedCert> = BTreeMap::new();
    for finding in cert_findings {
        let Some(props) = finding.properties.clone() else {
            continue;
        };
        let file_cert = props.certificate_properties.as_ref();
        let identity = CertIdentity {
            name: finding.name.clone(),
            issuer: file_cert.and_then(|c| c.issuer_name.clone()),
            serial: file_cert.and_then(|c| c.serial_number.clone()),
        };
        let mut props = props;
        if let Some(cert) = props.certificate_properties.take() {
            let site = site_of(&finding);
            let signature_ref = cert
                .signature_algorithm
                .as_ref()
                .and_then(|name| algo_site_refs.get(&(site.clone(), name.clone())))
                .cloned();
            let key_ref = material_sites
                .iter()
                .find(|(s, mat_type, _)| *s == site && mat_type == "public-key")
                .and_then(|(_, _, id)| material_refs.get(id))
                .cloned();
            props.certificate_properties = Some(certificate_properties(
                cert,
                version,
                signature_ref,
                key_ref,
            ));
        }
        let occ = finding_to_occurrence(&finding);
        let entry = merged_certs.entry(identity).or_insert_with(|| MergedCert {
            properties: props,
            entries: Vec::new(),
        });
        entry.entries.push((occ, finding.description));
    }

    let mut cert_items: Vec<(String, CertIdentity, MergedCert)> = merged_certs
        .into_iter()
        .map(|(identity, merged)| {
            let base_ref = format!("crypto/certificate/{}", bounded_slug(&identity.name));
            (base_ref, identity, merged)
        })
        .collect();
    cert_items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut cert_deps: Vec<Dependency> = Vec::new();
    for (base_ref, identity, mut merged) in cert_items {
        let bom_ref = assign_unique_ref(base_ref, &mut used_refs);
        sort_entries(&mut merged.entries);
        let description = merged.entries.first().map(|(_, d)| d.clone());
        let occurrences = merged.entries.into_iter().map(|(o, _)| o).collect();
        let properties = unresolved_property(&identity.name);
        if let Some(cert) = merged.properties.certificate_properties.as_ref() {
            let mut depends_on: Vec<String> = cert
                .signature_algorithm_ref
                .iter()
                .chain(cert.subject_public_key_ref.iter())
                .cloned()
                .collect();
            depends_on.sort();
            depends_on.dedup();
            if !depends_on.is_empty() {
                cert_deps.push(Dependency {
                    ref_: bom_ref.clone(),
                    depends_on,
                    provides: Vec::new(),
                });
            }
        }
        components.push(Component {
            bom_ref: Some(bom_ref),
            type_: "cryptographic-asset".to_string(),
            name: identity.name,
            version: None,
            purl: None,
            description,
            crypto_properties: Some(merged.properties),
            evidence: Some(Evidence::from_crypto_occurrences(occurrences)),
            properties,
        });
    }

    let credential_deps = link_credentials(&mut components, &credentials, version);
    add_trust_anchor_sites(&mut components, trust_anchor_findings);

    // Sort components deterministically by bom-ref.
    components.sort_by(|a, b| a.bom_ref.cmp(&b.bom_ref));

    // Build dependency graph: application -> all components, library -> provides, material -> algo.
    let app_depends_on: Vec<String> = components
        .iter()
        .filter_map(|c| c.bom_ref.clone())
        .collect();
    let mut dependencies = Vec::new();
    dependencies.push(Dependency {
        ref_: app_ref.to_string(),
        depends_on: app_depends_on,
        provides: Vec::new(),
    });
    for (purl, provided) in lib_provides {
        if !provided.is_empty() {
            dependencies.push(Dependency {
                ref_: purl,
                depends_on: Vec::new(),
                provides: provided.into_iter().collect(),
            });
        }
    }
    dependencies.extend(material_deps);
    dependencies.extend(cert_deps);
    dependencies.extend(credential_deps);
    dependencies.sort_by(|a, b| a.ref_.cmp(&b.ref_));

    (components, dependencies)
}

/// The bom-refs of the certificates and private keys read from `files`, with their
/// `relatedCryptographicAssets` type.
fn file_material_refs(components: &[Component], files: &[String]) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    for component in components {
        let (Some(bom_ref), Some(props)) = (&component.bom_ref, &component.crypto_properties)
        else {
            continue;
        };
        let kind = match (
            props.asset_type.as_str(),
            props
                .related_crypto_material_properties
                .as_ref()
                .map(|m| m.type_.as_str()),
        ) {
            ("certificate", _) => "certificate",
            ("related-crypto-material", Some("private-key")) => "privateKey",
            _ => continue,
        };
        let from_file = component.evidence.as_ref().is_some_and(|e| {
            e.occurrences.iter().any(|o| {
                files.contains(&o.location)
                    && matches!(o.symbol.as_deref(), Some("certificate file" | "key file"))
            })
        });
        if from_file {
            out.push((bom_ref.clone(), kind));
        }
    }
    out.sort();
    out
}

/// Link each TLS credential to the certificates and private keys of the files it loads:
/// `relatedCryptographicAssets` in `CycloneDX` 1.7, `dependsOn` in 1.6.
fn link_credentials(
    components: &mut [Component],
    credentials: &[(String, Vec<String>)],
    version: CycloneDxVersion,
) -> Vec<Dependency> {
    let mut deps = Vec::new();
    for (credential, files) in credentials {
        let linked = file_material_refs(components, files);
        if linked.is_empty() {
            // Its files were scanned but hold no certificate or private key.
            if let Some(component) = components
                .iter_mut()
                .find(|c| c.bom_ref.as_ref() == Some(credential))
            {
                let properties = component.properties.get_or_insert_with(Vec::new);
                if !properties
                    .iter()
                    .any(|p| p.name == "gerion:cbom:unresolved")
                {
                    // First, as for a credential whose files were not scanned.
                    let unresolved = unresolved_property(crate::finding::UNRESOLVED_PREFIX);
                    properties.splice(0..0, unresolved.unwrap_or_default());
                }
            }
            continue;
        }
        if version == CycloneDxVersion::V1_6 {
            deps.push(Dependency {
                ref_: credential.clone(),
                depends_on: linked.into_iter().map(|(r, _)| r).collect(),
                provides: Vec::new(),
            });
            continue;
        }
        let material = components
            .iter_mut()
            .find(|c| c.bom_ref.as_ref() == Some(credential))
            .and_then(|c| c.crypto_properties.as_mut())
            .and_then(|p| p.related_crypto_material_properties.as_mut());
        if let Some(material) = material {
            material.related_cryptographic_assets = linked
                .into_iter()
                .map(|(reference, kind)| AssetReference {
                    kind: kind.into(),
                    reference,
                })
                .collect();
        }
    }
    deps
}

/// Add each `load_verify_locations` site to the certificates of the file it loads;
/// a site whose file holds no scanned certificate is dropped.
fn add_trust_anchor_sites(components: &mut [Component], sites: Vec<Finding>) {
    for site in sites {
        let files = loaded_files(&site);
        let certificates: Vec<String> = file_material_refs(components, &files)
            .into_iter()
            .filter(|(_, kind)| *kind == "certificate")
            .map(|(r, _)| r)
            .collect();
        let mut occurrence = finding_to_occurrence(&site);
        occurrence.additional_context = Some(format!(
            "trust anchors loaded from {}",
            files.join(LOADS_SEPARATOR)
        ));
        for component in components.iter_mut() {
            if component
                .bom_ref
                .as_ref()
                .is_some_and(|r| certificates.contains(r))
                && let Some(evidence) = component.evidence.as_mut()
            {
                evidence.occurrences.push(occurrence.clone());
                evidence.occurrences.sort_by(|a, b| {
                    (&a.location, a.line, a.offset).cmp(&(&b.location, b.line, b.offset))
                });
            }
        }
    }
}

fn finding_to_occurrence(finding: &Finding) -> Occurrence {
    Occurrence {
        location: finding.location.path.clone(),
        line: Some(finding.location.line),
        offset: Some(finding.location.offset),
        symbol: finding
            .location
            .symbol
            .clone()
            .or_else(|| finding.location.snippet.clone()),
        additional_context: finding.location.snippet.clone(),
        confidence: finding.location.confidence.value(),
    }
}

fn sort_entries(entries: &mut [(Occurrence, String)]) {
    entries.sort_by(|(a, da), (b, db)| {
        a.location
            .cmp(&b.location)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.offset.cmp(&b.offset))
            .then_with(|| a.symbol.cmp(&b.symbol))
            .then_with(|| da.cmp(db))
    });
}
