// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! BOM export: merges findings into components, links assets and serialises them.
//!
//! `export_bom` takes the findings and coverage of the pipeline, resolves occurrences
//! (`resolve`), assigns identities and `bom-ref`s (`identity`), builds the components and the
//! dependency graph (`graph`) and fills the metadata, in the requested `CycloneDX` schema.
//! Output must be deterministic: references and ordering never depend on thread timing or
//! hash order. With `SOURCE_DATE_EPOCH` set, the timestamp and serial number are derived
//! from the content. Position: second stage, after the pipeline.

mod graph;
mod identity;
mod naming;
mod resolve;

use std::collections::BTreeSet;

use crate::finding::{Finding, FindingKind};
use crate::model::{
    ApplicationComponent, Bom, Commit, Component, Dependency, ExternalReference, Metadata,
    Pedigree, Property,
};
use crate::options::{ScanOptions, VcsReference};
use crate::pipeline::ScanCoverage;

use graph::build_assets_and_graph;

pub use resolve::name_findings;

/// Builds the BOM from the findings and coverage of a scan, in the schema and shape of
/// `options`: resolves and links occurrences, merges them into components with deterministic
/// `bom-ref`s, builds the dependency graph and fills the metadata.
pub fn export_bom(mut findings: Vec<Finding>, coverage: ScanCoverage, options: ScanOptions) -> Bom {
    let mut properties = vec![
        Property {
            name: "gerion:cbom:files-scanned".into(),
            value: coverage.files_scanned.to_string(),
        },
        Property {
            name: "gerion:cbom:files-failed".into(),
            value: coverage.failures.len().to_string(),
        },
        Property {
            name: "gerion:cbom:walk-errors".into(),
            value: coverage.walk_errors.len().to_string(),
        },
    ];
    for error in coverage.failures.into_iter().chain(coverage.walk_errors) {
        properties.push(Property {
            name: "gerion:cbom:scan-error".into(),
            value: error,
        });
    }

    let mut extra_properties: BTreeSet<(String, String)> = BTreeSet::new();
    findings.retain(|f| {
        if f.kind == FindingKind::Property {
            extra_properties.insert((
                f.name.clone(),
                format!("{}:{}", f.location.path, f.location.line),
            ));
            false
        } else {
            true
        }
    });
    for (name, value) in extra_properties {
        properties.push(Property { name, value });
    }

    if !options.emit_unresolved {
        findings.retain(|f| !f.is_unresolved());
    }

    let app_name = options
        .name
        .filter(|name| !name.is_empty())
        .or(coverage.root_name)
        .unwrap_or_else(|| "application".to_string());
    let app_ref = format!("app:{app_name}");
    let app_component = application_component(
        app_ref.clone(),
        app_name,
        coverage.root_version,
        options.vcs,
    );

    let (components, dependencies) = build_assets_and_graph(
        findings,
        options.version,
        &app_ref,
        &coverage.manifest_versions,
    );
    let spec_version = options.version.as_str().to_string();
    let (timestamp, serial_number) =
        timestamp_and_serial(&spec_version, &app_component, &components, &dependencies);

    Bom {
        spec_version,
        serial_number: Some(serial_number),
        components,
        dependencies: Some(dependencies),
        metadata: Some(Metadata {
            timestamp,
            component: Some(app_component),
            properties: Some(properties),
            ..Metadata::default()
        }),
        ..Bom::default()
    }
}

/// Describe the scanned application, with its repository and commit for checkouts.
fn application_component(
    bom_ref: String,
    name: String,
    version: Option<String>,
    vcs: Option<VcsReference>,
) -> ApplicationComponent {
    let (external_references, pedigree) = match vcs {
        Some(VcsReference { url, commit }) => (
            vec![ExternalReference {
                type_: "vcs".to_string(),
                url,
            }],
            Some(Pedigree {
                commits: vec![Commit { uid: commit }],
            }),
        ),
        None => (Vec::new(), None),
    };
    ApplicationComponent {
        bom_ref: Some(bom_ref),
        type_: "application".to_string(),
        name,
        version,
        external_references,
        pedigree,
    }
}

fn timestamp_and_serial(
    spec_version: &str,
    app_component: &ApplicationComponent,
    components: &[Component],
    dependencies: &[Dependency],
) -> (String, String) {
    if let Ok(raw) = std::env::var("SOURCE_DATE_EPOCH")
        && let Ok(secs) = raw.trim().parse::<i64>()
        && let Some(dt) = chrono::DateTime::from_timestamp(secs, 0)
    {
        let timestamp = dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        // Components and dependencies are already sorted, so their JSON is a stable fingerprint.
        let fingerprint =
            serde_json::to_vec(&(spec_version, app_component, components, dependencies))
                .unwrap_or_default();
        let serial = format!(
            "urn:uuid:{}",
            uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, &fingerprint)
        );
        return (timestamp, serial);
    }
    let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let serial = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    (timestamp, serial)
}
