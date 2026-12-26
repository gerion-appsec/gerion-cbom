// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Integration tests of `export_bom`: hand-built findings are exported without touching the
//! filesystem and the `CycloneDX` 1.6 and 1.7 shapes, links between assets and coverage
//! properties are checked, as is the repository and commit of a checkout. They use only the
//! public API, as the Python binding does.

use std::collections::HashMap;

use gerion_cbom_core::{
    CycloneDxVersion, ScanCoverage, ScanOptions, VcsReference,
    catalog::lookup_algorithm,
    export_bom,
    finding::{Confidence, FileLocation, Finding, FindingKind},
    model::CryptoProperties,
};

fn synthetic_findings() -> Vec<Finding> {
    let (_, aes_type) = lookup_algorithm("AES-256").expect("AES-256 in catalog");
    vec![
        Finding {
            direct_algorithm: None,
            provider_purl: Some("pkg:pypi/cryptography".into()),
            kind: FindingKind::Asset,
            name: "AES-256".into(),
            description: "Detected AES-256".into(),
            properties: Some(aes_type.into_properties()),
            location: FileLocation {
                symbol: None,
                confidence: Confidence::Direct,
                path: "src/app.py".into(),
                line: 10,
                offset: 4,
                snippet: Some("AES-256".into()),
            },
            purl: None,
        },
        Finding {
            direct_algorithm: Some("AES-256".to_string().into()),
            provider_purl: None,
            kind: FindingKind::Asset,
            name: "secret-key".into(),
            description: "Detected secret key".into(),
            properties: Some(CryptoProperties::from_material("secret-key")),
            location: FileLocation {
                symbol: None,
                confidence: Confidence::Direct,
                path: "src/app.py".into(),
                line: 10,
                offset: 4,
                snippet: Some("generate_key".into()),
            },
            purl: None,
        },
        Finding {
            direct_algorithm: None,
            provider_purl: None,
            kind: FindingKind::Library,
            name: "pyca/cryptography".into(),
            description: "Detected library import: cryptography".into(),
            properties: None,
            location: FileLocation {
                symbol: None,
                confidence: Confidence::Direct,
                path: "src/app.py".into(),
                line: 1,
                offset: 0,
                snippet: Some("cryptography".into()),
            },
            purl: Some("pkg:pypi/cryptography".into()),
        },
    ]
}

#[test]
fn export_bom_handles_versions_links_and_coverage_without_filesystem() {
    let coverage = ScanCoverage {
        files_scanned: 2,
        failures: vec!["bad.py: syntax errors".into()],
        walk_errors: vec![],
        root_name: Some("demo-app".into()),
        root_version: Some("1.2.3".into()),
        ..ScanCoverage::default()
    };

    for (version, expected_version) in [
        (CycloneDxVersion::V1_6, "1.6"),
        (CycloneDxVersion::V1_7, "1.7"),
    ] {
        let bom = export_bom(
            synthetic_findings(),
            coverage.clone(),
            ScanOptions {
                version,
                ..ScanOptions::default()
            },
        );

        assert_eq!(bom.spec_version, expected_version);

        let app = bom
            .metadata
            .as_ref()
            .and_then(|m| m.component.as_ref())
            .expect("application metadata component");
        assert_eq!(app.type_, "application");
        assert_eq!(app.name, "demo-app");
        assert_eq!(app.version.as_deref(), Some("1.2.3"));
        assert_eq!(app.bom_ref.as_deref(), Some("app:demo-app"));
        assert!(app.external_references.is_empty() && app.pedigree.is_none());

        assert!(bom.components.iter().any(|c| c.type_ == "library"));
        assert_eq!(bom.components.len(), 3);

        let algo = bom
            .components
            .iter()
            .find(|c| {
                c.crypto_properties
                    .as_ref()
                    .is_some_and(|p| p.asset_type == "algorithm")
            })
            .expect("algorithm component");
        let algo_ref = algo.bom_ref.as_deref().expect("algorithm bom-ref");
        // AES-256 without a mode has the AES OID: the arc .42 is AES-256-CBC.
        assert_eq!(algo_ref, "crypto/algorithm/aes-256@2.16.840.1.101.3.4.1");
        let algo_props = algo
            .crypto_properties
            .as_ref()
            .and_then(|p| p.algorithm_properties.as_ref())
            .expect("algorithm properties");
        if version == CycloneDxVersion::V1_7 {
            assert_eq!(algo_props.algorithm_family.as_deref(), Some("AES"));
        } else {
            assert_eq!(algo_props.algorithm_family, None);
        }

        let key = bom
            .components
            .iter()
            .find(|c| {
                c.crypto_properties
                    .as_ref()
                    .is_some_and(|p| p.asset_type == "related-crypto-material")
            })
            .expect("material component");
        let key_ref = key.bom_ref.as_deref().expect("key bom-ref");
        assert_eq!(key_ref, "crypto/secret-key/aes-256");
        let mat_props = key
            .crypto_properties
            .as_ref()
            .and_then(|p| p.related_crypto_material_properties.as_ref())
            .expect("material properties");
        assert_eq!(mat_props.algorithm_ref.as_deref(), Some(algo_ref));

        if version == CycloneDxVersion::V1_7 {
            assert_eq!(mat_props.related_cryptographic_assets.len(), 1);
            assert_eq!(mat_props.related_cryptographic_assets[0].kind, "algorithm");
            assert_eq!(
                mat_props.related_cryptographic_assets[0].reference,
                algo_ref
            );
        } else {
            assert!(mat_props.related_cryptographic_assets.is_empty());
        }

        let deps = bom.dependencies.as_ref().expect("dependencies");
        let dep_by_ref: HashMap<&str, _> = deps.iter().map(|d| (d.ref_.as_str(), d)).collect();
        assert_eq!(deps.len(), 3);
        assert_eq!(dep_by_ref[key_ref].depends_on, vec![algo_ref.to_string()]);
        assert!(
            dep_by_ref["app:demo-app"]
                .depends_on
                .contains(&algo_ref.to_string())
        );
        assert!(
            dep_by_ref["app:demo-app"]
                .depends_on
                .contains(&key_ref.to_string())
        );
        assert_eq!(
            dep_by_ref["pkg:pypi/cryptography"].provides,
            vec![algo_ref.to_string()]
        );
        assert!(
            dep_by_ref["app:demo-app"]
                .depends_on
                .contains(&"pkg:pypi/cryptography".to_string())
        );

        let props: HashMap<&str, &str> = bom
            .metadata
            .as_ref()
            .and_then(|m| m.properties.as_ref())
            .expect("coverage properties")
            .iter()
            .map(|p| (p.name.as_str(), p.value.as_str()))
            .collect();
        assert_eq!(props.get("gerion:cbom:files-scanned"), Some(&"2"));
        assert_eq!(props.get("gerion:cbom:files-failed"), Some(&"1"));
        assert_eq!(props.get("gerion:cbom:walk-errors"), Some(&"0"));
        assert_eq!(
            props.get("gerion:cbom:scan-error"),
            Some(&"bad.py: syntax errors")
        );
    }
}

#[test]
fn export_bom_records_repository_and_commit_of_a_checkout() {
    let coverage = ScanCoverage {
        root_name: Some("demo".into()),
        ..ScanCoverage::default()
    };
    let options = ScanOptions {
        vcs: Some(VcsReference {
            url: "https://example.com/org/demo".into(),
            commit: "0123456789abcdef0123456789abcdef01234567".into(),
        }),
        ..ScanOptions::default()
    };
    let bom = export_bom(synthetic_findings(), coverage, options);
    let app = serde_json::to_value(bom.metadata.and_then(|m| m.component)).expect("JSON");
    assert_eq!(
        app,
        serde_json::json!({
            "bom-ref": "app:demo",
            "type": "application",
            "name": "demo",
            "externalReferences": [{"type": "vcs", "url": "https://example.com/org/demo"}],
            "pedigree": {"commits": [{"uid": "0123456789abcdef0123456789abcdef01234567"}]},
        })
    );
}
