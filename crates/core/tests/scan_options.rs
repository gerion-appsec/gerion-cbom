// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Integration tests of `ScanOptions` and the scan entry points: the default options export
//! `CycloneDX` 1.7, both versions keep their shape, and `emit_unresolved` and `scan_material`
//! change the exported BOM as documented in `docs/reference/api.md`.

use gerion_cbom_core::{
    CycloneDxVersion, ScanOptions, execute_scan, model::Bom, scan_with_options,
};

const SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keys.py");

fn assert_export(bom: &Bom, version: &str) {
    assert_eq!(bom.spec_version, version);
    assert!(bom.components.iter().any(|c| c.type_ == "library"));
    // Application, 2 materials and 1 library `provides` edge.
    assert_eq!(bom.dependencies.as_ref().unwrap().len(), 4);
}

#[test]
fn rust_entry_points_default_to_1_7_and_keep_both_versions() -> anyhow::Result<()> {
    assert_eq!(CycloneDxVersion::default(), CycloneDxVersion::V1_7);
    assert_eq!(ScanOptions::default().version, CycloneDxVersion::V1_7);
    assert_export(&execute_scan(SOURCE)?, "1.7");
    for (version, text) in [
        (CycloneDxVersion::V1_6, "1.6"),
        (CycloneDxVersion::V1_7, "1.7"),
    ] {
        assert_eq!(text.parse::<CycloneDxVersion>()?, version);
        assert_eq!(version.as_str(), text);
        let options = ScanOptions {
            version,
            ..ScanOptions::default()
        };
        assert_export(&scan_with_options(SOURCE, options)?, text);
    }
    assert_eq!(
        "2".parse::<CycloneDxVersion>().unwrap_err().to_string(),
        "Supported CycloneDX versions are 1.6 and 1.7"
    );
    Ok(())
}

#[test]
fn emit_unresolved_defaults_on_and_suppresses_runtime_algorithms() -> anyhow::Result<()> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/unresolved/Config.java"
    );
    assert!(ScanOptions::default().emit_unresolved);
    for version in [CycloneDxVersion::V1_6, CycloneDxVersion::V1_7] {
        let names = |emit_unresolved: bool| -> anyhow::Result<Vec<String>> {
            let options = ScanOptions {
                version,
                emit_unresolved,
                ..ScanOptions::default()
            };
            Ok(scan_with_options(path, options)?
                .components
                .into_iter()
                .filter(|c| c.type_ == "cryptographic-asset")
                .map(|c| {
                    let flagged = c.properties.as_ref().is_some_and(|p| {
                        p.iter()
                            .any(|p| p.name == "gerion:cbom:unresolved" && p.value == "true")
                    });
                    assert_eq!(flagged, c.name.starts_with("unresolved-"));
                    c.name
                })
                .collect())
        };
        assert_eq!(names(true)?, ["AES-GCM", "unresolved-cipher"]);
        assert_eq!(names(false)?, ["AES-GCM"]);
    }
    Ok(())
}

#[test]
fn scan_material_defaults_on_and_reads_only_source_when_off() -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join(format!("gerion-cbom-material-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("keys.py"), std::fs::read(SOURCE)?)?;
    std::fs::write(dir.join("trust.jks"), [0xFE, 0xED, 0xFE, 0xED, 0, 0])?;
    std::fs::write(dir.join("nginx.conf"), "ssl_protocols TLSv1.2;\n")?;
    std::fs::write(dir.join("requirements.txt"), "cryptography==42.0.5\n")?;
    assert!(ScanOptions::default().scan_material);
    let path = dir.to_str().expect("UTF-8 path");
    let names = |scan_material: bool| -> anyhow::Result<Vec<(String, Option<String>)>> {
        let options = ScanOptions {
            scan_material,
            ..ScanOptions::default()
        };
        Ok(scan_with_options(path, options)?
            .components
            .into_iter()
            .map(|c| (c.name, c.version))
            .collect())
    };
    let with = names(true)?;
    let without = names(false)?;
    std::fs::remove_dir_all(&dir)?;
    assert!(with.contains(&("JKS".into(), None)));
    assert!(with.contains(&("TLSv1.2".into(), None)));
    assert!(with.contains(&("pyca/cryptography".into(), Some("42.0.5".into()))));
    assert!(
        without
            .iter()
            .all(|(name, version)| { version.is_none() && name != "JKS" && name != "TLSv1.2" })
    );
    assert_eq!(with.len(), without.len() + 2);
    Ok(())
}
