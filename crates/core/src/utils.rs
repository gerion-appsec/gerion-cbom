// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Normalisation of JCA-style algorithm strings (`AES/GCM/NoPadding`) and TLS protocol names
//! into catalog entries and `CryptoProperties`.
//!
//! Pure functions shared by both languages. `parse_jca_string` lives with the JVM handlers
//! (`lang::jvm::names`) and is re-exported here, its public path.

use crate::model::{CryptoProperties, ProtocolProperties};

pub use crate::lang::jvm::names::parse_jca_string;

/// One spelling of TLS, SSL and DTLS for code and configuration: `TLSv1.0` to `TLSv1.3`
/// or `TLS` without a version, `SSLv3` / `SSLv2`, `DTLSv1.0` / `DTLSv1.2`. Accepts JSSE,
/// OpenSSL, Python and configuration spellings (`TLSv1`, `TLSv1_2`, `TLS1.2`, `SSLv3.0`,
/// `PROTOCOL_TLSv1_1`); `SSLv23` and `PROTOCOL_TLS_CLIENT` negotiate and are `TLS`.
/// Returns the name, the `protocolProperties.type` (`tls` or `dtls`) and the version.
pub fn normalize_protocol(raw: &str) -> Option<(String, &'static str, Option<String>)> {
    let upper = raw
        .trim()
        .trim_matches(['"', '\''])
        .to_ascii_uppercase()
        .replace('_', ".");
    let upper = upper.strip_prefix("PROTOCOL.").unwrap_or(&upper);
    // JSSE `SSLv2Hello` is the SSL 2.0-compatible hello format, not SSL 2.0 itself.
    if upper == "SSLV2HELLO" {
        return Some(("SSLv2Hello".into(), "tls", None));
    }
    let (family, rest) = ["DTLS", "TLS", "SSL"]
        .into_iter()
        .find_map(|f| upper.strip_prefix(f).map(|rest| (f, rest)))?;
    let version = rest.strip_prefix('V').unwrap_or(rest);
    let negotiated = matches!(version, "" | ".CLIENT" | ".SERVER" | ".METHOD")
        || (family == "SSL" && version == "23");
    if negotiated {
        return match family {
            "DTLS" => Some(("DTLS".into(), "dtls", None)),
            _ => Some(("TLS".into(), "tls", None)),
        };
    }
    let version = match (family, version) {
        ("TLS" | "DTLS", "1" | "1.0" | "10") => "1.0",
        ("TLS", "1.1" | "11") => "1.1",
        ("TLS" | "DTLS", "1.2" | "12") => "1.2",
        ("TLS" | "DTLS", "1.3" | "13") => "1.3",
        ("SSL", "2" | "2.0") => "2.0",
        ("SSL", "3" | "3.0") => "3.0",
        _ => return None,
    };
    Some(match family {
        "SSL" => (
            format!("SSLv{}", &version[..1]),
            "tls",
            Some(version.into()),
        ),
        "DTLS" => (format!("DTLSv{version}"), "dtls", Some(version.into())),
        _ => (format!("TLSv{version}"), "tls", Some(version.into())),
    })
}

/// Name and protocol properties of a protocol named `raw` in code or configuration,
/// normalized by [`normalize_protocol`]. Other values (`Default`) keep their spelling,
/// with type `tls` when they start with TLS or SSL and `other` otherwise.
pub fn protocol_properties(raw: &str) -> (String, CryptoProperties) {
    let (name, type_, version) = normalize_protocol(raw).unwrap_or_else(|| {
        let upper = raw.to_ascii_uppercase();
        let type_ = if upper.starts_with("DTLS") {
            "dtls"
        } else if upper.starts_with("TLS") || upper.starts_with("SSL") {
            "tls"
        } else {
            "other"
        };
        (
            raw.to_string(),
            type_,
            raw.split_once(['v', 'V']).map(|(_, v)| v.into()),
        )
    });
    let props = CryptoProperties {
        asset_type: "protocol".into(),
        oid: None,
        algorithm_properties: None,
        related_crypto_material_properties: None,
        certificate_properties: None,
        protocol_properties: Some(ProtocolProperties {
            type_: type_.into(),
            version,
            cipher_suites: Vec::new(),
            cipher_string: None,
        }),
    };
    (name, props)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::lookup_algorithm;

    #[test]
    fn test_parse_jca_basic() {
        let (name, props) = parse_jca_string("AES").unwrap();
        assert_eq!(name, "AES");
        assert_eq!(props.asset_type, "algorithm");
        assert_eq!(props.oid.as_deref(), Some("2.16.840.1.101.3.4.1"));
        assert_eq!(
            props.algorithm_properties.unwrap().primitive.as_deref(),
            Some("block-cipher")
        );
    }

    #[test]
    fn test_parse_jca_full() {
        let (name, props) = parse_jca_string("AES/GCM/NoPadding").unwrap();
        assert_eq!(name, "AES-GCM");
        assert_eq!(props.oid.as_deref(), Some("2.16.840.1.101.3.4.1"));
        let algo_props = props.algorithm_properties.unwrap();
        assert_eq!(algo_props.primitive.as_deref(), Some("ae"));
        assert_eq!(algo_props.mode.as_deref(), Some("gcm"));
        assert_eq!(algo_props.padding.as_deref(), Some("raw"));
        assert_eq!(algo_props.parameter_set_identifier, None);
    }

    #[test]
    fn registry_mac_keeps_oid() {
        let (name, props) = parse_jca_string("HmacSHA256").unwrap();
        assert_eq!(name, "HMAC-SHA-256");
        assert_eq!(props.oid.as_deref(), Some("1.2.840.113549.2.9"));
    }

    #[test]
    fn test_parse_jca_blacklist() {
        assert!(parse_jca_string("BC").is_none());
        assert!(parse_jca_string("SunJCE").is_none());
    }

    #[test]
    fn test_parse_jca_pqc_and_exotic() {
        // PQC
        let (_, kyber) = parse_jca_string("ML-KEM-512").unwrap();
        assert_eq!(kyber.oid.as_deref(), Some("2.16.840.1.101.3.4.4.1")); // NIST FIPS 203

        let (_, complex) = parse_jca_string("PBEWITHSHAAND128BITAES-CBC-BC").unwrap();
        assert_eq!(complex.oid, None);

        let (_, sha1rsa) = parse_jca_string("SHA1withRSA").unwrap();
        assert_eq!(
            sha1rsa.algorithm_properties.unwrap().primitive.as_deref(),
            Some("signature")
        );

        let (_, camellia) = parse_jca_string("Camellia/CBC/PKCS5Padding").unwrap();
        assert_eq!(
            camellia.algorithm_properties.unwrap().mode.as_deref(),
            Some("cbc")
        );
    }

    #[test]
    fn test_parse_jca_standard_signature_oids() {
        let cases = [
            (
                "SHA256withECDSA",
                "ECDSA-P-256-SHA-256",
                "1.2.840.10045.4.3.2",
            ),
            (
                "SHA384withECDSA",
                "ECDSA-P-384-SHA-384",
                "1.2.840.10045.4.3.3",
            ),
            (
                "SHA512withECDSA",
                "ECDSA-P-521-SHA-512",
                "1.2.840.10045.4.3.4",
            ),
            ("SHA224withECDSA", "SHA224withECDSA", "1.2.840.10045.4.3.1"),
            ("SHA1withECDSA", "SHA1withECDSA", "1.2.840.10045.4.1"),
            (
                "SHA256withRSA",
                "RSA-PKCS1-1.5-SHA-256",
                "1.2.840.113549.1.1.11",
            ),
            (
                "SHA384withRSA",
                "RSA-PKCS1-1.5-SHA-384",
                "1.2.840.113549.1.1.12",
            ),
            (
                "SHA512withRSA",
                "RSA-PKCS1-1.5-SHA-512",
                "1.2.840.113549.1.1.13",
            ),
            (
                "SHA224withRSA",
                "RSA-PKCS1-1.5-SHA-224",
                "1.2.840.113549.1.1.14",
            ),
            ("SHA1withRSA", "RSA-PKCS1-1.5-SHA-1", "1.2.840.113549.1.1.5"),
            ("MD5withRSA", "RSA-PKCS1-1.5-MD5", "1.2.840.113549.1.1.4"),
            ("SHA1withDSA", "SHA1withDSA", "1.2.840.10040.4.3"),
            ("SHA224withDSA", "SHA224withDSA", "2.16.840.1.101.3.4.3.1"),
            ("SHA256withDSA", "SHA256withDSA", "2.16.840.1.101.3.4.3.2"),
        ];

        for (raw, expected_name, expected_oid) in cases {
            let (name, props) = parse_jca_string(raw).unwrap();
            assert_eq!(name, expected_name, "name mismatch for {raw}");
            assert_eq!(
                props.oid.as_deref(),
                Some(expected_oid),
                "OID mismatch for {raw}"
            );
            assert_eq!(
                props.algorithm_properties.unwrap().primitive.as_deref(),
                Some("signature"),
                "primitive mismatch for {raw}"
            );
        }
    }

    fn base_tuple(
        props: &CryptoProperties,
    ) -> (Option<&str>, Option<&str>, Option<&str>, Vec<&str>) {
        let algo = props
            .algorithm_properties
            .as_ref()
            .expect("algorithm properties");
        (
            props.oid.as_deref(),
            algo.primitive.as_deref(),
            algo.parameter_set_identifier.as_deref(),
            algo.crypto_functions.iter().map(String::as_str).collect(),
        )
    }

    #[test]
    fn test_catalog_base_property_parity() {
        use crate::scanner::{JavaScanner, PythonScanner, Scanner};

        for key in ["SHA256", "AES-256", "ML-DSA-44"] {
            let (cat_name, cat_type) = lookup_algorithm(key).expect("catalog entry");
            let cat_props = cat_type.into_properties();
            let (jca_name, jca_props) = parse_jca_string(key).expect("jca parse");
            assert_eq!(jca_name, cat_name);
            assert_eq!(base_tuple(&jca_props), base_tuple(&cat_props));
        }

        let (_, sha_cat) = lookup_algorithm("SHA256").unwrap();
        let expected_sha = sha_cat.into_properties();

        let java_jca = JavaScanner
            .scan_code(
                "Jca.java",
                r#"class Jca { void f() { MessageDigest.getInstance("SHA-256"); } }"#,
            )
            .unwrap();
        let java_jca_sha = java_jca.iter().find(|f| f.name == "SHA-256").unwrap();
        assert_eq!(
            base_tuple(java_jca_sha.properties.as_ref().unwrap()),
            base_tuple(&expected_sha)
        );

        let java_ctor = JavaScanner
            .scan_code(
                "Ctor.java",
                "class Ctor { void f() { new SHA256Digest(); } }",
            )
            .unwrap();
        let java_ctor_sha = java_ctor.iter().find(|f| f.name == "SHA-256").unwrap();
        assert_eq!(
            base_tuple(java_ctor_sha.properties.as_ref().unwrap()),
            base_tuple(&expected_sha)
        );

        let py = PythonScanner
            .scan_code(
                "h.py",
                "from cryptography.hazmat.primitives import hashes\nhashes.SHA256()\n",
            )
            .unwrap();
        let py_sha = py.iter().find(|f| f.name == "SHA-256").unwrap();
        assert_eq!(
            base_tuple(py_sha.properties.as_ref().unwrap()),
            base_tuple(&expected_sha)
        );

        let (_, mldsa_cat) = lookup_algorithm("ML-DSA-44").unwrap();
        let expected_mldsa = mldsa_cat.into_properties();
        let java_mldsa_jca = JavaScanner
            .scan_code(
                "PqcJca.java",
                r#"class PqcJca { void f() { Signature.getInstance("ML-DSA-44"); } }"#,
            )
            .unwrap();
        let mldsa_jca = java_mldsa_jca
            .iter()
            .find(|f| f.name == "ML-DSA-44")
            .unwrap();
        assert_eq!(
            base_tuple(mldsa_jca.properties.as_ref().unwrap()),
            base_tuple(&expected_mldsa)
        );

        let java_mldsa_bc = JavaScanner
            .scan_code(
                "PqcBc.java",
                concat!(
                    "import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;\n",
                    "import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;\n",
                    "import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyParameters;\n",
                    "class PqcBc {\n",
                    "    void f() {\n",
                    "        MLDSASigner s = new MLDSASigner();\n",
                    "        s.init(true, new MLDSAKeyParameters(true, MLDSAParameters.ml_dsa_44));\n",
                    "    }\n",
                    "}\n",
                ),
            )
            .unwrap();
        let mldsa_bc = java_mldsa_bc
            .iter()
            .find(|f| f.name == "ML-DSA-44")
            .unwrap();
        assert_eq!(
            base_tuple(mldsa_bc.properties.as_ref().unwrap()),
            base_tuple(&expected_mldsa)
        );
    }

    #[test]
    fn test_parse_jca_key_wrap_eddsa_and_oaep() {
        let (kw128, props) = parse_jca_string("AESWrap_128").unwrap();
        assert_eq!(kw128, "AES-128-KeyWrap");
        assert_eq!(props.oid.as_deref(), Some("2.16.840.1.101.3.4.1.5"));
        let algo = props.algorithm_properties.unwrap();
        assert_eq!(algo.primitive.as_deref(), Some("key-wrap"));
        assert_eq!(algo.nist_quantum_security_level, Some(1));

        let (eddsa, ed_props) = parse_jca_string("EdDSA").unwrap();
        assert_eq!(eddsa, "EdDSA");
        let ed_algo = ed_props.algorithm_properties.unwrap();
        assert_eq!(ed_algo.primitive.as_deref(), Some("signature"));
        assert_eq!(ed_algo.nist_quantum_security_level, Some(0));

        let (oaep, oaep_props) = parse_jca_string("OAEP").unwrap();
        assert_eq!(oaep, "RSA-OAEP");
        assert_eq!(oaep_props.oid.as_deref(), Some("1.2.840.113549.1.1.7"));
    }

    #[test]
    fn protocol_spellings_are_one() {
        let n = |raw: &str| normalize_protocol(raw);
        for raw in [
            "TLSv1",
            "TLSv1.0",
            "tlsv1",
            "TLS1.0",
            "PROTOCOL_TLSv1",
            "TLSv1_0",
        ] {
            assert_eq!(
                n(raw),
                Some(("TLSv1.0".into(), "tls", Some("1.0".into()))),
                "{raw}"
            );
        }
        assert_eq!(n("TLSv1_2").map(|x| x.0).as_deref(), Some("TLSv1.2"));
        assert_eq!(
            n("PROTOCOL_TLSv1_1").map(|x| x.0).as_deref(),
            Some("TLSv1.1")
        );
        assert_eq!(
            n("SSLv3"),
            Some(("SSLv3".into(), "tls", Some("3.0".into())))
        );
        assert_eq!(n("SSLv3.0").map(|x| x.0).as_deref(), Some("SSLv3"));
        assert_eq!(n("SSLv2").map(|x| x.2), Some(Some("2.0".into())));
        assert_eq!(n("SSLv23"), Some(("TLS".into(), "tls", None)));
        assert_eq!(n("PROTOCOL_TLS_CLIENT"), Some(("TLS".into(), "tls", None)));
        assert_eq!(n("TLS"), Some(("TLS".into(), "tls", None)));
        assert_eq!(
            n("DTLSv1.2"),
            Some(("DTLSv1.2".into(), "dtls", Some("1.2".into())))
        );
        assert_eq!(n("TLSv1.4"), None);
        assert_eq!(n("all"), None);
        assert_eq!(protocol_properties("Default").0, "Default");
        assert_eq!(n("SSLv2Hello"), Some(("SSLv2Hello".into(), "tls", None)));
        let type_of = |raw: &str| {
            protocol_properties(raw)
                .1
                .protocol_properties
                .map(|p| p.type_)
        };
        assert_eq!(type_of("DTLSv1.9").as_deref(), Some("dtls"));
        assert_eq!(type_of("Default").as_deref(), Some("other"));
    }
}
