// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! TLS cipher-suite names. `cipherSuites` lists IANA names (RFC 8446 and the IANA TLS Cipher
//! Suites registry); JSSE `SSL_` names and OpenSSL single-suite names are mapped to them,
//! with the two-byte identifier when this table knows the suite.
//!
//! Used by the configuration-file scanner to turn a configured name into an asset.

/// (IANA name, OpenSSL name, identifier bytes).
const SUITES: &[(&str, &str, [u8; 2])] = &[
    (
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_128_GCM_SHA256",
        [0x13, 0x01],
    ),
    (
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_256_GCM_SHA384",
        [0x13, 0x02],
    ),
    (
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
        [0x13, 0x03],
    ),
    (
        "TLS_AES_128_CCM_SHA256",
        "TLS_AES_128_CCM_SHA256",
        [0x13, 0x04],
    ),
    (
        "TLS_AES_128_CCM_8_SHA256",
        "TLS_AES_128_CCM_8_SHA256",
        [0x13, 0x05],
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        [0xC0, 0x2B],
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        [0xC0, 0x2C],
    ),
    (
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
        [0xC0, 0x2F],
    ),
    (
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
        [0xC0, 0x30],
    ),
    (
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "ECDHE-RSA-CHACHA20-POLY1305",
        [0xCC, 0xA8],
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        [0xCC, 0xA9],
    ),
    (
        "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "DHE-RSA-CHACHA20-POLY1305",
        [0xCC, 0xAA],
    ),
    (
        "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        "DHE-RSA-AES128-GCM-SHA256",
        [0x00, 0x9E],
    ),
    (
        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        "DHE-RSA-AES256-GCM-SHA384",
        [0x00, 0x9F],
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        "ECDHE-ECDSA-AES128-SHA256",
        [0xC0, 0x23],
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        "ECDHE-ECDSA-AES256-SHA384",
        [0xC0, 0x24],
    ),
    (
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        "ECDHE-RSA-AES128-SHA256",
        [0xC0, 0x27],
    ),
    (
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        "ECDHE-RSA-AES256-SHA384",
        [0xC0, 0x28],
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        "ECDHE-ECDSA-AES128-SHA",
        [0xC0, 0x09],
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        "ECDHE-ECDSA-AES256-SHA",
        [0xC0, 0x0A],
    ),
    (
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        "ECDHE-RSA-AES128-SHA",
        [0xC0, 0x13],
    ),
    (
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        "ECDHE-RSA-AES256-SHA",
        [0xC0, 0x14],
    ),
    (
        "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        "DHE-RSA-AES128-SHA",
        [0x00, 0x33],
    ),
    (
        "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        "DHE-RSA-AES256-SHA",
        [0x00, 0x39],
    ),
    (
        "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        "DHE-RSA-AES128-SHA256",
        [0x00, 0x67],
    ),
    (
        "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        "DHE-RSA-AES256-SHA256",
        [0x00, 0x6B],
    ),
    (
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "AES128-GCM-SHA256",
        [0x00, 0x9C],
    ),
    (
        "TLS_RSA_WITH_AES_256_GCM_SHA384",
        "AES256-GCM-SHA384",
        [0x00, 0x9D],
    ),
    (
        "TLS_RSA_WITH_AES_128_CBC_SHA256",
        "AES128-SHA256",
        [0x00, 0x3C],
    ),
    (
        "TLS_RSA_WITH_AES_256_CBC_SHA256",
        "AES256-SHA256",
        [0x00, 0x3D],
    ),
    ("TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA", [0x00, 0x2F]),
    ("TLS_RSA_WITH_AES_256_CBC_SHA", "AES256-SHA", [0x00, 0x35]),
    (
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        "DES-CBC3-SHA",
        [0x00, 0x0A],
    ),
    (
        "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        "ECDHE-RSA-DES-CBC3-SHA",
        [0xC0, 0x12],
    ),
    (
        "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
        "EDH-RSA-DES-CBC3-SHA",
        [0x00, 0x16],
    ),
    // OpenSSL 1.1 renamed the `EDH-` suites `DHE-`; both spellings are in use.
    (
        "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
        "DHE-RSA-DES-CBC3-SHA",
        [0x00, 0x16],
    ),
    ("TLS_RSA_WITH_RC4_128_SHA", "RC4-SHA", [0x00, 0x05]),
    ("TLS_RSA_WITH_RC4_128_MD5", "RC4-MD5", [0x00, 0x04]),
    (
        "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
        "ECDHE-RSA-RC4-SHA",
        [0xC0, 0x11],
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
        "ECDHE-ECDSA-RC4-SHA",
        [0xC0, 0x07],
    ),
    ("TLS_RSA_WITH_NULL_MD5", "NULL-MD5", [0x00, 0x01]),
    ("TLS_RSA_WITH_NULL_SHA", "NULL-SHA", [0x00, 0x02]),
    ("TLS_RSA_WITH_NULL_SHA256", "NULL-SHA256", [0x00, 0x3B]),
    (
        "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
        "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
        [0x00, 0xFF],
    ),
];

/// The IANA name of a configured suite and its identifier bytes (`["0xC0", "0x2F"]`)
/// when known. JSSE `SSL_` names become `TLS_`; OpenSSL names in the table become
/// their IANA name; other names, including OpenSSL names missing from the table, are
/// kept as written.
pub fn canonical_suite(name: &str) -> (String, Vec<String>) {
    let name = name.trim();
    let iana = name
        .strip_prefix("SSL_")
        .map_or_else(|| name.to_string(), |rest| format!("TLS_{rest}"));
    let entry = SUITES
        .iter()
        .find(|(i, _, _)| *i == iana)
        .or_else(|| SUITES.iter().find(|(_, o, _)| o.eq_ignore_ascii_case(name)));
    match entry {
        Some((i, _, id)) => (
            (*i).to_string(),
            id.iter().map(|b| format!("0x{b:02X}")).collect(),
        ),
        None => (iana, Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suites_map_to_iana_names() {
        assert_eq!(
            canonical_suite("ECDHE-RSA-AES128-GCM-SHA256"),
            (
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
                vec!["0xC0".into(), "0x2F".into()]
            )
        );
        assert_eq!(
            canonical_suite("SSL_RSA_WITH_RC4_128_SHA").0,
            "TLS_RSA_WITH_RC4_128_SHA"
        );
        assert_eq!(canonical_suite("rc4-sha").0, "TLS_RSA_WITH_RC4_128_SHA");
        for alias in ["EDH-RSA-DES-CBC3-SHA", "DHE-RSA-DES-CBC3-SHA"] {
            assert_eq!(
                canonical_suite(alias).0,
                "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"
            );
        }
        assert_eq!(
            canonical_suite("DHE-RSA-CAMELLIA128-SHA").0,
            "DHE-RSA-CAMELLIA128-SHA"
        );
        assert_eq!(
            canonical_suite("TLS_FOO_WITH_BAR"),
            ("TLS_FOO_WITH_BAR".into(), Vec::new())
        );
    }
}
