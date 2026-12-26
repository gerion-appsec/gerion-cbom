// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Certificates, keys and keystores checked into the scanned tree.
//!
//! Only public facts leave this module: certificate fields, key algorithms and sizes, and
//! store types. Key bytes and private values are decoded in memory to read the algorithm and
//! size, and are never copied into a finding. Runs in the pipeline on files that
//! `is_material_file` accepts.

use std::path::Path;

use base64ct::{Base64, Encoding};
use const_oid::ObjectIdentifier;
use der::asn1::{AnyRef, UintRef};
use der::{Decode, Reader, SliceReader, Tag, Tagged};
use x509_cert::Certificate;

use crate::catalog::lookup_algorithm;
use crate::finding::{Confidence, FileLocation, Finding, FindingKind};
use crate::model::{AlgorithmProperties, CertificateProperties, CryptoProperties};

/// Largest certificate, key or keystore file that is read.
pub const MAX_MATERIAL_BYTES: u64 = 1 << 20;

/// `format` of a certificate's subject public key.
const CERTIFICATE_KEY_FORMAT: &str = "X.509";

/// Name of a keystore whose type is a placeholder.
pub const UNRESOLVED_KEYSTORE: &str = "unresolved-keystore";

/// Whether a file may hold a certificate, key or keystore.
pub fn is_material_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "the name is lowercased above, so the comparison is already case-insensitive"
    )]
    if lower.starts_with("id_") && (!lower.contains('.') || lower.ends_with(".pub")) {
        return true;
    }
    matches!(
        lower.rsplit_once('.').map(|(_, ext)| ext),
        Some("pem" | "crt" | "cer" | "der" | "p12" | "pfx" | "jks" | "key" | "pub")
    )
}

/// Whether a string literal passed to a keystore or certificate loader names a
/// file, and so may be written as `loads <path>`. Only a path-like value qualifies:
/// a known material file name, or a final segment with a short extension, made of
/// path characters only, without a run of 32 letters and digits. Inline keystores
/// (base64), PEM text and passwords do not,
/// so they never reach the output.
pub fn is_path_literal(value: &str) -> bool {
    const MAX_SEGMENT: usize = 64;
    // A run of 32 letters and digits looks like encoded bytes, not a file name.
    const MAX_RUN: usize = 32;
    let path_chars = |c: char| c.is_ascii_alphanumeric() || "._-/\\:~$@".contains(c);
    if value.is_empty() || value.len() > 512 || !value.chars().all(path_chars) {
        return false;
    }
    let segments: Vec<&str> = value.split(['/', '\\']).collect();
    let long_run = |s: &str| {
        s.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|run| run.len() >= MAX_RUN)
    };
    if segments
        .iter()
        .any(|s| s.len() > MAX_SEGMENT || long_run(s))
    {
        return false;
    }
    let last = segments.last().copied().unwrap_or_default();
    let last = last.rsplit_once(':').map_or(last, |(_, name)| name);
    if is_material_file(Path::new(last)) {
        return true;
    }
    last.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && (1..=8).contains(&ext.len())
            && ext.chars().all(|c| c.is_ascii_alphanumeric())
    })
}

/// A keystore (`PKCS12`) of a store type, as related material of type `other`
/// whose `format` is the store type.
pub fn keystore_properties(store_type: Option<&str>) -> CryptoProperties {
    let mut props = CryptoProperties::from_material("other");
    if let Some(material) = props.related_crypto_material_properties.as_mut() {
        material.format = store_type.map(normalize_store_type);
        material.kind = Some(KEYSTORE_KIND.into());
    }
    props
}

/// `gerion:cbom:material-kind` of a keystore.
pub const KEYSTORE_KIND: &str = "keystore";
/// `gerion:cbom:material-kind` of a TLS certificate chain with its private key.
pub const CREDENTIAL_KIND: &str = "credential";
/// Certificates loaded as trust anchors: never a component of their own.
pub const TRUST_ANCHORS_KIND: &str = "trust-anchors";
/// Name of a TLS credential loaded from PEM files.
pub const TLS_CREDENTIAL: &str = "TLS-credential-PEM";

/// A TLS certificate chain and private key loaded from PEM files
/// (`ssl.SSLContext.load_cert_chain`), as related material of type `credential`.
pub fn credential_properties() -> CryptoProperties {
    let mut props = CryptoProperties::from_material("credential");
    if let Some(material) = props.related_crypto_material_properties.as_mut() {
        material.format = Some("PEM".into());
        material.kind = Some(CREDENTIAL_KIND.into());
    }
    props
}

/// Trust anchors loaded from a file (`ssl.SSLContext.load_verify_locations`): the
/// export adds the call site to the certificates of that file and keeps nothing else.
pub fn trust_anchor_properties() -> CryptoProperties {
    let mut props = CryptoProperties::from_material("other");
    if let Some(material) = props.related_crypto_material_properties.as_mut() {
        material.kind = Some(TRUST_ANCHORS_KIND.into());
    }
    props
}

/// The `kind` of related material, from its properties.
pub fn material_kind(props: Option<&CryptoProperties>) -> Option<&str> {
    props?
        .related_crypto_material_properties
        .as_ref()?
        .kind
        .as_deref()
}

/// `pkcs12`, `PKCS#12` → `PKCS12`; other types upper-cased.
pub fn normalize_store_type(raw: &str) -> String {
    const MAX: usize = 32;
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "PKCS#12" | "P12" | "PFX" => "PKCS12".into(),
        _ if upper.chars().count() > MAX => {
            let mut cut: String = upper.chars().take(MAX - 1).collect();
            cut.push('…');
            cut
        }
        _ => upper,
    }
}

/// The component name of a keystore material: its store type, as the code or file
/// names it (`PKCS12`), or `unresolved-keystore`.
pub fn keystore_name(format: Option<&str>) -> String {
    format.map_or_else(|| UNRESOLVED_KEYSTORE.to_string(), str::to_string)
}

/// Whether related material is a keystore, by its `kind`.
pub fn is_keystore(props: Option<&CryptoProperties>) -> bool {
    material_kind(props) == Some(KEYSTORE_KIND)
}

#[derive(Debug)]
struct Site<'a> {
    path: &'a str,
    line: usize,
}

impl Site<'_> {
    fn finding(
        &self,
        name: String,
        props: CryptoProperties,
        symbol: &str,
        context: String,
    ) -> Finding {
        Finding {
            direct_algorithm: None,
            provider_purl: None,
            kind: FindingKind::Asset,
            name,
            description: format!("Detected {context}"),
            properties: Some(props),
            purl: None,
            location: FileLocation {
                symbol: Some(symbol.into()),
                confidence: Confidence::Direct,
                path: self.path.into(),
                line: self.line,
                offset: 0,
                snippet: Some(context),
            },
        }
    }
}

/// Findings for one certificate, key or keystore file. `bytes` is the whole file.
pub fn scan_material_file(path: &str, bytes: &[u8]) -> Vec<Finding> {
    let extension = path
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match extension.as_str() {
        "p12" | "pfx" | "jks" => return keystore_file(path, bytes),
        _ => {}
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return der_file(path, bytes, &extension);
    };
    if text.contains("-----BEGIN ") {
        return pem_file(path, text, &extension);
    }
    let ssh: Vec<Finding> = text
        .lines()
        .enumerate()
        .filter_map(|(i, line)| ssh_public_key_line(&Site { path, line: i + 1 }, line))
        .flatten()
        .collect();
    if !ssh.is_empty() {
        return ssh;
    }
    der_file(path, bytes, &extension)
}

/// A password-protected store: only its type, from the file's magic number.
fn keystore_file(path: &str, bytes: &[u8]) -> Vec<Finding> {
    let store = match bytes {
        [0xFE, 0xED, 0xFE, 0xED, ..] => "JKS",
        [0xCE, 0xCE, 0xCE, 0xCE, ..] => "JCEKS",
        [0x30, ..] => "PKCS12",
        _ => return Vec::new(),
    };
    let site = Site { path, line: 1 };
    vec![site.finding(
        keystore_name(Some(store)),
        keystore_properties(Some(store)),
        "keystore file",
        format!("{store} keystore file (contents not read)"),
    )]
}

fn der_file(path: &str, bytes: &[u8], extension: &str) -> Vec<Finding> {
    if bytes.first() != Some(&0x30) {
        return Vec::new();
    }
    let site = Site { path, line: 1 };
    if let Ok(cert) = Certificate::from_der(bytes) {
        return certificate_findings(&site, &cert, extension, "DER");
    }
    der_key(&site, bytes, "DER").unwrap_or_default()
}

/// A key encoded as DER without a PEM label: public key info, PKCS#8 or PKCS#1.
fn der_key(site: &Site, der: &[u8], format: &str) -> Option<Vec<Finding>> {
    if let Ok(spki) = spki::SubjectPublicKeyInfoRef::from_der(der) {
        return Some(spki_findings(
            site,
            &spki,
            "public-key",
            format,
            "public key",
        ));
    }
    if let Ok(info) = pkcs8::PrivateKeyInfoRef::from_der(der) {
        return Some(pkcs8_findings(site, &info, format));
    }
    if let Ok(key) = pkcs1::RsaPrivateKeyRef::from_der(der) {
        let bits = uint_bits(&key.modulus);
        return Some(key_findings(
            site,
            "private-key",
            Some(("RSA", None)),
            bits,
            format,
            "RSA private key (PKCS#1)",
        ));
    }
    None
}

#[derive(Debug)]
struct PemBlock<'a> {
    label: &'a str,
    line: usize,
    headers: bool,
    body: String,
}

/// The PEM blocks of a text, with the line of each `BEGIN` marker. Encapsulated
/// headers (`Proc-Type`, `DEK-Info`) are noted and skipped.
fn pem_blocks(text: &str) -> Vec<PemBlock<'_>> {
    let mut blocks = Vec::new();
    let mut current: Option<PemBlock> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        {
            current = Some(PemBlock {
                label,
                line: index + 1,
                headers: false,
                body: String::new(),
            });
        } else if line.starts_with("-----END ") {
            if let Some(block) = current.take() {
                blocks.push(block);
            }
        } else if let Some(block) = current.as_mut() {
            if line.contains(':') {
                block.headers = true;
            } else {
                block.body.push_str(line);
            }
        }
    }
    blocks
}

fn pem_file(path: &str, text: &str, extension: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for block in pem_blocks(text) {
        let site = Site {
            path,
            line: block.line,
        };
        let der = Base64::decode_vec(&block.body).ok();
        let der = der.as_deref();
        let findings = match (block.label, der) {
            ("CERTIFICATE" | "X509 CERTIFICATE", Some(der)) => Certificate::from_der(der)
                .map(|cert| certificate_findings(&site, &cert, extension, "PEM"))
                .unwrap_or_default(),
            ("TRUSTED CERTIFICATE", Some(der)) => {
                // OpenSSL appends trust settings after the certificate.
                let mut reader = SliceReader::new(der).ok();
                reader
                    .as_mut()
                    .and_then(|r| r.decode::<Certificate>().ok())
                    .map(|cert| certificate_findings(&site, &cert, extension, "PEM"))
                    .unwrap_or_default()
            }
            ("PRIVATE KEY", Some(der)) => pkcs8::PrivateKeyInfoRef::from_der(der)
                .map(|info| pkcs8_findings(&site, &info, "PEM"))
                .unwrap_or_else(|_| unknown_key(&site, "private-key", "PEM", "private key")),
            ("ENCRYPTED PRIVATE KEY", _) => key_findings(
                &site,
                "private-key",
                None,
                None,
                "PEM",
                "encrypted private key (PKCS#8, contents not read)",
            ),
            ("RSA PRIVATE KEY", der) => {
                let bits = der
                    .filter(|_| !block.headers)
                    .and_then(|d| pkcs1::RsaPrivateKeyRef::from_der(d).ok())
                    .and_then(|k| uint_bits(&k.modulus));
                let context = if block.headers {
                    "encrypted RSA private key (PKCS#1, contents not read)"
                } else {
                    "RSA private key (PKCS#1)"
                };
                key_findings(
                    &site,
                    "private-key",
                    Some(("RSA", None)),
                    bits,
                    "PEM",
                    context,
                )
            }
            ("EC PRIVATE KEY", der) => {
                let curve = der
                    .filter(|_| !block.headers)
                    .and_then(|d| sec1::EcPrivateKey::from_der(d).ok())
                    .and_then(|k| k.parameters)
                    .and_then(sec1::EcParameters::named_curve);
                let context = if block.headers {
                    "encrypted EC private key (SEC 1, contents not read)"
                } else {
                    "EC private key (SEC 1)"
                };
                ec_key(&site, "private-key", curve, "PEM", context)
            }
            ("DSA PRIVATE KEY", der) => {
                let bits = der
                    .filter(|_| !block.headers)
                    .and_then(|d| Vec::<UintRef>::from_der(d).ok())
                    .and_then(|ints| ints.get(1).and_then(uint_bits));
                key_findings(
                    &site,
                    "private-key",
                    Some(("DSA", None)),
                    bits,
                    "PEM",
                    "DSA private key",
                )
            }
            ("OPENSSH PRIVATE KEY", Some(der)) => openssh_private_key(&site, der),
            ("PUBLIC KEY", Some(der)) => spki::SubjectPublicKeyInfoRef::from_der(der)
                .map(|spki| spki_findings(&site, &spki, "public-key", "PEM", "public key"))
                .unwrap_or_else(|_| unknown_key(&site, "public-key", "PEM", "public key")),
            ("RSA PUBLIC KEY", Some(der)) => {
                let bits = pkcs1::RsaPublicKeyRef::from_der(der)
                    .ok()
                    .and_then(|k| uint_bits(&k.modulus));
                key_findings(
                    &site,
                    "public-key",
                    Some(("RSA", None)),
                    bits,
                    "PEM",
                    "RSA public key (PKCS#1)",
                )
            }
            _ => Vec::new(),
        };
        out.extend(findings);
    }
    out
}

fn unknown_key(site: &Site, kind: &str, format: &str, what: &str) -> Vec<Finding> {
    key_findings(site, kind, None, None, format, what)
}

/// Bit length of an unsigned big-endian integer.
fn uint_bits(value: &UintRef) -> Option<u32> {
    let bytes = value.as_bytes();
    let first = bytes.iter().position(|b| *b != 0)?;
    let significant = &bytes[first..];
    Some(u32::try_from(significant.len()).ok()? * 8 - significant[0].leading_zeros())
}

/// Registry curve name and field size of a named-curve OID.
fn curve_of(oid: &ObjectIdentifier) -> Option<(&'static str, u32)> {
    Some(match oid.to_string().as_str() {
        "1.2.840.10045.3.1.1" => ("nist/P-192", 192),
        "1.3.132.0.33" => ("nist/P-224", 224),
        "1.2.840.10045.3.1.7" => ("nist/P-256", 256),
        "1.3.132.0.34" => ("nist/P-384", 384),
        "1.3.132.0.35" => ("nist/P-521", 521),
        "1.3.132.0.10" => ("secg/secp256k1", 256),
        "1.3.36.3.3.2.8.1.1.7" => ("brainpool/brainpoolP256r1", 256),
        "1.3.36.3.3.2.8.1.1.11" => ("brainpool/brainpoolP384r1", 384),
        "1.3.36.3.3.2.8.1.1.13" => ("brainpool/brainpoolP512r1", 512),
        _ => return None,
    })
}

/// Key algorithm of a public key or PKCS#8 algorithm OID, without parameters.
fn key_algorithm_of(oid: &ObjectIdentifier) -> Option<&'static str> {
    Some(match oid.to_string().as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => "RSA",
        "1.2.840.10045.2.1" => "EC",
        "1.2.840.10040.4.1" => "DSA",
        "1.2.840.113549.1.3.1" | "1.2.840.10046.2.1" => "DH",
        "1.3.101.110" => "X25519",
        "1.3.101.111" => "X448",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        "2.16.840.1.101.3.4.4.1" => "ML-KEM-512",
        "2.16.840.1.101.3.4.4.2" => "ML-KEM-768",
        "2.16.840.1.101.3.4.4.3" => "ML-KEM-1024",
        _ => return None,
    })
}

/// JCA name of a certificate signature algorithm OID.
fn signature_algorithm_of(oid: &ObjectIdentifier) -> Option<&'static str> {
    Some(match oid.to_string().as_str() {
        "1.2.840.113549.1.1.2" => "MD2withRSA",
        "1.2.840.113549.1.1.4" => "MD5withRSA",
        "1.2.840.113549.1.1.5" => "SHA1withRSA",
        "1.2.840.113549.1.1.14" => "SHA224withRSA",
        "1.2.840.113549.1.1.11" => "SHA256withRSA",
        "1.2.840.113549.1.1.12" => "SHA384withRSA",
        "1.2.840.113549.1.1.13" => "SHA512withRSA",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.10045.4.1" => "SHA1withECDSA",
        "1.2.840.10045.4.3.1" => "SHA224withECDSA",
        "1.2.840.10045.4.3.2" => "SHA256withECDSA",
        "1.2.840.10045.4.3.3" => "SHA384withECDSA",
        "1.2.840.10045.4.3.4" => "SHA512withECDSA",
        "1.2.840.10040.4.3" => "SHA1withDSA",
        "2.16.840.1.101.3.4.3.1" => "SHA224withDSA",
        "2.16.840.1.101.3.4.3.2" => "SHA256withDSA",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        _ => return None,
    })
}

/// Algorithm properties for a key algorithm name, with the curve when known.
fn key_algorithm_properties(name: &str, curve: Option<&str>) -> (String, CryptoProperties) {
    let (canonical, mut props) = lookup_algorithm(&name.to_ascii_uppercase())
        .map(|(canonical, entry)| (canonical, entry.into_properties()))
        .unwrap_or_else(|| (name.to_string(), generic_algorithm("unknown", None)));
    if let Some(algo) = props.algorithm_properties.as_mut() {
        if let Some(curve) = curve {
            algo.elliptic_curve = Some(curve.into());
            algo.classical_security_level = match curve {
                "nist/P-192" => Some(96),
                "nist/P-224" => Some(112),
                "nist/P-256" | "secg/secp256k1" | "brainpool/brainpoolP256r1" => Some(128),
                "nist/P-384" | "brainpool/brainpoolP384r1" => Some(192),
                "nist/P-521" | "brainpool/brainpoolP512r1" => Some(256),
                _ => algo.classical_security_level,
            };
        }
        if matches!(canonical.as_str(), "EC" | "ECDSA" | "ECDH" | "DH") {
            algo.nist_quantum_security_level = Some(0);
        }
    }
    (canonical, props)
}

fn generic_algorithm(primitive: &str, oid: Option<String>) -> CryptoProperties {
    CryptoProperties {
        asset_type: "algorithm".into(),
        oid,
        algorithm_properties: Some(AlgorithmProperties {
            primitive: Some(primitive.into()),
            ..Default::default()
        }),
        related_crypto_material_properties: None,
        protocol_properties: None,
        certificate_properties: None,
    }
}

/// The material for a key, plus its algorithm at the same site when known. The key
/// names the algorithm directly, so the size specializes it (`RSA-2048`).
fn key_findings(
    site: &Site,
    kind: &str,
    algorithm: Option<(&str, Option<&str>)>,
    bits: Option<u32>,
    format: &str,
    what: &str,
) -> Vec<Finding> {
    key_findings_by(site, "key file", kind, algorithm, bits, format, what)
}

/// Key findings read by `symbol` (`key file`, or `certificate` for a certificate's
/// subject public key).
fn key_findings_by(
    site: &Site,
    symbol: &str,
    kind: &str,
    algorithm: Option<(&str, Option<&str>)>,
    bits: Option<u32>,
    format: &str,
    what: &str,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut direct = None;
    if let Some((name, curve)) = algorithm {
        let (canonical, props) = key_algorithm_properties(name, curve);
        out.push(site.finding(canonical.clone(), props, symbol, what.to_string()));
        direct = Some(canonical);
    }
    let mut props = CryptoProperties::from_material(kind);
    if let Some(material) = props.related_crypto_material_properties.as_mut() {
        material.size = bits;
        material.format = (!format.is_empty()).then(|| format.into());
    }
    let mut finding = site.finding(kind.into(), props, symbol, what.to_string());
    finding.direct_algorithm = direct.map(Into::into);
    out.push(finding);
    out
}

fn ec_key(
    site: &Site,
    kind: &str,
    curve: Option<ObjectIdentifier>,
    format: &str,
    what: &str,
) -> Vec<Finding> {
    let curve = curve.as_ref().and_then(curve_of);
    key_findings(
        site,
        kind,
        Some(("EC", curve.map(|(name, _)| name))),
        curve.map(|(_, bits)| bits),
        format,
        what,
    )
}

/// Algorithm, curve and size of a public key info.
fn spki_key(
    spki: &spki::SubjectPublicKeyInfoRef,
) -> Option<(&'static str, Option<&'static str>, Option<u32>)> {
    let oid = spki.algorithm.oid;
    let name = key_algorithm_of(&oid)?;
    Some(match name {
        "RSA" => {
            let bits = spki
                .subject_public_key
                .as_bytes()
                .and_then(|b| pkcs1::RsaPublicKeyRef::from_der(b).ok())
                .and_then(|k| uint_bits(&k.modulus));
            ("RSA", None, bits)
        }
        "EC" => {
            let curve =
                parameter_oid(spki.algorithm.parameters.as_ref()).and_then(|o| curve_of(&o));
            ("EC", curve.map(|c| c.0), curve.map(|c| c.1))
        }
        "DSA" | "DH" => (name, None, prime_bits(spki.algorithm.parameters.as_ref())),
        other => (other, None, None),
    })
}

/// Bit length of the prime `p`, the first integer of DSA (`SEQUENCE {p, q, g}`) and DH
/// (PKCS#3 `SEQUENCE {p, g}`, X9.42 `SEQUENCE {p, g, q, ...}`) domain parameters.
fn prime_bits(parameters: Option<&AnyRef>) -> Option<u32> {
    let parameters = parameters.filter(|p| p.tag() == Tag::Sequence)?;
    let mut reader = SliceReader::new(parameters.value()).ok()?;
    let prime: UintRef = reader.decode().ok()?;
    uint_bits(&prime)
}

fn parameter_oid(parameters: Option<&AnyRef>) -> Option<ObjectIdentifier> {
    parameters.and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
}

fn spki_findings(
    site: &Site,
    spki: &spki::SubjectPublicKeyInfoRef,
    kind: &str,
    format: &str,
    what: &str,
) -> Vec<Finding> {
    match spki_key(spki) {
        Some((name, curve, bits)) => {
            key_findings(site, kind, Some((name, curve)), bits, format, what)
        }
        None => unknown_key(site, kind, format, what),
    }
}

fn pkcs8_findings(site: &Site, info: &pkcs8::PrivateKeyInfoRef, format: &str) -> Vec<Finding> {
    let what = "private key (PKCS#8)";
    let Some(name) = key_algorithm_of(&info.algorithm.oid) else {
        return unknown_key(site, "private-key", format, what);
    };
    match name {
        "RSA" => {
            let bits = pkcs1::RsaPrivateKeyRef::from_der(info.private_key.as_bytes())
                .ok()
                .and_then(|k| uint_bits(&k.modulus));
            key_findings(site, "private-key", Some(("RSA", None)), bits, format, what)
        }
        "EC" => {
            let curve = parameter_oid(info.algorithm.parameters.as_ref()).or_else(|| {
                sec1::EcPrivateKey::from_der(info.private_key.as_bytes())
                    .ok()
                    .and_then(|k| k.parameters)
                    .and_then(sec1::EcParameters::named_curve)
            });
            ec_key(site, "private-key", curve, format, what)
        }
        "DSA" | "DH" => {
            let bits = prime_bits(info.algorithm.parameters.as_ref());
            key_findings(site, "private-key", Some((name, None)), bits, format, what)
        }
        other => key_findings(site, "private-key", Some((other, None)), None, format, what),
    }
}

/// A certificate's own component, its signature algorithm and its subject public key.
fn certificate_findings(
    site: &Site,
    cert: &Certificate,
    extension: &str,
    encoding: &str,
) -> Vec<Finding> {
    let tbs = cert.tbs_certificate();
    let subject = tbs.subject().to_string();
    let issuer = tbs.issuer().to_string();
    let common_name = tbs
        .subject()
        .common_name()
        .ok()
        .flatten()
        .map(|cn| cn.value().into_owned())
        .filter(|cn| !cn.trim().is_empty());
    let name = common_name
        .or_else(|| (!subject.is_empty()).then(|| subject.clone()))
        .unwrap_or_else(|| "X.509".into());
    let context = format!("X.509 certificate ({encoding}) {subject}");
    let mut out = Vec::new();

    let sig_oid = cert.signature_algorithm().oid;
    let (sig_name, sig_props) = match signature_algorithm_of(&sig_oid) {
        Some(jca) => crate::utils::parse_jca_string(jca)
            .unwrap_or_else(|| (jca.to_string(), generic_algorithm("signature", None))),
        None => (
            sig_oid.to_string(),
            generic_algorithm("signature", Some(sig_oid.to_string())),
        ),
    };
    let mut sig = site.finding(
        sig_name.clone(),
        sig_props,
        "certificate signature",
        context.clone(),
    );
    sig.observe("verify");
    out.push(sig);

    let spki_der = der::Encode::to_der(tbs.subject_public_key_info()).ok();
    let key = spki_der
        .as_deref()
        .and_then(|d| spki::SubjectPublicKeyInfoRef::from_der(d).ok())
        .and_then(|s| spki_key(&s));
    let mut public_key_algorithm = None;
    match key {
        Some((alg, curve, bits)) => {
            // The subject public key keeps the certificate's format, so it does not
            // merge with keys generated in code or read from key files.
            let mut key = key_findings_by(
                site,
                "certificate",
                "public-key",
                Some((alg, curve)),
                bits,
                CERTIFICATE_KEY_FORMAT,
                &context,
            );
            public_key_algorithm = key.first().map(|f| f.name.clone());
            out.append(&mut key);
        }
        None => out.extend(key_findings_by(
            site,
            "certificate",
            "public-key",
            None,
            None,
            CERTIFICATE_KEY_FORMAT,
            &context,
        )),
    }

    let validity = tbs.validity();
    let time = |t: x509_cert::time::Time| {
        let secs = i64::try_from(t.to_unix_duration().as_secs()).ok()?;
        chrono::DateTime::from_timestamp(secs, 0)
            .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
    };
    let mut props = CryptoProperties::from_material("certificate");
    props.certificate_properties = Some(CertificateProperties {
        serial_number: Some(tbs.serial_number().to_string()),
        subject_name: Some(subject),
        issuer_name: Some(issuer),
        not_valid_before: time(validity.not_before),
        not_valid_after: time(validity.not_after),
        certificate_format: Some("X.509".into()),
        certificate_extension: (!extension.is_empty()).then(|| extension.to_string()),
        signature_algorithm: Some(sig_name),
        public_key_algorithm,
        ..Default::default()
    });
    out.push(site.finding(name, props, "certificate file", context));
    out
}

/// Read an SSH wire-format string.
fn ssh_string<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = data.split_first_chunk::<4>()?;
    let len = u32::from_be_bytes(*len) as usize;
    let (value, rest) = (rest.get(..len)?, rest.get(len..)?);
    *data = rest;
    Some(value)
}

fn mpint_bits(value: &[u8]) -> Option<u32> {
    let first = value.iter().position(|b| *b != 0)?;
    let significant = &value[first..];
    Some(u32::try_from(significant.len()).ok()? * 8 - significant[0].leading_zeros())
}

/// Algorithm, curve and size of an SSH public key blob.
fn ssh_key(blob: &[u8]) -> Option<(&'static str, Option<&'static str>, Option<u32>)> {
    let mut data = blob;
    let kind = std::str::from_utf8(ssh_string(&mut data)?).ok()?;
    Some(match kind {
        "ssh-rsa" => {
            let _exponent = ssh_string(&mut data)?;
            ("RSA", None, mpint_bits(ssh_string(&mut data)?))
        }
        "ssh-dss" => ("DSA", None, mpint_bits(ssh_string(&mut data)?)),
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => ("Ed25519", None, None),
        "ssh-ed448" => ("Ed448", None, None),
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => {
            ("EC", Some("nist/P-256"), Some(256))
        }
        "ecdsa-sha2-nistp384" => ("EC", Some("nist/P-384"), Some(384)),
        "ecdsa-sha2-nistp521" => ("EC", Some("nist/P-521"), Some(521)),
        _ => return None,
    })
}

/// An OpenSSH public key line: `[options] <type> <base64> [comment]`.
fn ssh_public_key_line(site: &Site, line: &str) -> Option<Vec<Finding>> {
    let mut tokens = line.split_whitespace();
    while let Some(token) = tokens.next() {
        let known = token.starts_with("ssh-")
            || token.starts_with("ecdsa-sha2-")
            || token.starts_with("sk-");
        if !known {
            continue;
        }
        let blob = Base64::decode_vec(tokens.next()?).ok()?;
        let (alg, curve, bits) = ssh_key(&blob)?;
        return Some(key_findings(
            site,
            "public-key",
            Some((alg, curve)),
            bits,
            "OpenSSH",
            "SSH public key",
        ));
    }
    None
}

/// The public part of an `openssh-key-v1` private key, readable even when the private
/// part is encrypted.
fn openssh_private_key(site: &Site, der: &[u8]) -> Vec<Finding> {
    let parsed = (|| {
        let mut data = der.strip_prefix(b"openssh-key-v1\0")?;
        let cipher = ssh_string(&mut data)?;
        let _kdf = ssh_string(&mut data)?;
        let _kdf_options = ssh_string(&mut data)?;
        let (_count, rest) = data.split_first_chunk::<4>()?;
        data = rest;
        let public = ssh_string(&mut data)?;
        Some((cipher != b"none", ssh_key(public)))
    })();
    match parsed {
        Some((encrypted, Some((alg, curve, bits)))) => {
            let what = if encrypted {
                "encrypted OpenSSH private key (public part read)"
            } else {
                "OpenSSH private key"
            };
            key_findings(
                site,
                "private-key",
                Some((alg, curve)),
                bits,
                "OpenSSH",
                what,
            )
        }
        _ => unknown_key(site, "private-key", "OpenSSH", "OpenSSH private key"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn material_file_names() {
        for name in [
            "a/server.PEM",
            "c.crt",
            "c.cer",
            "c.der",
            "s.p12",
            "s.pfx",
            "s.jks",
            "k.key",
            "k.pub",
            ".ssh/id_rsa",
            "id_ed25519.pub",
        ] {
            assert!(is_material_file(Path::new(name)), "{name}");
        }
        for name in ["id_utils.py", "keys.py", "pem.txt", "Key.java"] {
            assert!(!is_material_file(Path::new(name)), "{name}");
        }
    }

    #[test]
    fn keystore_types_from_magic_numbers() {
        let names = |bytes: &[u8], path: &str| -> Vec<String> {
            scan_material_file(path, bytes)
                .into_iter()
                .map(|f| f.name)
                .collect()
        };
        assert_eq!(names(&[0xFE, 0xED, 0xFE, 0xED, 0], "a.jks"), ["JKS"]);
        assert_eq!(names(&[0xCE, 0xCE, 0xCE, 0xCE], "a.jks"), ["JCEKS"]);
        assert_eq!(names(&[0x30, 0x82], "a.jks"), ["PKCS12"]);
        assert_eq!(names(&[0x30, 0x82], "a.pfx"), ["PKCS12"]);
        assert!(names(b"not a store", "a.p12").is_empty());
        assert_eq!(normalize_store_type("pkcs#12"), "PKCS12");
        assert_eq!(keystore_name(None), UNRESOLVED_KEYSTORE);
    }

    fn ssh_blob(parts: &[&[u8]]) -> String {
        let mut blob = Vec::new();
        for part in parts {
            blob.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
            blob.extend_from_slice(part);
        }
        Base64::encode_string(&blob)
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n if n < 0x80 => out.push(u8::try_from(n).unwrap()),
            n if n < 0x100 => out.extend([0x81, u8::try_from(n).unwrap()]),
            n => {
                out.push(0x82);
                out.extend(u16::try_from(n).unwrap().to_be_bytes());
            }
        }
        out.extend_from_slice(content);
        out
    }

    /// SPKI and PKCS#8 of a synthetic DSA or DH key with a 2048-bit prime.
    fn finite_field_key(oid: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut prime = vec![0u8, 0x80];
        prime.extend([0x11; 255]);
        let params = tlv(
            0x30,
            &[tlv(0x02, &prime), tlv(0x02, &[0x7F; 28]), tlv(0x02, &[2])].concat(),
        );
        let algorithm = tlv(0x30, &[tlv(0x06, oid), params].concat());
        let public = tlv(0x03, &[&[0u8][..], &tlv(0x02, &[0x55; 64])].concat());
        let spki = tlv(0x30, &[algorithm.clone(), public].concat());
        let private = tlv(0x04, &tlv(0x02, &[0x33; 20]));
        let pkcs8 = tlv(0x30, &[tlv(0x02, &[0]), algorithm, private].concat());
        (spki, pkcs8)
    }

    #[test]
    fn dsa_and_dh_keys_take_their_size_from_the_prime() {
        let dsa_oid = [0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x01];
        let dh_oid = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x03, 0x01];
        for (oid, name) in [(&dsa_oid[..], "DSA"), (&dh_oid[..], "DH")] {
            let (spki, pkcs8) = finite_field_key(oid);
            for (file, der) in [("pub.der", spki), ("key.der", pkcs8)] {
                let found = scan_material_file(file, &der);
                assert_eq!(found[0].name, name, "{file}");
                let size = found[1]
                    .properties
                    .as_ref()
                    .and_then(|p| p.related_crypto_material_properties.as_ref())
                    .and_then(|m| m.size);
                assert_eq!(size, Some(2048), "{name} {file}");
            }
        }
    }

    #[test]
    fn ssh_public_keys_give_algorithm_and_size() {
        let mut modulus = vec![0u8, 0xC0];
        modulus.extend(std::iter::repeat_n(0xAB, 255));
        let rsa = ssh_blob(&[b"ssh-rsa", &[1, 0, 1], &modulus]);
        let line = format!("from=\"10.0.0.1\" ssh-rsa {rsa} user@host");
        let found = scan_material_file("id_rsa.pub", line.as_bytes());
        let names: Vec<&str> = found.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["RSA", "public-key"]);
        let size = found[1]
            .properties
            .as_ref()
            .and_then(|p| p.related_crypto_material_properties.as_ref())
            .and_then(|m| m.size);
        assert_eq!(size, Some(2048));
        assert_eq!(found[1].direct_algorithm, Some("RSA".to_string().into()));
        let ec = ssh_blob(&[b"ecdsa-sha2-nistp384", b"nistp384", &[4; 97]]);
        let found = scan_material_file("k.pub", format!("ecdsa-sha2-nistp384 {ec}").as_bytes());
        let curve = found[0]
            .properties
            .as_ref()
            .and_then(|p| p.algorithm_properties.as_ref())
            .and_then(|a| a.elliptic_curve.clone());
        assert_eq!(curve.as_deref(), Some("nist/P-384"));
        assert!(scan_material_file("k.pub", b"ssh-rsa not-base64!").is_empty());
    }

    #[test]
    fn encrypted_pem_keys_yield_their_type_only() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
            DEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        let found = scan_material_file("k.key", pem.as_bytes());
        let names: Vec<&str> = found.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["RSA", "private-key"]);
        assert_eq!(
            found[1].location.snippet.as_deref(),
            Some("encrypted RSA private key (PKCS#1, contents not read)")
        );
        let blocks = pem_blocks(pem);
        assert_eq!(
            (blocks.len(), blocks[0].line, blocks[0].headers),
            (1, 1, true)
        );
        let encrypted = "x\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n\
            -----END ENCRYPTED PRIVATE KEY-----\n";
        let found = scan_material_file("k.pem", encrypted.as_bytes());
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].name.as_str(), found[0].location.line),
            ("private-key", 2)
        );
    }

    #[test]
    fn only_path_like_literals_are_kept() {
        for path in [
            "keystore.p12",
            "classpath:keystore.jks",
            "/etc/ssl/server.pem",
            "conf\\tls\\store.pfx",
            "~/.ssh/id_rsa",
            "certs/chain.bundle",
        ] {
            assert!(is_path_literal(path), "{path}");
        }
        for secret in [
            "changeit",
            "MIIKSECRETKEYSTOREBYTESAAAABBBBCCCC",
            "-----BEGIN CERTIFICATE-----\nMIIB",
            "rb",
            "pass word.txt",
            "MIIKPYSECRETBYTES/AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKKLLLLMMMMNNNN.p12x",
            "",
        ] {
            assert!(!is_path_literal(secret), "{secret}");
        }
    }
}
