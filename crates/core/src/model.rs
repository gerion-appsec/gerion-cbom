// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Serialised `CycloneDX` types (`Bom`, `Component`, `CryptoProperties`, ...) in the camelCase
//! shape of the 1.6 and 1.7 schemas.
//!
//! This is the only module whose types are part of the output contract: renaming a field
//! changes the JSON. Fields that exist in one schema version only are filled for that version
//! at export time. The language plugins and the material and configuration scanners build
//! `CryptoProperties`; the exporter (`export_bom`) assembles the `Bom`. Fields marked
//! `#[serde(skip)]` are internal hand-offs to the exporter and never reach the JSON.

use serde::{Deserialize, Serialize};

use crate::options::CycloneDxVersion;

/// A `CycloneDX` BOM document: the top-level object of the JSON output.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Bom {
    /// `bomFormat`: always `"CycloneDX"`.
    pub bom_format: String,
    /// `specVersion`: the schema version, `"1.6"` or `"1.7"`.
    pub spec_version: String,
    /// `serialNumber`: a `urn:uuid:` identifier of this BOM, derived from the content when
    /// `SOURCE_DATE_EPOCH` is set.
    pub serial_number: Option<String>,
    /// `version`: the BOM revision; always 1.
    pub version: u32,
    /// `metadata`: timestamp, tool, scanned application and scan-coverage properties.
    pub metadata: Option<Metadata>,
    /// `components`: libraries and cryptographic assets, sorted by `bom-ref`.
    pub components: Vec<Component>,
    /// `dependencies`: the `dependsOn` and `provides` graph; omitted when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<Vec<Dependency>>,
}

/// One entry of `dependencies`: the edges that start at one component.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    /// `ref`: the `bom-ref` of the component the edges start from.
    #[serde(rename = "ref")]
    pub ref_: String,
    /// `dependsOn`: `bom-ref`s this component depends on (the application on its libraries
    /// and assets, a key on its algorithm, a credential on its files); omitted when empty.
    #[serde(rename = "dependsOn", default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    /// `provides`: `bom-ref`s of the assets a library implements; omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<String>,
}

/// `metadata` of the BOM.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    /// `timestamp`: RFC 3339 time of the scan, in whole seconds (fixed by
    /// `SOURCE_DATE_EPOCH`).
    pub timestamp: String,
    /// `tools`: the scanner that produced the BOM.
    pub tools: Tools,
    /// `component`: the scanned application; omitted when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<ApplicationComponent>,
    /// `properties`: the `gerion:cbom:*` scan-coverage properties (files scanned and failed,
    /// walk errors, scan errors); omitted when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<Vec<Property>>,
}

/// The scanned application in `metadata.component`.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationComponent {
    /// `bom-ref` of the application, the root of the dependency graph.
    #[serde(rename = "bom-ref", skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    /// `type`: always `"application"`.
    #[serde(rename = "type")]
    pub type_: String,
    /// `name`: the scan root's folder name, or the name given in the scan options.
    pub name: String,
    /// `version`: the project version from a manifest at the scan root, if one declares it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `externalReferences`: the `vcs` repository of a checkout scan; omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_references: Vec<ExternalReference>,
    /// `pedigree`: the scanned commit of a checkout scan; omitted when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pedigree: Option<Pedigree>,
}

/// A `CycloneDX` external reference, such as the `vcs` repository of a remote scan.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ExternalReference {
    /// `type`: the kind of reference; `"vcs"` for a repository.
    #[serde(rename = "type")]
    pub type_: String,
    /// `url`: where the reference points.
    pub url: String,
}

/// `CycloneDX` pedigree. Only `commits` is used, to record the scanned commit.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Pedigree {
    /// `commits`: the scanned commit.
    pub commits: Vec<Commit>,
}

/// One entry of `pedigree.commits`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// `uid`: the commit hash.
    pub uid: String,
}

/// A `CycloneDX` name-value property. gerion-cbom's own properties are named
/// `gerion:cbom:*`.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Property {
    /// `name`: the property name.
    pub name: String,
    /// `value`: the property value, as text.
    pub value: String,
}

/// `metadata.tools`, in the 1.5+ object form.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Tools {
    /// `components`: the tools; gerion-cbom itself.
    pub components: Vec<ToolComponent>,
}

/// `supplier` of a tool component.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ToolSupplier {
    /// `name`: the supplier's name (`"Gerion"`).
    pub name: String,
}

/// A tool in `metadata.tools.components`: gerion-cbom with its version and PURL.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ToolComponent {
    /// `type`: always `"application"`.
    #[serde(rename = "type")]
    pub type_: String,
    /// `name`: `"gerion-cbom"`.
    pub name: String,
    /// `version`: the workspace version of the scanner.
    pub version: String,
    /// `purl`: `pkg:pypi/gerion-cbom@<version>`.
    pub purl: String,
    /// `supplier`: who supplies the tool.
    pub supplier: ToolSupplier,
}

impl Default for Metadata {
    fn default() -> Self {
        Self {
            timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            tools: Tools {
                components: vec![ToolComponent {
                    type_: "application".to_string(),
                    name: "gerion-cbom".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    purl: format!("pkg:pypi/gerion-cbom@{}", env!("CARGO_PKG_VERSION")),
                    supplier: ToolSupplier {
                        name: "Gerion".to_string(),
                    },
                }],
            },
            component: None,
            properties: None,
        }
    }
}

/// One entry of `components`: a library or a cryptographic asset with all its occurrences.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Component {
    /// `bom-ref`: the deterministic, unique reference of the component (the unversioned PURL
    /// for a library).
    #[serde(rename = "bom-ref", skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    /// `type`: `"cryptographic-asset"` or `"library"`.
    #[serde(rename = "type")]
    pub type_: String,
    /// `name`: the asset's registry name (`AES-256-GCM`), material name or library name.
    pub name: String,
    /// `version`: a library version that the manifests declare exactly once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `purl`: the library's package URL, versioned when `version` is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// `description`: a short human-readable description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `cryptoProperties`: what the asset is; absent for libraries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crypto_properties: Option<CryptoProperties>,
    /// `evidence`: where the component was found and how its identity was concluded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
    /// `properties`: `gerion:cbom:*` properties of the component (unresolved, material kind,
    /// cipher string); omitted when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<Vec<Property>>,
}

/// `evidence` of a component.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    /// `identity`: how the name or version was concluded, with a confidence; omitted when
    /// empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity: Vec<Identity>,
    /// `occurrences`: every source location of the component.
    pub occurrences: Vec<Occurrence>,
}

/// One entry of `evidence.identity`.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Identity {
    /// `field`: the component field this identity supports (`"name"` or `"version"`).
    pub field: String,
    /// `confidence`: 0.0 to 1.0; for a name, the highest occurrence confidence.
    pub confidence: f32,
    /// `concludedValue`: the concluded value (a library version); omitted when absent.
    #[serde(
        rename = "concludedValue",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub concluded_value: Option<String>,
    /// `methods`: the techniques that produced the identity.
    pub methods: Vec<IdentityMethod>,
}

/// One entry of `evidence.identity[].methods`.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct IdentityMethod {
    /// `technique`: `"source-code-analysis"` or `"manifest-analysis"`.
    pub technique: String,
    /// `confidence`: 0.0 to 1.0.
    pub confidence: f32,
    /// `value`: what the technique read (the manifests of a version); omitted when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

impl Evidence {
    /// The evidence of a cryptographic asset: its occurrences and a `name` identity by
    /// source-code analysis whose confidence is the highest occurrence confidence.
    pub fn from_crypto_occurrences(occurrences: Vec<Occurrence>) -> Self {
        let confidence = occurrences.iter().map(|o| o.confidence).fold(0.0, f32::max);
        Self {
            occurrences,
            identity: vec![Identity {
                field: "name".into(),
                confidence,
                concluded_value: None,
                methods: vec![IdentityMethod {
                    technique: "source-code-analysis".into(),
                    confidence,
                    value: None,
                }],
            }],
        }
    }
}

/// One entry of `evidence.occurrences`: a site where the component was found.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Occurrence {
    /// `location`: the file, relative to the scan root with `/` separators.
    pub location: String,
    /// `line`: 1-based line of the site.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// `offset`: 0-based column of the site within its line, in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    /// `symbol`: the API used at the site (`Cipher.getInstance`), or the matched text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// `additionalContext`: the matched source text, or a note such as
    /// `loads <path>` or `reaches <file>:<line>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additional_context: Option<String>,
    /// Confidence of this site (0.4 to 1.0); not serialized, it feeds `evidence.identity`.
    #[serde(skip)]
    pub confidence: f32,
}

/// `cryptoProperties.protocolProperties` of a protocol asset.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolProperties {
    /// `type`: the protocol (`"tls"`, `"dtls"`, `"ssh"`, ...).
    #[serde(rename = "type")]
    pub type_: String,
    /// `version`: the protocol version (`"1.3"`), when one is selected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `cipherSuites`: the enabled suites; omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cipher_suites: Vec<CipherSuite>,
    /// An OpenSSL cipher string as written (`HIGH:!aNULL:ECDHE+AESGCM`, capped at 256
    /// characters), exported as the `gerion:cbom:cipher-string` property when it holds more
    /// than enabled suite names.
    #[serde(skip)]
    pub cipher_string: Option<String>,
}

/// A cipher suite enabled by a TLS configuration, by its configured name.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherSuite {
    /// `name`: the IANA name of the suite.
    pub name: String,
    /// `identifiers`: the suite's two identifier bytes (`["0xC0", "0x2F"]`), when known;
    /// omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identifiers: Vec<String>,
}

/// `CycloneDX` `certificateProperties` of a certificate read from a file. The fields that
/// exist only in one schema are filled for that schema at export.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct CertificateProperties {
    /// `serialNumber`: the certificate's serial number (1.7 only; cleared for 1.6).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    /// `subjectName`: the subject distinguished name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_name: Option<String>,
    /// `issuerName`: the issuer distinguished name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_name: Option<String>,
    /// `notValidBefore`: start of validity, RFC 3339.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_valid_before: Option<String>,
    /// `notValidAfter`: end of validity, RFC 3339.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_valid_after: Option<String>,
    /// `signatureAlgorithmRef`: `bom-ref` of the signature algorithm component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_algorithm_ref: Option<String>,
    /// `subjectPublicKeyRef`: `bom-ref` of the subject public key component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_public_key_ref: Option<String>,
    /// `certificateFormat`: `"X.509"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_format: Option<String>,
    /// `certificateExtension`: the file extension (`pem`, `crt`, ...) in 1.6; moved to
    /// `certificate_file_extension` for 1.7.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_extension: Option<String>,
    /// `certificateFileExtension`: the file extension in 1.7.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_file_extension: Option<String>,
    /// `relatedCryptographicAssets`: the signature algorithm and public key as typed
    /// references (1.7 only); omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_cryptographic_assets: Vec<AssetReference>,
    /// Name of the signature algorithm finding at the certificate's site.
    #[serde(skip)]
    pub signature_algorithm: Option<String>,
    /// Name of the public key algorithm finding at the certificate's site.
    #[serde(skip)]
    pub public_key_algorithm: Option<String>,
}

/// `cryptoProperties` of a cryptographic asset. Exactly one of the `*Properties` fields
/// matching `assetType` is set.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CryptoProperties {
    /// `assetType`: `"algorithm"`, `"protocol"`, `"certificate"` or
    /// `"related-crypto-material"`.
    pub asset_type: String,
    /// `oid`: the object identifier of the algorithm, when the catalog has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    /// `algorithmProperties`, for an algorithm.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm_properties: Option<AlgorithmProperties>,
    /// `relatedCryptoMaterialProperties`, for a key, secret, keystore or credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_crypto_material_properties: Option<RelatedCryptoMaterialProperties>,
    /// `protocolProperties`, for a protocol.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_properties: Option<ProtocolProperties>,
    /// `certificateProperties`, for a certificate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_properties: Option<CertificateProperties>,
}

impl CryptoProperties {
    /// The properties of a material of type `kind` (`"key"`, `"private-key"`,
    /// `"certificate"`, ...): a certificate asset for `"certificate"`, related crypto material
    /// of that type otherwise.
    pub fn from_material(kind: &str) -> Self {
        let certificate = kind == "certificate";
        Self {
            asset_type: if certificate {
                "certificate"
            } else {
                "related-crypto-material"
            }
            .into(),
            related_crypto_material_properties: (!certificate).then(|| {
                RelatedCryptoMaterialProperties {
                    type_: kind.into(),
                    id: None,
                    algorithm_ref: None,
                    size: None,
                    format: None,
                    kind: None,
                    related_cryptographic_assets: Vec::new(),
                }
            }),
            algorithm_properties: None,
            protocol_properties: None,
            certificate_properties: None,
            oid: None,
        }
    }
}

/// `cryptoProperties.relatedCryptoMaterialProperties` of a key, secret, keystore or
/// credential.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct RelatedCryptoMaterialProperties {
    /// `relatedCryptographicAssets`: the algorithm the material belongs to, as a typed
    /// reference (1.7 only, when linked at the same site); omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_cryptographic_assets: Vec<AssetReference>,
    /// `type`: the material type (`"private-key"`, `"public-key"`, `"secret-key"`, `"key"`,
    /// `"credential"`, `"other"`, ...).
    #[serde(rename = "type")]
    pub type_: String,
    /// `id`: an identifier of the material; not filled today.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// `algorithmRef`: `bom-ref` of the algorithm the material belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm_ref: Option<String>,
    /// `size`: the key size in bits, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    /// `format`: the encoding or store type (`"PEM"`, `"PKCS12"`, `"JKS"`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// What a material of type `other` or `credential` is (`keystore`, `credential`,
    /// `trust-anchors`), exported as the `gerion:cbom:material-kind` property.
    #[serde(skip)]
    pub kind: Option<String>,
}

/// A typed reference to another component, in `relatedCryptographicAssets` (1.7).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AssetReference {
    /// `type`: what the referenced component is to this one (`"algorithm"`,
    /// `"publicKey"`).
    #[serde(rename = "type")]
    pub kind: String,
    /// `ref`: the referenced `bom-ref`.
    #[serde(rename = "ref")]
    pub reference: String,
}

/// `cryptoProperties.algorithmProperties` of an algorithm. Fields that differ between the
/// schemas are adapted at export.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct AlgorithmProperties {
    /// `classicalSecurityLevel`: classical strength in bits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classical_security_level: Option<u16>,
    /// `nistQuantumSecurityLevel`: NIST post-quantum category, 0 to 5 (0 for algorithms a
    /// quantum computer breaks).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nist_quantum_security_level: Option<u8>,
    /// `curve`: the elliptic curve in 1.6; filled from `elliptic_curve` at export.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    /// Whether `crypto_functions` lists functions observed at the call site rather than the
    /// catalog's defaults; observed functions replace defaults when occurrences merge.
    #[serde(skip)]
    pub observed_functions: bool,
    /// `algorithmFamily`: the `CycloneDX` registry family (`AES`, `SHA-2`, ...), 1.7 only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm_family: Option<String>,
    /// `ellipticCurve`: the elliptic curve (`nist/P-256`) in 1.7; moved to `curve` for 1.6.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elliptic_curve: Option<String>,
    /// `primitive`: the `CycloneDX` primitive (`"ae"`, `"block-cipher"`, `"hash"`,
    /// `"signature"`, `"kdf"`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primitive: Option<String>,

    /// `parameterSetIdentifier`: a key or output length (`"256"`) or a named parameter set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_set_identifier: Option<String>,

    /// `cryptoFunctions`: what the algorithm does (`"encrypt"`, `"digest"`, `"sign"`,
    /// ...); omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub crypto_functions: Vec<String>,

    /// `mode`: the block cipher mode (`"gcm"`, `"cbc"`, `"ecb"`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,

    /// `padding`: the padding scheme (`"pkcs5"`, `"oaep"`, `"raw"`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub padding: Option<String>,

    /// `executionEnvironment`: where the algorithm runs; not filled today.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_environment: Option<String>,
}

impl Default for Bom {
    fn default() -> Self {
        Self {
            bom_format: "CycloneDX".to_string(),
            spec_version: CycloneDxVersion::default().as_str().into(),
            serial_number: None,
            version: 1,
            metadata: Some(Metadata::default()),
            components: Vec::new(),
            dependencies: None,
        }
    }
}
