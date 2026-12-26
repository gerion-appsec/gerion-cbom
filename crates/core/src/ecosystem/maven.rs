// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Maven ecosystem: Java import rules, Maven and Gradle build files, the version of a
//! scanned Maven project and the commons-lang3 version.
//!
//! Library versions come from `pom.xml` (with `${property}` references resolved through the
//! parent chain), Gradle build files and version catalogs (`libs.versions.toml`). The
//! commons-lang3 version decides whether the static `RandomStringUtils.random*` methods draw
//! from `SecureRandom` (3.16 and later); it is read from the build files even when
//! material is not scanned.

#[cfg(test)]
use super::EcosystemId;
use super::{Ecosystem, LibraryRule, ManifestVersions, VersionEntry, Versions, is_exact_version};
use crate::finding::Finding;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

// PURLs that the semantic handlers attribute findings to. The library rules return the same
// strings, so each is defined once here.
/// PURL of Bouncy Castle.
pub(crate) const BC: &str = "pkg:maven/org.bouncycastle/bcprov-jdk15on";
/// PURL of the JDK security API (JCA/JCE).
pub(crate) const JCE: &str = "pkg:maven/java/jce";
/// PURL of the JDK XML digital signature API.
pub(crate) const XML_DSIG: &str = "pkg:maven/java/xml-dsig";
/// PURL of Apache Shiro crypto.
pub(crate) const SHIRO: &str = "pkg:maven/org.apache.shiro/shiro-crypto-core";
/// PURL of Spring Security crypto.
pub(crate) const SPRING: &str = "pkg:maven/org.springframework.security/spring-security-crypto";
/// PURL of liboqs-java.
pub(crate) const LIBOQS: &str = "pkg:maven/org.openquantumsafe/liboqs-java";
/// PURL of `WebAuthn4J`.
pub(crate) const WEBAUTHN4J: &str = "pkg:maven/com.webauthn4j/webauthn4j-core";
/// PURL of `OpenSAML` XML security.
pub(crate) const OPENSAML: &str = "pkg:maven/org.opensaml/opensaml-xmlsec-api";
/// PURL of Password4j.
pub(crate) const PASSWORD4J: &str = "pkg:maven/com.password4j/password4j";
/// PURL of jBCrypt.
pub(crate) const JBCRYPT: &str = "pkg:maven/org.mindrot/jbcrypt";
/// PURL of JJWT.
pub(crate) const JJWT: &str = "pkg:maven/io.jsonwebtoken/jjwt-api";
/// PURL of jose4j.
pub(crate) const JOSE4J: &str = "pkg:maven/org.bitbucket.b_c/jose4j";
/// PURL of Nimbus JOSE + JWT.
pub(crate) const NIMBUS: &str = "pkg:maven/com.nimbusds/nimbus-jose-jwt";
/// PURL of Auth0 java-jwt.
pub(crate) const AUTH0: &str = "pkg:maven/com.auth0/java-jwt";
/// PURL of `AndroidX` Security Crypto.
pub(crate) const ANDROIDX_SECURITY: &str = "pkg:maven/androidx.security/security-crypto";
/// PURL of `OkHttp`.
pub(crate) const OKHTTP: &str = "pkg:maven/com.squareup.okhttp3/okhttp";
/// PURL of Okio.
pub(crate) const OKIO: &str = "pkg:maven/com.squareup.okio/okio";
/// PURL of Google Tink.
pub(crate) const TINK: &str = "pkg:maven/com.google.crypto.tink/tink";
/// PURL of Apache `HttpClient` 4.
pub(crate) const HTTPCLIENT: &str = "pkg:maven/org.apache.httpcomponents/httpclient";
/// PURL of Apache `HttpClient` 5.
pub(crate) const HTTPCLIENT5: &str = "pkg:maven/org.apache.httpcomponents.client5/httpclient5";
/// PURL of Netty's TLS handler.
pub(crate) const NETTY: &str = "pkg:maven/io.netty/netty-handler";
/// PURL of the Netty that gRPC repackages.
pub(crate) const GRPC_NETTY_SHADED: &str = "pkg:maven/io.grpc/grpc-netty-shaded";
/// PURL of kotpass, the `KeePass` (KDBX) library whose engines port Bouncy Castle's.
pub(crate) const KOTPASS: &str = "pkg:maven/app.keemobile/kotpass";

/// The Maven ecosystem.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Maven;

impl Ecosystem for Maven {
    #[cfg(test)]
    fn id(&self) -> EcosystemId {
        EcosystemId::Maven
    }

    fn purl_type(&self) -> &'static str {
        "maven"
    }

    fn separator(&self) -> char {
        '.'
    }

    fn libraries(&self) -> &'static [LibraryRule] {
        LIBRARIES
    }

    fn is_manifest(&self, file_name: &str) -> bool {
        self.is_build_file(file_name)
    }

    fn is_build_file(&self, file_name: &str) -> bool {
        matches!(
            file_name,
            "pom.xml" | "build.gradle" | "build.gradle.kts" | "libs.versions.toml"
        )
    }

    fn read_versions(&self, manifests: &[(String, String)], versions: &mut Versions) {
        let poms = Poms::new(manifests);
        for (path, text) in manifests {
            let name = path.rsplit('/').next().unwrap_or(path);
            let found = match name {
                "pom.xml" => pom_dependencies(&poms, path, text),
                "build.gradle" | "build.gradle.kts" => gradle_coordinates(text),
                "libs.versions.toml" => catalog_coordinates(text),
                _ => continue,
            };
            versions.declare(path, found);
        }
    }

    fn version_siblings<'v>(&self, purl: &str, all: &'v ManifestVersions) -> Vec<VersionEntry<'v>> {
        let Some((group, artifact)) = purl
            .strip_prefix("pkg:maven/")
            .and_then(|rest| rest.split_once('/'))
        else {
            return Vec::new();
        };
        let stem = artifact.split("-jdk").next().unwrap_or(artifact);
        all.iter()
            .filter(|(key, _)| {
                key.strip_prefix("pkg:maven/")
                    .and_then(|r| r.split_once('/'))
                    .is_some_and(|(g, a)| {
                        g == group
                            && a != artifact
                            && a.split("-jdk").next() == Some(stem)
                            && a.contains("-jdk")
                    })
            })
            .collect()
    }

    fn application_version(&self, root: &Path) -> Option<String> {
        read_pom_version(&root.join("pom.xml"))
    }
}

/// Java import rules, in search order. Java access-control types under `java.security` and
/// `javax.security.auth` are not cryptography and are excluded before the JCE rule.
static LIBRARIES: &[LibraryRule] = &[
    LibraryRule::exclude(&[
        "javax.security.auth",
        "java.security.acl",
        "java.security.AccessControlContext",
        "java.security.AccessControlException",
        "java.security.AccessController",
        "java.security.AllPermission",
        "java.security.BasicPermission",
        "java.security.CodeSource",
        "java.security.DomainCombiner",
        "java.security.Guard",
        "java.security.GuardedObject",
        "java.security.Permission",
        "java.security.PermissionCollection",
        "java.security.Permissions",
        "java.security.Policy",
        "java.security.PolicySpi",
        "java.security.Principal",
        "java.security.PrivilegedAction",
        "java.security.PrivilegedActionException",
        "java.security.PrivilegedExceptionAction",
        "java.security.ProtectionDomain",
        "java.security.SecurityPermission",
        "java.security.UnresolvedPermission",
    ]),
    LibraryRule::package(&["org.bouncycastle"], "Bouncy Castle", BC),
    LibraryRule::package(&["com.google.crypto.tink"], "Google Tink", TINK),
    // Only kotpass's cryptography package and its KDF parameters: the rest of the library
    // reads and writes the database format.
    LibraryRule::package(
        &[
            "app.keemobile.kotpass.cryptography",
            "app.keemobile.kotpass.database.header.KdfParameters",
        ],
        "kotpass",
        KOTPASS,
    ),
    LibraryRule::package(
        &["androidx.security.crypto"],
        "AndroidX Security Crypto",
        ANDROIDX_SECURITY,
    ),
    // Only the TLS and pinning classes of OkHttp and the hashing streams of Okio: the rest of
    // either library is not cryptography.
    LibraryRule::exact(
        &[
            "okhttp3.CertificatePinner",
            "okhttp3.ConnectionSpec",
            "okhttp3.TlsVersion",
            "okhttp3.CipherSuite",
        ],
        "OkHttp",
        OKHTTP,
    ),
    LibraryRule::exact(&["okio.HashingSink", "okio.HashingSource"], "Okio", OKIO),
    // Only the TLS classes of the HTTP and network libraries.
    LibraryRule::package(
        &["org.apache.http.conn.ssl"],
        "Apache HttpClient",
        HTTPCLIENT,
    ),
    LibraryRule::package(
        &["org.apache.hc.client5.http.ssl"],
        "Apache HttpClient 5",
        HTTPCLIENT5,
    ),
    LibraryRule::package(&["io.netty.handler.ssl"], "Netty", NETTY),
    LibraryRule::package(
        &["io.grpc.netty.shaded.io.netty.handler.ssl"],
        "gRPC Netty Shaded",
        GRPC_NETTY_SHADED,
    ),
    LibraryRule::package(
        &["org.apache.commons.crypto"],
        "Apache Commons Crypto",
        "pkg:maven/org.apache.commons/commons-crypto",
    ),
    LibraryRule::package(
        &["org.conscrypt"],
        "Conscrypt",
        "pkg:maven/org.conscrypt/conscrypt-openjdk-uber",
    ),
    LibraryRule::package(
        &[
            "javax.crypto",
            "java.security",
            "javax.net.ssl",
            "javax.security.cert",
        ],
        "Java Cryptography Extension (JCE)",
        JCE,
    ),
    LibraryRule::package(
        &["javax.xml.crypto"],
        "Java XML Digital Signature API",
        XML_DSIG,
    ),
    LibraryRule::package(&["io.jsonwebtoken"], "JJWT", JJWT),
    LibraryRule::package(&["org.jose4j"], "jose4j", JOSE4J),
    LibraryRule::package(
        &["com.nimbusds.jose", "com.nimbusds.jwt"],
        "Nimbus JOSE+JWT",
        NIMBUS,
    ),
    LibraryRule::package(&["com.auth0.jwt"], "Auth0 Java JWT", AUTH0),
    LibraryRule::package(
        &["com.auth0.jwk"],
        "Auth0 jwks-rsa",
        "pkg:maven/com.auth0/jwks-rsa",
    ),
    LibraryRule::package(
        &["org.springframework.security.crypto"],
        "Spring Security Crypto",
        SPRING,
    ),
    LibraryRule::package(&["org.apache.shiro.crypto"], "Apache Shiro Crypto", SHIRO),
    LibraryRule::package(&["org.openquantumsafe"], "LibOQS-Java", LIBOQS),
    LibraryRule::package(&["com.webauthn4j"], "WebAuthn4J", WEBAUTHN4J),
    LibraryRule::package(
        &[
            "org.opensaml.xmlsec",
            "org.opensaml.security.credential",
            "org.opensaml.security.crypto",
            "org.opensaml.security.x509",
            "org.opensaml.security.trust",
        ],
        "OpenSAML",
        OPENSAML,
    ),
    LibraryRule::package(&["com.password4j"], "Password4j", PASSWORD4J),
    LibraryRule::package(
        &["org.apache.xml.security"],
        "Apache Santuario",
        "pkg:maven/org.apache.santuario/xmlsec",
    ),
    LibraryRule::package(
        &[
            "org.wildfly.security.x500",
            "org.wildfly.security.asn1",
            "org.wildfly.security.ssl",
            "org.wildfly.security.password",
            "org.wildfly.security.pem",
            "org.wildfly.security.key",
            "org.wildfly.security.keystore",
            "org.wildfly.security.credential",
            "org.wildfly.security.encryption",
        ],
        "WildFly Elytron",
        "pkg:maven/org.wildfly.security/wildfly-elytron",
    ),
    LibraryRule::package(&["org.mindrot.jbcrypt"], "jBCrypt", JBCRYPT),
    LibraryRule::package(
        &["de.mkammerer.argon2"],
        "argon2-jvm",
        "pkg:maven/de.mkammerer/argon2-jvm",
    ),
    LibraryRule::package(
        &["software.amazon.awssdk.services.kms"],
        "AWS KMS SDK",
        "pkg:maven/software.amazon.awssdk/kms",
    ),
    LibraryRule::package(
        &["com.amazonaws.services.kms"],
        "AWS KMS SDK",
        "pkg:maven/com.amazonaws/aws-java-sdk-kms",
    ),
    LibraryRule::package(
        &["com.goterl.lazysodium"],
        "LazySodium (LibSodium Binding)",
        "pkg:maven/com.goterl/lazysodium-java",
    ),
    LibraryRule::package(&["org.jasypt"], "Jasypt", "pkg:maven/org.jasypt/jasypt"),
    LibraryRule::package(&["org.keyczar"], "Keyczar", "pkg:maven/org.keyczar/keyczar"),
    LibraryRule::package(
        &["net.i2p.crypto.eddsa"],
        "EdDSA-Java",
        "pkg:maven/net.i2p.crypto/eddsa",
    ),
];

/// `(purl, version)` of the dependencies of the Maven build file at `path` whose version is
/// exact once `${property}` references are resolved.
fn pom_dependencies(poms: &Poms, path: &str, text: &str) -> Vec<(String, String)> {
    let pom = strip_xml_comments(text);
    maven_dependencies(&pom)
        .iter()
        .filter_map(|dependency| {
            let group = xml_text(dependency, "groupId")?;
            let artifact = xml_text(dependency, "artifactId")?;
            let version = xml_text(dependency, "version")?;
            let version = poms.resolve(path, version)?;
            is_exact_version(&version).then(|| (maven_purl(group, artifact), version))
        })
        .collect()
}

/// Suffix of the use of a static commons-lang3 `RandomStringUtils.random*` draw while
/// the library version is unknown.
pub(crate) const LANG3_QUALIFIER: &str = " (predictable before commons-lang3 3.16)";

const LANG3: &str = "commons-lang3";

fn maven_purl(group: &str, artifact: &str) -> String {
    format!("pkg:maven/{}/{}", group.trim(), artifact.trim())
}

/// `group:artifact:version` coordinates in quoted strings of a Gradle build file.
fn gradle_coordinates(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for quote in ['\'', '"'] {
        for (i, segment) in text.split(quote).enumerate() {
            if i % 2 == 0 {
                continue;
            }
            if let Some(found) = coordinate(segment) {
                out.push(found);
            }
        }
    }
    out
}

fn coordinate(text: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = text.split(':').collect();
    let [group, artifact, version, ..] = parts.as_slice() else {
        return None;
    };
    let name_ok = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    };
    (name_ok(group) && name_ok(artifact) && is_exact_version(version))
        .then(|| (maven_purl(group, artifact), version.to_string()))
}

fn catalog_coordinates(text: &str) -> Vec<(String, String)> {
    let Ok(catalog) = text.parse::<toml::Table>() else {
        return Vec::new();
    };
    let versions = catalog.get("versions").and_then(|v| v.as_table());
    let Some(libraries) = catalog.get("libraries").and_then(|l| l.as_table()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for library in libraries.values() {
        match library {
            toml::Value::String(s) => out.extend(coordinate(s)),
            toml::Value::Table(t) => {
                let module = t
                    .get("module")
                    .and_then(|m| m.as_str())
                    .map(str::to_string)
                    .or_else(|| {
                        let group = t.get("group")?.as_str()?;
                        let name = t.get("name")?.as_str()?;
                        Some(format!("{group}:{name}"))
                    });
                let version = match t.get("version") {
                    Some(toml::Value::String(v)) => Some(v.as_str()),
                    Some(toml::Value::Table(v)) => v
                        .get("ref")
                        .and_then(|r| r.as_str())
                        .and_then(|r| versions?.get(r)?.as_str()),
                    _ => None,
                };
                if let (Some(module), Some(version)) = (module, version) {
                    out.extend(coordinate(&format!("{module}:{version}")));
                }
            }
            _ => {}
        }
    }
    out
}

/// `major.minor` of a version string such as `3.12.0` or `3.17.0-SNAPSHOT`. None for a
/// version that cannot be read: a variable, a range or a dynamic version (`3.+`).
fn major_minor(version: &str) -> Option<(u32, u32)> {
    let version = version.trim();
    if !version
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return None;
    }
    let mut parts = version.split(['.', '-']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// The text of the first `<tag>...</tag>` in `xml`.
fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{tag}>"))?;
    Some(xml[start..start + end].trim())
}

/// A `${property}` reference resolved against the `<property>value</property>`
/// elements of every Maven build file.
fn maven_property<'a>(value: &'a str, poms: &[&'a str]) -> Option<&'a str> {
    let Some(name) = value.strip_prefix("${").and_then(|v| v.strip_suffix('}')) else {
        return Some(value);
    };
    poms.iter().find_map(|pom| xml_text(pom, name))
}

/// A Maven build file without its `<!-- ... -->` comments.
fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        rest = rest[start + 4..]
            .find("-->")
            .map_or("", |end| &rest[start + 4 + end + 3..]);
    }
    out.push_str(rest);
    out
}

/// The text of `xml` without the `<tag>...</tag>` elements named in `tags`.
fn without_elements(xml: &str, tags: &[&str]) -> String {
    let mut out = xml.to_string();
    for tag in tags {
        let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
        while let Some(start) = out.find(&open) {
            let end = out[start..]
                .find(&close)
                .map_or(out.len(), |e| start + e + close.len());
            out.replace_range(start..end, "");
        }
    }
    out
}

/// One scanned Maven build file: its properties, coordinates and parent.
#[derive(Debug)]
struct Pom {
    path: String,
    properties: BTreeMap<String, String>,
    group: Option<String>,
    artifact: Option<String>,
    version: Option<String>,
    parent: Option<(String, String, String)>,
}

impl Pom {
    fn new(path: &str, text: &str) -> Self {
        let xml = strip_xml_comments(text);
        let mut properties = BTreeMap::new();
        if let Some(block) = xml_text(&xml, "properties") {
            let mut rest = block;
            while let Some(open) = rest.find('<') {
                let after = &rest[open + 1..];
                let Some(end) = after.find('>') else { break };
                let name = &after[..end];
                let body = &after[end + 1..];
                let Some(close) = body.find(&format!("</{name}>")) else {
                    break;
                };
                if !name.is_empty() && !name.starts_with(['/', '!', '?']) && !name.contains(' ') {
                    properties.insert(name.to_string(), body[..close].trim().to_string());
                }
                rest = &body[close..];
                rest = rest.find('>').map_or("", |e| &rest[e + 1..]);
            }
        }
        let parent_block = xml_text(&xml, "parent").map(str::to_string);
        let parent = parent_block.as_deref().and_then(|p| {
            let relative = xml_text(p, "relativePath").unwrap_or("../pom.xml");
            Some((
                xml_text(p, "groupId")?.to_string(),
                xml_text(p, "artifactId")?.to_string(),
                relative.to_string(),
            ))
        });
        let own = without_elements(
            &xml,
            &[
                "parent",
                "properties",
                "dependencies",
                "dependencyManagement",
                "build",
                "profiles",
                "reporting",
                "modules",
            ],
        );
        let field = |tag: &str| xml_text(&own, tag).map(str::to_string);
        Pom {
            path: path.to_string(),
            properties,
            group: field("groupId").or_else(|| parent.as_ref().map(|p| p.0.clone())),
            artifact: field("artifactId"),
            version: field("version").or_else(|| {
                parent_block
                    .as_deref()
                    .and_then(|p| xml_text(p, "version"))
                    .map(str::to_string)
            }),
            parent,
        }
    }

    /// A property of this file, including the built-in `project.version`.
    fn property(&self, name: &str) -> Option<&str> {
        self.properties
            .get(name)
            .map(String::as_str)
            .or(match name {
                "project.version" | "pom.version" | "version" => self.version.as_deref(),
                _ => None,
            })
    }
}

/// The scanned Maven build files, to resolve `${property}` references.
#[derive(Debug)]
struct Poms {
    poms: Vec<Pom>,
}

impl Poms {
    fn new(files: &[(String, String)]) -> Self {
        let poms = files
            .iter()
            .filter(|(path, _)| path.rsplit('/').next() == Some("pom.xml"))
            .map(|(path, text)| Pom::new(path, text))
            .collect();
        Poms { poms }
    }

    fn get(&self, path: &str) -> Option<&Pom> {
        self.poms.iter().find(|p| p.path == path)
    }

    /// The parent of `pom` among the scanned files: at its `relativePath` when that file
    /// has the parent's coordinates, else the only scanned file with them.
    fn parent(&self, pom: &Pom) -> Option<&Pom> {
        let (group, artifact, relative) = pom.parent.as_ref()?;
        let matches = |p: &&Pom| {
            p.artifact.as_deref() == Some(artifact.as_str())
                && p.group.as_deref() == Some(group.as_str())
        };
        let dir = Path::new(&pom.path).parent().unwrap_or(Path::new(""));
        #[expect(
            clippy::case_sensitive_file_extension_comparisons,
            reason = "D4 (intended): Maven resolves `relativePath` on a case-sensitive file system; a path ending in `.xml` names a POM file, any other a directory"
        )]
        let relative = if relative.ends_with(".xml") {
            relative.clone()
        } else {
            format!("{}/pom.xml", relative.trim_end_matches('/'))
        };
        let at_path = normalize(&dir.join(relative));
        if let Some(found) = self.get(&at_path).filter(matches) {
            return Some(found);
        }
        let mut candidates = self.poms.iter().filter(matches);
        let found = candidates.next()?;
        candidates.next().is_none().then_some(found)
    }

    /// A dependency version declared in `path`: literal, or a `${property}` resolved in
    /// that file and then its parent chain. Failing that, a property that the scanned
    /// files define with one value only. None when unresolved or ambiguous.
    fn resolve(&self, path: &str, value: &str) -> Option<String> {
        let Some(name) = value.strip_prefix("${").and_then(|v| v.strip_suffix('}')) else {
            return Some(value.to_string());
        };
        let mut seen = BTreeSet::new();
        let mut current = self.get(path);
        while let Some(pom) = current {
            if !seen.insert(pom.path.as_str()) {
                break;
            }
            if let Some(found) = pom.property(name) {
                return (!found.contains("${")).then(|| found.to_string());
            }
            current = self.parent(pom);
        }
        let values: BTreeSet<&str> = self
            .poms
            .iter()
            .filter_map(|p| p.properties.get(name).map(String::as_str))
            .collect();
        match values.into_iter().collect::<Vec<_>>().as_slice() {
            [only] if !only.contains("${") => Some(only.to_string()),
            _ => None,
        }
    }
}

/// `a/b/../c` → `a/c`, with `/` separators.
fn normalize(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            _ => {}
        }
    }
    parts.join("/")
}

/// The `<dependency>` elements of a Maven build file, each without its `<exclusions>`.
fn maven_dependencies(pom: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = pom;
    while let Some(open) = rest.find("<dependency>") {
        let body = &rest[open + "<dependency>".len()..];
        let Some(close) = body.find("</dependency>") else {
            break;
        };
        let mut element = body[..close].to_string();
        while let Some(start) = element.find("<exclusions>") {
            let end = element[start..]
                .find("</exclusions>")
                .map_or(element.len(), |e| start + e + "</exclusions>".len());
            element.replace_range(start..end, "");
        }
        out.push(element);
        rest = &body[close + "</dependency>".len()..];
    }
    out
}

/// Versions of commons-lang3 dependencies in Maven build files. A dependency without a
/// `<version>` is managed elsewhere and is not counted.
fn maven_versions(poms: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for pom in poms {
        for dependency in maven_dependencies(pom) {
            if xml_text(&dependency, "artifactId") != Some(LANG3) {
                continue;
            }
            if let Some(version) = xml_text(&dependency, "version") {
                out.push(maven_property(version, poms).unwrap_or(version).to_string());
            }
        }
    }
    out
}

/// The version after `org.apache.commons:commons-lang3:` in a Gradle build file. A
/// version that cannot be read (`$v`, `${v}`, `3.+`, `latest.release`) is kept as written,
/// so that it makes the result unknown.
fn gradle_versions(text: &str) -> Vec<String> {
    let needle = format!("{LANG3}:");
    text.match_indices(&needle)
        .map(|(i, _)| {
            let rest = &text[i + needle.len()..];
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ','))
                .unwrap_or(rest.len());
            rest[..end].to_string()
        })
        .collect()
}

/// The commons-lang3 version in a Gradle version catalog (`libs.versions.toml`).
fn catalog_versions(text: &str) -> Vec<String> {
    let Ok(catalog) = text.parse::<toml::Table>() else {
        return Vec::new();
    };
    let versions = catalog.get("versions").and_then(|v| v.as_table());
    let Some(libraries) = catalog.get("libraries").and_then(|l| l.as_table()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for library in libraries.values() {
        match library {
            toml::Value::String(s) => out.extend(gradle_versions(s)),
            toml::Value::Table(t) => {
                let module = t.get("module").and_then(|m| m.as_str());
                let named = module.is_some_and(|m| m.ends_with(&format!(":{LANG3}")))
                    || t.get("name").and_then(|n| n.as_str()) == Some(LANG3);
                if !named {
                    continue;
                }
                // A version that cannot be read (a missing or rich version, an unresolved
                // reference) is kept empty, so that it makes the result unknown.
                let version = match t.get("version") {
                    Some(toml::Value::String(v)) => Some(v.as_str()),
                    Some(toml::Value::Table(v)) => v
                        .get("ref")
                        .and_then(|r| r.as_str())
                        .and_then(|r| versions?.get(r)?.as_str()),
                    _ => None,
                };
                out.push(version.unwrap_or_default().to_string());
            }
            _ => {}
        }
    }
    out
}

/// Every commons-lang3 version the build files declare, as `(major, minor)`. None when
/// some declaration cannot be read.
pub(crate) fn commons_lang3_versions(files: &[(String, String)]) -> Option<Vec<(u32, u32)>> {
    let poms: Vec<&str> = files
        .iter()
        .filter(|(name, _)| name.ends_with("pom.xml"))
        .map(|(_, text)| text.as_str())
        .collect();
    let mut raw = maven_versions(&poms);
    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "D4 (intended): Gradle reads its build scripts and version catalogs by exact, lower-case name"
    )]
    for (name, text) in files {
        if name.ends_with(".gradle") || name.ends_with(".gradle.kts") {
            raw.extend(gradle_versions(text));
        } else if name.ends_with(".toml") {
            raw.extend(catalog_versions(text));
        }
    }
    raw.iter().map(|v| major_minor(v)).collect()
}

/// Settle the static commons-lang3 `RandomStringUtils.random*` draws once the versions
/// are known: all from 3.16 on, they are not predictable and are removed; all
/// earlier, the qualifier is dropped. Otherwise the qualifier stays.
pub(crate) fn settle_commons_lang3(findings: &mut Vec<Finding>, versions: Option<Vec<(u32, u32)>>) {
    let Some(versions) = versions.filter(|v| !v.is_empty()) else {
        return;
    };
    let qualified = |f: &Finding| {
        f.location
            .snippet
            .as_deref()
            .is_some_and(|s| s.ends_with(LANG3_QUALIFIER))
    };
    if versions.iter().all(|v| *v >= (3, 16)) {
        findings.retain(|f| !qualified(f));
    } else if versions.iter().all(|v| *v < (3, 16)) {
        for f in findings.iter_mut().filter(|f| qualified(f)) {
            if let Some(s) = f.location.snippet.as_mut() {
                s.truncate(s.len() - LANG3_QUALIFIER.len());
            }
            if let Some(d) = f.description.strip_suffix(LANG3_QUALIFIER) {
                f.description = d.to_string();
            }
        }
    }
}

fn read_pom_version(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    extract_pom_version(&content)
}

fn extract_pom_version(xml: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let mut i = 0;
    let mut stack: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut project_version: Option<String> = None;
    let mut parent_version: Option<String> = None;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if xml[i..].starts_with("<!--") {
                i = xml[i + 4..]
                    .find("-->")
                    .map(|end| i + 4 + end + 3)
                    .unwrap_or(bytes.len());
                continue;
            }
            let Some(rel_end) = xml[i + 1..].find('>') else {
                break;
            };
            let raw_tag = xml[i + 1..i + 1 + rel_end].trim();
            i += rel_end + 2;

            if raw_tag.is_empty() || raw_tag.starts_with('?') || raw_tag.starts_with('!') {
                continue;
            }
            if let Some(closing) = raw_tag.strip_prefix('/') {
                let tag_name = xml_local_name(closing.trim());
                if stack.last().is_some_and(|top| top == tag_name) {
                    if tag_name == "version" {
                        let candidate = text.trim();
                        if !candidate.is_empty() && !candidate.contains("${") {
                            let path: Vec<&str> = stack.iter().map(String::as_str).collect();
                            if path == ["project", "version"] {
                                project_version = Some(candidate.to_string());
                            } else if path == ["project", "parent", "version"] {
                                parent_version = Some(candidate.to_string());
                            }
                        }
                    }
                    stack.pop();
                }
                text.clear();
            } else {
                let self_closing = raw_tag.ends_with('/');
                let name_part = raw_tag
                    .trim_end_matches('/')
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                let tag_name = xml_local_name(name_part);
                if !self_closing && !tag_name.is_empty() {
                    stack.push(tag_name.to_string());
                    text.clear();
                }
            }
        } else {
            let next_lt = xml[i..].find('<').map(|p| i + p).unwrap_or(bytes.len());
            if stack.last().is_some_and(|top| top == "version") {
                text.push_str(&xml[i..next_lt]);
            }
            i = next_lt;
        }
    }

    project_version.or(parent_version)
}

fn xml_local_name(tag: &str) -> &str {
    tag.rsplit(':').next().unwrap_or(tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecosystem::manifest_versions;

    fn files(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(p, t)| (p.to_string(), t.to_string()))
            .collect()
    }

    #[test]
    fn maven_properties_resolve_through_the_declaring_pom_and_its_parents() {
        let parent = "<project><groupId>g</groupId><artifactId>parent</artifactId>\
            <version>2.0.0</version><properties><bc.version>1.78</bc.version>\
            <!-- <nimbus.version>1.0</nimbus.version> --></properties></project>";
        let child = "<project><parent><groupId>g</groupId><artifactId>parent</artifactId>\
            <version>2.0.0</version></parent><artifactId>child</artifactId><dependencies>\
            <dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId>\
            <version>${bc.version}</version></dependency>\
            <dependency><groupId>g</groupId><artifactId>sibling</artifactId>\
            <version>${project.version}</version></dependency>\
            <dependency><groupId>com.nimbusds</groupId><artifactId>nimbus-jose-jwt</artifactId>\
            <version>${nimbus.version}</version></dependency>\
            <!-- <dependency><groupId>x</groupId><artifactId>y</artifactId><version>1.0</version>\
            </dependency> --></dependencies></project>";
        // An unrelated module defines bc.version differently: the chain decides.
        let other = "<project><artifactId>other</artifactId>\
            <properties><bc.version>1.70</bc.version></properties></project>";
        let versions = manifest_versions(&files(&[
            ("a/other/pom.xml", other),
            ("a/pom.xml", parent),
            ("a/child/pom.xml", child),
        ]));
        let found: Vec<(&str, Vec<&String>)> = versions
            .iter()
            .map(|(k, v)| (k.as_str(), v.keys().collect()))
            .collect();
        assert_eq!(
            found,
            [
                ("pkg:maven/g/sibling", vec![&"2.0.0".to_string()]),
                (
                    "pkg:maven/org.bouncycastle/bcprov-jdk18on",
                    vec![&"1.78".to_string()]
                ),
            ]
        );
        // Without the parent chain, conflicting values leave the version unresolved.
        let orphan = "<project><dependencies><dependency><groupId>org.bouncycastle</groupId>\
            <artifactId>bcprov-jdk18on</artifactId><version>${bc.version}</version>\
            </dependency></dependencies></project>";
        let versions = manifest_versions(&files(&[
            ("a/other/pom.xml", other),
            ("a/pom.xml", parent),
            ("b/pom.xml", orphan),
        ]));
        assert!(versions.is_empty());
        // One defining file is enough when nothing conflicts.
        let versions = manifest_versions(&files(&[("a/pom.xml", parent), ("b/pom.xml", orphan)]));
        assert_eq!(versions.len(), 1);
    }

    #[test]
    fn reads_commons_lang3_versions() {
        let pom = "<project><properties><lang3.version>3.12.0</lang3.version></properties>\
            <dependencies><dependency><groupId>org.apache.commons</groupId>\
            <artifactId>commons-lang3</artifactId><version>${lang3.version}</version>\
            </dependency></dependencies></project>";
        let gradle = "implementation 'org.apache.commons:commons-lang3:3.17.0'";
        let catalog = "[versions]\nlang3 = \"3.16.0\"\n[libraries]\n\
            lang3 = { module = \"org.apache.commons:commons-lang3\", version.ref = \"lang3\" }\n";
        let files = vec![
            ("pom.xml".to_string(), pom.to_string()),
            ("build.gradle".to_string(), gradle.to_string()),
            ("gradle/libs.versions.toml".to_string(), catalog.to_string()),
        ];
        assert_eq!(
            commons_lang3_versions(&files),
            Some(vec![(3, 12), (3, 17), (3, 16)])
        );
        let unreadable = vec![(
            "pom.xml".to_string(),
            "<dependency><artifactId>commons-lang3</artifactId><version>${x}</version></dependency>"
                .to_string(),
        )];
        assert_eq!(commons_lang3_versions(&unreadable), None);
    }

    #[test]
    fn maven_exclusions_and_other_elements_are_not_versions() {
        let pom = "<project><dependencies>\
            <dependency><groupId>org.springframework</groupId><artifactId>spring-core</artifactId>\
            <version>6.1.0</version><exclusions><exclusion><groupId>org.apache.commons</groupId>\
            <artifactId>commons-lang3</artifactId></exclusion></exclusions></dependency>\
            </dependencies><build><plugins><plugin><artifactItem>\
            <artifactId>commons-lang3</artifactId><version>3.17.0</version>\
            </artifactItem></plugin></plugins></build></project>";
        let files = vec![("pom.xml".to_string(), pom.to_string())];
        assert_eq!(commons_lang3_versions(&files), Some(vec![]));
        let managed = "<dependencies><dependency><artifactId>commons-lang3</artifactId>\
            <exclusions><exclusion><artifactId>x</artifactId><version>9.0</version></exclusion>\
            </exclusions><version>3.12.0</version></dependency></dependencies>";
        let files = vec![("pom.xml".to_string(), managed.to_string())];
        assert_eq!(commons_lang3_versions(&files), Some(vec![(3, 12)]));
    }

    #[test]
    fn unreadable_gradle_versions_make_the_result_unknown() {
        for version in ["$lang3", "${lang3Version}", "3.+", "latest.release"] {
            let files = vec![
                (
                    "a/build.gradle".to_string(),
                    "implementation 'org.apache.commons:commons-lang3:3.17.0'".to_string(),
                ),
                (
                    "b/build.gradle.kts".to_string(),
                    format!("implementation(\"org.apache.commons:commons-lang3:{version}\")"),
                ),
            ];
            assert_eq!(commons_lang3_versions(&files), None, "{version}");
        }
        let catalog = "[libraries]\n\
            lang3 = { module = \"org.apache.commons:commons-lang3\", version.ref = \"missing\" }\n";
        let files = vec![("gradle/libs.versions.toml".to_string(), catalog.to_string())];
        assert_eq!(commons_lang3_versions(&files), None);
    }
    #[test]
    fn extract_pom_version_prefers_project_over_parent_and_ignores_dependencies() {
        let pom = r#"
        <project xmlns="http://maven.apache.org/POM/4.0.0">
            <parent>
                <groupId>org.example</groupId>
                <artifactId>parent</artifactId>
                <version>1.0.0</version>
            </parent>
            <!-- <version>0.0.0</version> -->
            <artifactId>demo</artifactId>
            <version>2.3.4</version>
            <dependencies>
                <dependency>
                    <version>9.9.9</version>
                </dependency>
            </dependencies>
        </project>
        "#;
        assert_eq!(extract_pom_version(pom).as_deref(), Some("2.3.4"));

        let inherited = r"
        <project>
            <parent>
                <version>1.5.0</version>
            </parent>
            <dependencies>
                <dependency><version>9.9.9</version></dependency>
            </dependencies>
        </project>
        ";
        assert_eq!(extract_pom_version(inherited).as_deref(), Some("1.5.0"));

        let placeholder = r"<project><version>${revision}</version></project>";
        assert_eq!(extract_pom_version(placeholder), None);
    }
}
