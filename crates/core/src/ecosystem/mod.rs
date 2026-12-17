// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Package ecosystems: import namespaces, library rules, manifest readers and application
//! versions.
//!
//! Each ecosystem (`maven`, `pypi`) implements [`Ecosystem`] and is listed once in
//! [`ECOSYSTEMS`]. The functions here are the registry queries the rest of the crate uses:
//! [`lookup_library_in`] for the language scanners and semantic handlers, and the manifest
//! queries ([`is_build_file`], [`is_manifest_file`], [`manifest_versions`],
//! [`library_version`], [`application_version`]) for the pipeline and the exporter. Readers
//! stay plain functions inside each ecosystem module; only versions that name one release
//! are used.

pub(crate) mod maven;
pub(crate) mod pypi;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

/// The manifests that declare one version of a library, by version.
pub(crate) type ManifestsByVersion = BTreeMap<String, BTreeSet<String>>;

/// Exact versions per unversioned PURL (`pkg:maven/g/a`, `pkg:pypi/name`), each with the
/// manifests that declare it.
pub(crate) type ManifestVersions = BTreeMap<String, ManifestsByVersion>;

/// One entry of [`ManifestVersions`]: an unversioned PURL and its versions.
pub(crate) type VersionEntry<'v> = (&'v String, &'v ManifestsByVersion);

/// Identity of a package ecosystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum EcosystemId {
    /// Maven Central coordinates: Java imports, Maven and Gradle build files.
    Maven,
    /// The Python Package Index: Python imports, `pyproject.toml`, requirements and locks.
    PyPi,
    /// The test-only ecosystem of the toy language (`lang::toy`); never in
    /// [`ECOSYSTEMS`].
    #[cfg(test)]
    Toy,
}

/// A package ecosystem: how its imports name libraries and how its manifests declare
/// versions.
///
/// Implementations are unit structs listed in [`ECOSYSTEMS`]. The default methods are true
/// no-ops, so an ecosystem implements only what it has.
pub(crate) trait Ecosystem: Sync {
    /// The ecosystem's identity. Test-only: the global `lookup_library` orders by it.
    #[cfg(test)]
    fn id(&self) -> EcosystemId;

    /// PURL type of its packages (`maven`, `pypi`), as in `pkg:<type>/...`.
    fn purl_type(&self) -> &'static str;

    /// Separator of import path segments (`.` for Java and Python).
    fn separator(&self) -> char;

    /// Import path to library rules, in order: the first matching rule decides, and an
    /// exclusion stops the search with no library.
    fn libraries(&self) -> &'static [LibraryRule];

    /// Whether a file name is a dependency manifest or lock file whose versions this
    /// ecosystem reads. Build files that declare versions are manifests as well.
    fn is_manifest(&self, file_name: &str) -> bool;

    /// Whether a file name is a build file read for build settings that decide findings
    /// (the commons-lang3 version for Maven), whether or not material is scanned.
    fn is_build_file(&self, _file_name: &str) -> bool {
        false
    }

    /// Read the exact versions that `manifests` (scan-root-relative path, text) declare,
    /// into `versions`. Each implementation skips files that are not its own.
    fn read_versions(&self, manifests: &[(String, String)], versions: &mut Versions);

    /// Entries of `all` that version `purl` when it is not declared itself: for Maven, an
    /// artifact of the same group and stem (`bcprov-jdk18on` for `bcprov-jdk15on`).
    fn version_siblings<'v>(
        &self,
        _purl: &str,
        _all: &'v ManifestVersions,
    ) -> Vec<VersionEntry<'v>> {
        Vec::new()
    }

    /// Version of the scanned application from a manifest at the scan root `root`.
    fn application_version(&self, _root: &Path) -> Option<String> {
        None
    }
}

/// Every ecosystem. The order matters for [`application_version`]: `pyproject.toml` is read
/// before `pom.xml`.
pub(crate) static ECOSYSTEMS: &[&dyn Ecosystem] = &[&pypi::PyPi, &maven::Maven];

/// Order in which the test-only [`lookup_library`] searches the ecosystems' rules: Maven,
/// then `PyPI`. The language scanners search the rules of the importing language's ecosystem
/// through [`lookup_library_in`].
#[cfg(test)]
const LIBRARY_SEARCH_ORDER: [EcosystemId; 2] = [EcosystemId::Maven, EcosystemId::PyPi];

/// How a library rule's prefixes match an import path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Matching {
    /// `path == p`, or `path` starts with `p` followed by the ecosystem's separator.
    Package,
    /// `path == p`.
    Exact,
}

/// What a matching library rule yields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// A library: display name and unversioned PURL.
    Library {
        name: &'static str,
        purl: &'static str,
    },
    /// Not a library: the search stops without one.
    Exclude,
}

/// One import path rule of an ecosystem's library table.
#[derive(Debug)]
pub(crate) struct LibraryRule {
    matching: Matching,
    prefixes: &'static [&'static str],
    outcome: Outcome,
}

impl LibraryRule {
    /// A library named by any of `prefixes` or a path below one.
    pub(crate) const fn package(
        prefixes: &'static [&'static str],
        name: &'static str,
        purl: &'static str,
    ) -> Self {
        LibraryRule {
            matching: Matching::Package,
            prefixes,
            outcome: Outcome::Library { name, purl },
        }
    }

    /// A library named by exactly one of `prefixes`.
    pub(crate) const fn exact(
        prefixes: &'static [&'static str],
        name: &'static str,
        purl: &'static str,
    ) -> Self {
        LibraryRule {
            matching: Matching::Exact,
            prefixes,
            outcome: Outcome::Library { name, purl },
        }
    }

    /// Paths at or below any of `prefixes` are not a library, even when a later rule
    /// would match them.
    pub(crate) const fn exclude(prefixes: &'static [&'static str]) -> Self {
        LibraryRule {
            matching: Matching::Package,
            prefixes,
            outcome: Outcome::Exclude,
        }
    }

    fn matches(&self, path: &str, separator: char) -> bool {
        self.prefixes.iter().any(|prefix| match self.matching {
            Matching::Exact => path == *prefix,
            Matching::Package => {
                path == *prefix
                    || path
                        .strip_prefix(prefix)
                        .is_some_and(|rest| rest.starts_with(separator))
            }
        })
    }

    fn library(&self) -> Option<(&'static str, &'static str)> {
        match self.outcome {
            Outcome::Library { name, purl } => Some((name, purl)),
            Outcome::Exclude => None,
        }
    }
}

/// The library an import path names: (display name, unversioned PURL).
///
/// Searches the rules of every ecosystem, Maven then `PyPI` ([`LIBRARY_SEARCH_ORDER`]); the
/// first matching rule decides, and an exclusion returns `None`. Test-only: the scanners use
/// the scoped [`lookup_library_in`].
#[cfg(test)]
pub(crate) fn lookup_library(import_path: &str) -> Option<(&'static str, &'static str)> {
    lookup_library_in(
        LIBRARY_SEARCH_ORDER
            .iter()
            .flat_map(|id| ECOSYSTEMS.iter().copied().filter(move |e| e.id() == *id)),
        import_path,
    )
}

/// The library an import path names in the rules of `ecosystems`, searched in the given
/// order: (display name, unversioned PURL). The first matching rule decides, and an
/// exclusion returns `None`. The test-only `lookup_library` is this over every ecosystem.
/// The scanners call it with their language's ecosystem only; tests search ecosystems
/// that are not in [`ECOSYSTEMS`] through it.
pub(crate) fn lookup_library_in<'e>(
    ecosystems: impl IntoIterator<Item = &'e dyn Ecosystem>,
    import_path: &str,
) -> Option<(&'static str, &'static str)> {
    ecosystems
        .into_iter()
        .find_map(|e| {
            e.libraries()
                .iter()
                .find(|rule| rule.matches(import_path, e.separator()))
        })
        .and_then(LibraryRule::library)
}

/// Exact versions read from manifests, split into declared and locked. A library found in
/// a lock file takes its versions from lock files only.
#[derive(Debug, Default)]
pub(crate) struct Versions {
    declared: ManifestVersions,
    locked: ManifestVersions,
}

impl Versions {
    /// Record `(purl, version)` pairs that the manifest at `path` declares.
    fn declare(&mut self, path: &str, found: Vec<(String, String)>) {
        record(&mut self.declared, path, found);
    }

    /// Record `(purl, version)` pairs that the lock file at `path` pins.
    fn lock(&mut self, path: &str, found: Vec<(String, String)>) {
        record(&mut self.locked, path, found);
    }
}

fn record(target: &mut ManifestVersions, path: &str, found: Vec<(String, String)>) {
    for (purl, version) in found {
        target
            .entry(purl)
            .or_default()
            .entry(version)
            .or_default()
            .insert(path.to_string());
    }
}

fn file_name(path: &Path) -> Option<&str> {
    path.file_name().and_then(|n| n.to_str())
}

/// Whether a file is a build file that may declare dependency versions.
pub(crate) fn is_build_file(path: &Path) -> bool {
    file_name(path).is_some_and(|n| ECOSYSTEMS.iter().any(|e| e.is_build_file(n)))
}

/// Whether a file is a dependency manifest or lock file read for library versions.
pub(crate) fn is_manifest_file(path: &Path) -> bool {
    file_name(path).is_some_and(|n| ECOSYSTEMS.iter().any(|e| e.is_manifest(n)))
}

/// Exact library versions declared in manifests, by unversioned PURL. A library found
/// in a lock file takes its versions from lock files only.
pub(crate) fn manifest_versions(files: &[(String, String)]) -> ManifestVersions {
    let mut versions = Versions::default();
    for ecosystem in ECOSYSTEMS {
        ecosystem.read_versions(files, &mut versions);
    }
    let Versions {
        mut declared,
        locked,
    } = versions;
    for (purl, by_version) in locked {
        declared.insert(purl, by_version);
    }
    declared
}

/// The ecosystem whose PURL type `purl` has.
fn ecosystem_of(purl: &str) -> Option<&'static dyn Ecosystem> {
    let rest = purl.strip_prefix("pkg:")?;
    ECOSYSTEMS.iter().copied().find(|e| {
        rest.strip_prefix(e.purl_type())
            .is_some_and(|r| r.starts_with('/'))
    })
}

/// The version of a library component from the manifests: its unversioned PURL, or the
/// ecosystem's version siblings (for Maven, `bcprov-jdk18on` for `bcprov-jdk15on`).
/// Returns the versioned PURL, the version and the manifests, when exactly one version
/// is declared.
pub(crate) fn library_version(
    purl: &str,
    versions: &ManifestVersions,
) -> Option<(String, String, Vec<String>)> {
    let mut candidates: Vec<VersionEntry<'_>> = versions.get_key_value(purl).into_iter().collect();
    if candidates.is_empty()
        && let Some(ecosystem) = ecosystem_of(purl)
    {
        candidates = ecosystem.version_siblings(purl, versions);
    }
    let mut found: BTreeMap<(&String, &String), &BTreeSet<String>> = BTreeMap::new();
    for (key, by_version) in candidates {
        for (version, paths) in by_version {
            found.insert((key, version), paths);
        }
    }
    let distinct: BTreeSet<&String> = found.keys().map(|(_, v)| *v).collect();
    if distinct.len() != 1 || found.len() != 1 {
        return None;
    }
    let ((key, version), paths) = found.into_iter().next()?;
    Some((
        format!("{key}@{}", purl_version(version)),
        version.clone(),
        paths.iter().cloned().collect(),
    ))
}

/// Version of the scanned application from the first ecosystem in [`ECOSYSTEMS`] whose
/// manifest at `root` names one.
pub(crate) fn application_version(root: &Path) -> Option<String> {
    ECOSYSTEMS.iter().find_map(|e| e.application_version(root))
}

/// A version that names one release: no property, range, wildcard or dynamic version.
fn is_exact_version(version: &str) -> bool {
    let version = version.trim();
    !version.is_empty()
        && version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '!'))
        && !version.ends_with('+')
}

/// A version as a PURL version component: percent-encoded except for unreserved
/// characters (purl-spec), so `1.0+local` becomes `1.0%2Blocal`.
fn purl_version(version: &str) -> String {
    let mut out = String::with_capacity(version.len());
    for byte in version.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(p, t)| (p.to_string(), t.to_string()))
            .collect()
    }

    #[test]
    fn library_search_order_lists_every_ecosystem_once() {
        let mut registered: Vec<EcosystemId> = ECOSYSTEMS.iter().map(|e| e.id()).collect();
        let mut searched = LIBRARY_SEARCH_ORDER.to_vec();
        registered.sort();
        searched.sort();
        searched.dedup();
        assert_eq!(registered, searched);
        assert_eq!(searched.len(), LIBRARY_SEARCH_ORDER.len());
    }

    #[test]
    fn java_access_control_imports_are_excluded_from_jce() {
        for excluded in [
            "java.security.Principal",
            "java.security.PrivilegedAction",
            "java.security.PrivilegedExceptionAction",
            "java.security.PrivilegedActionException",
            "java.security.AccessController",
            "java.security.AccessController.doPrivileged",
            "java.security.AccessControlContext",
            "java.security.AccessControlException",
            "java.security.Permission",
            "java.security.PermissionCollection",
            "java.security.Permissions",
            "java.security.AllPermission",
            "java.security.ProtectionDomain",
            "java.security.CodeSource",
            "java.security.Policy",
            "java.security.acl.Group",
            "javax.security.auth.Subject",
            "javax.security.auth.x500.X500Principal",
        ] {
            assert_eq!(lookup_library(excluded), None, "should exclude {excluded}");
        }
        assert_eq!(
            lookup_library("java.security.Signature"),
            Some(("Java Cryptography Extension (JCE)", maven::JCE))
        );
        assert_eq!(
            lookup_library("java.security"),
            Some(("Java Cryptography Extension (JCE)", maven::JCE))
        );
        assert_eq!(
            lookup_library("javax.net.ssl.SSLContext"),
            Some(("Java Cryptography Extension (JCE)", maven::JCE))
        );
    }

    #[test]
    fn java_extended_library_catalog_entries() {
        let cases = [
            ("io.jsonwebtoken.Jwts", "JJWT", maven::JJWT),
            ("org.jose4j.jws.JsonWebSignature", "jose4j", maven::JOSE4J),
            (
                "com.nimbusds.jose.JWSAlgorithm",
                "Nimbus JOSE+JWT",
                maven::NIMBUS,
            ),
            (
                "com.nimbusds.jwt.SignedJWT",
                "Nimbus JOSE+JWT",
                maven::NIMBUS,
            ),
            ("com.auth0.jwt.JWT", "Auth0 Java JWT", maven::AUTH0),
            (
                "com.auth0.jwk.JwkProvider",
                "Auth0 jwks-rsa",
                "pkg:maven/com.auth0/jwks-rsa",
            ),
            (
                "org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder",
                "Spring Security Crypto",
                maven::SPRING,
            ),
            (
                "org.apache.shiro.crypto.cipher.AesCipherService",
                "Apache Shiro Crypto",
                maven::SHIRO,
            ),
            (
                "org.openquantumsafe.KeyEncapsulation",
                "LibOQS-Java",
                maven::LIBOQS,
            ),
            (
                "javax.xml.crypto.dsig.XMLSignature",
                "Java XML Digital Signature API",
                maven::XML_DSIG,
            ),
            (
                "com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier",
                "WebAuthn4J",
                maven::WEBAUTHN4J,
            ),
            (
                "org.opensaml.xmlsec.signature.Signature",
                "OpenSAML",
                maven::OPENSAML,
            ),
            ("com.password4j.Password", "Password4j", maven::PASSWORD4J),
        ];
        for (import_path, expected_name, expected_purl) in cases {
            assert_eq!(
                lookup_library(import_path),
                Some((expected_name, expected_purl)),
                "mismatch for {import_path}"
            );
        }
        assert_eq!(lookup_library("org.jose4jfoo.Bar"), None);
    }

    #[test]
    fn reads_exact_library_versions_from_manifests() {
        let pom = "<project><properties><bc.version>1.78.1</bc.version></properties>\
            <dependencies><dependency><groupId>org.bouncycastle</groupId>\
            <artifactId>bcprov-jdk18on</artifactId><version>${bc.version}</version></dependency>\
            <dependency><groupId>io.jsonwebtoken</groupId><artifactId>jjwt-api</artifactId>\
            <version>[0.11,0.12)</version></dependency></dependencies></project>";
        let gradle = "implementation 'com.nimbusds:nimbus-jose-jwt:9.37.3'\n\
            implementation \"com.auth0:java-jwt:$jwtVersion\"\n";
        let requirements = "cryptography==42.0.5 ; python_version>'3.8'\nPyJWT[crypto]==2.8.0\n\
            bcrypt>=4.0\n-r base.txt\n";
        let pyproject = "[project]\ndependencies = [\"pynacl==1.5.0\", \"passlib>=1.7\"]\n\
            [tool.poetry.dependencies]\npython = \"^3.11\"\npyotp = \"2.9.0\"\nargon2-cffi = \"^23.1\"\n";
        let lock = "[[package]]\nname = \"cryptography\"\nversion = \"43.0.1\"\n";
        let versions = manifest_versions(&files(&[
            ("pom.xml", pom),
            ("build.gradle", gradle),
            ("requirements-dev.txt", requirements),
            ("pyproject.toml", pyproject),
            ("uv.lock", lock),
        ]));
        let keys: Vec<&str> = versions.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "pkg:maven/com.nimbusds/nimbus-jose-jwt",
                "pkg:maven/org.bouncycastle/bcprov-jdk18on",
                "pkg:pypi/cryptography",
                "pkg:pypi/pyjwt",
                "pkg:pypi/pynacl",
                "pkg:pypi/pyotp"
            ]
        );
        // The lock file wins over the requirements pin.
        assert_eq!(
            library_version("pkg:pypi/cryptography", &versions),
            Some((
                "pkg:pypi/cryptography@43.0.1".into(),
                "43.0.1".into(),
                vec!["uv.lock".into()]
            ))
        );
        // Same group and artifact stem.
        assert_eq!(
            library_version("pkg:maven/org.bouncycastle/bcprov-jdk15on", &versions).map(|v| v.0),
            Some("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1".into())
        );
        assert_eq!(
            library_version("pkg:maven/io.jsonwebtoken/jjwt-api", &versions),
            None
        );
    }

    #[test]
    fn requirement_pins_are_strict_and_purl_versions_encoded() {
        let requirements = "cryptography==42.0.5 \\\n    --hash=sha256:aaaa\n\
            foo>=1.0,==1.2\npyjwt==2.8.0+local\n";
        let versions = manifest_versions(&files(&[("requirements.txt", requirements)]));
        let keys: Vec<&str> = versions.keys().map(String::as_str).collect();
        assert_eq!(keys, ["pkg:pypi/cryptography", "pkg:pypi/pyjwt"]);
        assert_eq!(
            library_version("pkg:pypi/pyjwt", &versions).map(|v| (v.0, v.1)),
            Some(("pkg:pypi/pyjwt@2.8.0%2Blocal".into(), "2.8.0+local".into()))
        );
        assert_eq!(purl_version("1!2.0"), "1%212.0");
    }

    #[test]
    fn conflicting_versions_leave_the_library_unversioned() {
        let versions = manifest_versions(&files(&[
            ("a/requirements.txt", "pyjwt==2.8.0\n"),
            ("b/requirements.txt", "PyJWT==2.9.0\n"),
        ]));
        assert_eq!(library_version("pkg:pypi/pyjwt", &versions), None);
        assert_eq!(versions["pkg:pypi/pyjwt"].len(), 2);
    }
}
