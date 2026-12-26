// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The `PyPI` ecosystem: Python import rules, `pyproject.toml`, requirements files, `uv.lock`
//! and `poetry.lock`, and the version of a scanned Python project.
//!
//! Versions are exact pins only (`name==1.2.3`, a bare Poetry version, a lock entry); names
//! are PEP 503 normalized. A lock file wins over declarations (see `manifest_versions`).

#[cfg(test)]
use super::EcosystemId;
use super::{Ecosystem, LibraryRule, Versions, is_exact_version};
use std::path::Path;

// PURLs that the semantic handlers attribute findings to. The library rules return the same
// strings, so each is defined once here.
/// PURL of passlib.
pub(crate) const PASSLIB: &str = "pkg:pypi/passlib";
/// PURL of the Python standard library.
pub(crate) const PYTHON_STDLIB: &str = "pkg:pypi/python";
/// PURL of pyca/cryptography.
pub(crate) const PYCA: &str = "pkg:pypi/cryptography";
/// PURL of gRPC.
pub(crate) const GRPC: &str = "pkg:pypi/grpcio";
/// PURL of `PyCryptodome`.
pub(crate) const PYCRYPTODOME: &str = "pkg:pypi/pycryptodome";

/// The `PyPI` ecosystem.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PyPi;

impl Ecosystem for PyPi {
    #[cfg(test)]
    fn id(&self) -> EcosystemId {
        EcosystemId::PyPi
    }

    fn purl_type(&self) -> &'static str {
        "pypi"
    }

    fn separator(&self) -> char {
        '.'
    }

    fn libraries(&self) -> &'static [LibraryRule] {
        LIBRARIES
    }

    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "D4 (intended): requirement files are named in lower case by convention and pip tooling; `requirements*.TXT` is not a manifest"
    )]
    fn is_manifest(&self, file_name: &str) -> bool {
        matches!(file_name, "pyproject.toml" | "uv.lock" | "poetry.lock")
            || (file_name.starts_with("requirements") && file_name.ends_with(".txt"))
    }

    fn read_versions(&self, manifests: &[(String, String)], versions: &mut Versions) {
        for (path, text) in manifests {
            let name = path.rsplit('/').next().unwrap_or(path);
            match name {
                "pyproject.toml" => versions.declare(path, pyproject_pins(text)),
                "uv.lock" | "poetry.lock" => versions.lock(path, lock_packages(text)),
                #[expect(
                    clippy::case_sensitive_file_extension_comparisons,
                    reason = "D4 (intended): only lower-case `requirements*.txt` files are parsed, as `is_manifest` recognises them"
                )]
                _ if name.starts_with("requirements") && name.ends_with(".txt") => {
                    versions.declare(path, requirement_pins(text));
                }
                _ => {}
            }
        }
    }

    fn application_version(&self, root: &Path) -> Option<String> {
        read_pyproject_version(&root.join("pyproject.toml"))
    }
}

/// Python import rules, in search order.
static LIBRARIES: &[LibraryRule] = &[
    LibraryRule::package(&["cryptography"], "pyca/cryptography", PYCA),
    LibraryRule::package(&["Crypto", "Cryptodome"], "PyCryptodome", PYCRYPTODOME),
    LibraryRule::package(&["ecdsa"], "python-ecdsa", "pkg:pypi/ecdsa"),
    LibraryRule::package(&["nacl"], "PyNaCl", "pkg:pypi/pynacl"),
    LibraryRule::package(&["tink"], "Google Tink (Python)", "pkg:pypi/tink"),
    LibraryRule::package(&["botocore", "boto3"], "AWS SDK (Boto3)", "pkg:pypi/boto3"),
    LibraryRule::package(&["M2Crypto", "m2crypto"], "M2Crypto", "pkg:pypi/m2crypto"),
    LibraryRule::package(&["keyczar"], "Keyczar (Python)", "pkg:pypi/python-keyczar"),
    LibraryRule::package(&["jose"], "Python-JOSE", "pkg:pypi/python-jose"),
    LibraryRule::package(&["jwt"], "PyJWT", "pkg:pypi/pyjwt"),
    LibraryRule::package(&["oqs"], "LibOQS-Python", "pkg:pypi/liboqs-python"),
    LibraryRule::package(&["argon2"], "argon2-cffi", "pkg:pypi/argon2-cffi"),
    LibraryRule::package(&["bcrypt"], "bcrypt", "pkg:pypi/bcrypt"),
    LibraryRule::package(&["passlib"], "passlib", PASSLIB),
    LibraryRule::package(&["pyotp"], "PyOTP", "pkg:pypi/pyotp"),
    LibraryRule::package(&["OpenSSL"], "pyOpenSSL", "pkg:pypi/pyopenssl"),
    LibraryRule::package(&["josepy"], "josepy", "pkg:pypi/josepy"),
    LibraryRule::exact(
        &["hashlib", "hmac", "secrets", "ssl"],
        "Python Standard Library",
        PYTHON_STDLIB,
    ),
];

/// Exact pins in a requirements file, one PEP 508 requirement per line; options (`-r`,
/// `--hash`) and comments are skipped.
fn requirement_pins(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(|l| l.split(" #").next().unwrap_or("").trim())
        .map(|l| l.trim_end_matches('\\').trim())
        .filter(|l| !l.is_empty() && !l.starts_with(['#', '-']))
        .filter_map(pep508_pin)
        .map(|(name, version)| (pypi_purl(&name), version))
        .collect()
}

/// PEP 503 normalized project name.
fn pypi_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// A PEP 508 project name: ASCII letters and digits, with `.`, `-` and `_` inside.
fn is_project_name(name: &str) -> bool {
    let ends = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    ends(name.chars().next())
        && ends(name.chars().last())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// `name==1.2.3` (with optional extras and markers) from a PEP 508 requirement. A
/// requirement with any other specifier (`foo>=1.0,==1.2`) is not a pin.
fn pep508_pin(requirement: &str) -> Option<(String, String)> {
    let requirement = requirement.split(';').next()?.trim();
    let requirement = requirement.split(" --").next()?.trim();
    let requirement = requirement.trim_end_matches('\\').trim();
    let (name, version) = requirement
        .split_once("===")
        .or_else(|| requirement.split_once("=="))?;
    let name = name.split('[').next()?.trim();
    let version = version.trim();
    if !is_project_name(name) || version.contains(',') || version.contains('*') {
        return None;
    }
    is_exact_version(version).then(|| (pypi_name(name), version.to_string()))
}

fn pypi_purl(name: &str) -> String {
    format!("pkg:pypi/{}", pypi_name(name))
}

/// Exact pins in `pyproject.toml`: PEP 621 dependencies, optional dependencies and
/// dependency groups, and Poetry dependencies (a bare Poetry version is exact).
fn pyproject_pins(text: &str) -> Vec<(String, String)> {
    let Ok(doc) = text.parse::<toml::Table>() else {
        return Vec::new();
    };
    let mut requirements: Vec<&str> = Vec::new();
    if let Some(project) = doc.get("project") {
        if let Some(deps) = project.get("dependencies") {
            requirements.extend(strings(deps));
        }
        if let Some(optional) = project
            .get("optional-dependencies")
            .and_then(|o| o.as_table())
        {
            for deps in optional.values() {
                requirements.extend(strings(deps));
            }
        }
    }
    if let Some(groups) = doc.get("dependency-groups").and_then(|g| g.as_table()) {
        for deps in groups.values() {
            requirements.extend(strings(deps));
        }
    }
    let mut out: Vec<(String, String)> = requirements.into_iter().filter_map(pep508_pin).collect();
    let poetry = doc.get("tool").and_then(|t| t.get("poetry"));
    let mut tables: Vec<&toml::Table> = Vec::new();
    if let Some(poetry) = poetry {
        for key in ["dependencies", "dev-dependencies"] {
            if let Some(t) = poetry.get(key).and_then(|d| d.as_table()) {
                tables.push(t);
            }
        }
        if let Some(groups) = poetry.get("group").and_then(|g| g.as_table()) {
            for group in groups.values() {
                if let Some(t) = group.get("dependencies").and_then(|d| d.as_table()) {
                    tables.push(t);
                }
            }
        }
    }
    for table in tables {
        for (name, spec) in table {
            let version = match spec {
                toml::Value::String(v) => Some(v.as_str()),
                toml::Value::Table(t) => t.get("version").and_then(|v| v.as_str()),
                _ => None,
            };
            let Some(version) = version else { continue };
            let version = version.trim();
            let version = version
                .strip_prefix("===")
                .or_else(|| version.strip_prefix("=="))
                .unwrap_or(version)
                .trim();
            if name != "python" && is_exact_version(version) {
                out.push((pypi_name(name), version.to_string()));
            }
        }
    }
    out.into_iter()
        .map(|(name, version)| (pypi_purl(&name), version))
        .collect()
}

fn strings(value: &toml::Value) -> Vec<&str> {
    value
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default()
}

/// `[[package]]` name and version of a `uv.lock` or `poetry.lock` file.
fn lock_packages(text: &str) -> Vec<(String, String)> {
    let Ok(doc) = text.parse::<toml::Table>() else {
        return Vec::new();
    };
    doc.get("package")
        .and_then(|p| p.as_array())
        .map(|packages| {
            packages
                .iter()
                .filter_map(|p| {
                    let name = p.get("name")?.as_str()?;
                    let version = p.get("version")?.as_str()?;
                    is_exact_version(version).then(|| (pypi_purl(name), version.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn read_pyproject_version(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let value: toml::Value = toml::from_str(&content).ok()?;
    let version = value
        .get("project")
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            value
                .get("tool")
                .and_then(|t| t.get("poetry"))
                .and_then(|p| p.get("version"))
                .and_then(|v| v.as_str())
        })?;
    let trimmed = version.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}
