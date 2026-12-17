// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `loads <path>` linking: code sites that load a key or keystore by a literal path.
//!
//! The language scanners record such a site with the context `loads <path>[, <path>]`
//! (`LOADS_PREFIX`, `LOADS_SEPARATOR`). After the material files are scanned,
//! `link_loaded_files` rewrites each literal to the scanned file it names, so the exporter
//! can connect credentials to certificates and keys. A literal that names no scanned file
//! (or several) is kept as written. Position: after the material scan, before the manifest
//! passes of `collect_findings_with`.

use crate::finding::Finding;

/// Prefix of the `additionalContext` of a code site that loads a key or keystore file
/// named by a literal path: `loads <path>`.
pub(crate) const LOADS_PREFIX: &str = "loads ";
/// Separator of several loaded files in one `loads` context.
pub(crate) const LOADS_SEPARATOR: &str = ", ";

/// Normalize a path literal from code: separators, `classpath:` / `file:` prefixes and
/// `.` / `..` segments.
fn normalize_literal_path(raw: &str) -> String {
    let raw = raw.trim().trim_matches(['"', '\'']);
    let raw = raw
        .strip_prefix("classpath*:")
        .or_else(|| raw.strip_prefix("classpath:"))
        .or_else(|| raw.strip_prefix("file:"))
        .unwrap_or(raw)
        .replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join("/")
}

/// The scanned key, certificate or keystore file a literal path names: relative to the
/// scan root, to the source file's folder, or the only file ending with that path.
fn resolve_loaded_file(literal: &str, source: &str, material_paths: &[String]) -> Option<String> {
    let hint = normalize_literal_path(literal);
    if hint.is_empty() {
        return None;
    }
    if material_paths.contains(&hint) {
        return Some(hint);
    }
    if let Some((dir, _)) = source.rsplit_once('/') {
        let joined = normalize_literal_path(&format!("{dir}/{hint}"));
        if material_paths.contains(&joined) {
            return Some(joined);
        }
    }
    let suffix = format!("/{hint}");
    let mut matches = material_paths.iter().filter(|p| p.ends_with(&suffix));
    let first = matches.next()?;
    matches.next().is_none().then(|| first.clone())
}

/// Rewrite `loads <literal>[, <literal>]` contexts of code sites to the scanned files
/// they load.
pub(super) fn link_loaded_files(findings: &mut [Finding], material_paths: &[String]) {
    for finding in findings.iter_mut() {
        let Some(literals) = finding
            .location
            .snippet
            .as_deref()
            .and_then(|s| s.strip_prefix(LOADS_PREFIX))
        else {
            continue;
        };
        let files: Vec<String> = literals
            .split(LOADS_SEPARATOR)
            .map(|literal| {
                resolve_loaded_file(literal, &finding.location.path, material_paths)
                    .unwrap_or_else(|| literal.to_string())
            })
            .collect();
        finding.location.snippet = Some(format!("{LOADS_PREFIX}{}", files.join(LOADS_SEPARATOR)));
    }
}

/// The files a code site loads, from its `loads <path>[, <path>]` context.
pub(crate) fn loaded_files(finding: &Finding) -> Vec<String> {
    finding
        .location
        .snippet
        .as_deref()
        .and_then(|s| s.strip_prefix(LOADS_PREFIX))
        .map(|paths| paths.split(LOADS_SEPARATOR).map(str::to_string).collect())
        .unwrap_or_default()
}
