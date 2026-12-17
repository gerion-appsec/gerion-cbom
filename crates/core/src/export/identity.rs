// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Identities of merged components and their `bom-ref`s.
//!
//! Occurrences that share an identity (`AlgoIdentity`, `MaterialIdentity`,
//! `ProtocolIdentity`, `CertIdentity`) merge into one component. `slugify`, `bounded_slug`
//! and `assign_unique_ref` build the reference strings: the slug of a value is bounded and
//! a clash gets a numeric suffix, so references are deterministic and unique. Position:
//! used by `graph` while it merges the resolved findings.

use std::collections::HashSet;

use super::naming::{block_cipher_name_slots, named_padding};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct AlgoIdentity {
    pub(super) name: String,
    pub(super) primitive: Option<String>,
    pub(super) mode: Option<String>,
    pub(super) padding: Option<String>,
    pub(super) parameter_set: Option<String>,
    pub(super) curve: Option<String>,
}

impl AlgoIdentity {
    /// Leave out of the identity what does not distinguish two algorithms, so that two spellings
    /// of one algorithm are one component: RSA has no block mode (`RSA/ECB/…` is a JCA spelling),
    /// an authenticated mode has no padding (`AES/GCM/NoPadding`), and `RSA-OAEP` names its own.
    pub(super) fn canonical(mut self) -> Self {
        if self.name.starts_with("RSA") || self.mode.as_deref() == Some("other") {
            self.mode = None;
        }
        if matches!(self.mode.as_deref(), Some("gcm" | "ccm"))
            && self.padding.as_deref() == Some("raw")
        {
            self.padding = None;
        }
        // An RSA name states its scheme (`RSA-OAEP`, `RSA-PKCS1-1.5`); a plain `RSA` is one
        // component, whatever padding its uses state.
        if self.name.starts_with("RSA") {
            self.padding = None;
        }
        // A block cipher's name carries every padding that tells two of its uses apart; any
        // other padding (unstated, or one the mode does not use) is one name and one component.
        if let Some(padding_slot) =
            crate::family::family(&self.name).and_then(block_cipher_name_slots)
            && !(padding_slot
                && named_padding(self.mode.as_deref(), self.padding.as_deref()).is_some())
        {
            self.padding = None;
        }
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct MaterialIdentity {
    pub(super) mat_type: String,
    pub(super) algo_ref: Option<String>,
    pub(super) size: Option<u32>,
    pub(super) format: Option<String>,
    /// `keystore` or `credential`, with the component name.
    pub(super) kind: Option<(String, String)>,
    /// Scanned files a credential loads.
    pub(super) files: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct ProtocolIdentity {
    pub(super) type_: String,
    pub(super) version: Option<String>,
    pub(super) name: String,
    pub(super) suites: Vec<String>,
    pub(super) cipher_string: Option<String>,
}

/// A certificate read from a file is identified by its issuer and serial number;
/// a certificate type used in code by its name only.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct CertIdentity {
    pub(super) name: String,
    pub(super) issuer: Option<String>,
    pub(super) serial: Option<String>,
}

/// The slug of a configured value for a `bom-ref`, at most 40 characters: a longer
/// value keeps 31 characters and a 64-bit FNV-1a hash, so a `bom-ref` never carries
/// an unbounded configuration string.
pub(super) fn bounded_slug(value: &str) -> String {
    const MAX: usize = 40;
    let slug = slugify(value);
    if slug.len() <= MAX {
        return slug;
    }
    let hash = value.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    let head: String = slug.chars().take(MAX - 9).collect();
    format!(
        "{}-{:08x}",
        head.trim_end_matches('-'),
        (hash & 0xffff_ffff) as u32
    )
}

pub(super) fn assign_unique_ref(base: String, used: &mut HashSet<String>) -> String {
    if used.insert(base.clone()) {
        return base;
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}-{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

pub(super) fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dash = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugify_formats_identifiers_cleanly() {
        assert_eq!(slugify("SHA-256"), "sha-256");
        assert_eq!(slugify("SHA256"), "sha256");
        assert_eq!(slugify("GOST R 34.12-2015"), "gost-r-34.12-2015");
        assert_eq!(slugify("1.3"), "1.3");
        assert_eq!(slugify("private-key"), "private-key");
    }
}
