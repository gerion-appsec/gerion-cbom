// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The public [`Scanner`] trait: an adapter over the language registry (`lang::REGISTRY`).
//!
//! The binding's `scan_code_str` reaches a language through [`get_scanner_for_language`].
//! Languages are implemented as crate-private plugins; [`JavaScanner`] and [`PythonScanner`]
//! stay as public names for compatibility. The finding types live in
//! [`crate::finding`] and are re-exported here for compatibility.

use std::fmt;
use std::path::Path;

use anyhow::Result;

pub use crate::finding::{
    Confidence, FileLocation, Finding, FindingKind, UNRESOLVED_PREFIX, drop_superseded_unresolved,
};
pub use crate::lang::FileScan;
use crate::lang::engine::scan_code;
use crate::lang::{DynLanguage, java::Java, language_for_name, language_for_path, python::Python};

/// One language, as seen by callers outside the crate.
pub trait Scanner: Send + Sync {
    /// Returns the simple name of the scanner (e.g., "Java", "Python")
    fn name(&self) -> &'static str;

    /// Main entry point: Parses the code and returns found Findings
    ///
    /// # Errors
    ///
    /// Returns an error when the language parser cannot be set up or the source cannot be
    /// parsed at all.
    fn scan_code(&self, file_path: &str, code: &str) -> Result<Vec<Finding>>;

    /// Scan a file and keep the per-file context needed by project resolution.
    ///
    /// # Errors
    ///
    /// Returns the error of [`Scanner::scan_code`].
    fn scan_file(&self, path: &str, code: &str) -> Result<FileScan> {
        Ok(FileScan {
            context: None,
            findings: self.scan_code(path, code)?,
            syntax_errors: false,
        })
    }
}

/// A registered language behind the [`Scanner`] trait.
struct Registered(&'static dyn DynLanguage);

impl fmt::Debug for Registered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Registered").field(&self.0.name()).finish()
    }
}

impl Scanner for Registered {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn scan_code(&self, file_path: &str, code: &str) -> Result<Vec<Finding>> {
        scan_code(self.0, file_path, code)
    }

    fn scan_file(&self, path: &str, code: &str) -> Result<FileScan> {
        self.0.scan_file(path, code)
    }
}

/// The Java language behind the [`Scanner`] trait.
#[derive(Debug, Clone, Copy, Default)]
pub struct JavaScanner;

impl Scanner for JavaScanner {
    fn name(&self) -> &'static str {
        Registered(&Java).name()
    }

    fn scan_code(&self, file_path: &str, code: &str) -> Result<Vec<Finding>> {
        Registered(&Java).scan_code(file_path, code)
    }

    fn scan_file(&self, path: &str, code: &str) -> Result<FileScan> {
        Registered(&Java).scan_file(path, code)
    }
}

/// The Python language behind the [`Scanner`] trait.
#[derive(Debug, Clone, Copy, Default)]
pub struct PythonScanner;

impl Scanner for PythonScanner {
    fn name(&self) -> &'static str {
        Registered(&Python).name()
    }

    fn scan_code(&self, file_path: &str, code: &str) -> Result<Vec<Finding>> {
        Registered(&Python).scan_code(file_path, code)
    }

    fn scan_file(&self, path: &str, code: &str) -> Result<FileScan> {
        Registered(&Python).scan_file(path, code)
    }
}

/// The scanner for `path`, chosen by its final extension (case-sensitive).
pub fn get_scanner_for_path(path: &Path) -> Option<Box<dyn Scanner>> {
    language_for_path(path).map(|language| Box::new(Registered(language)) as Box<dyn Scanner>)
}

/// The scanner whose name equals `language`, ignoring ASCII case (`"java"`, `"Python"`).
pub fn get_scanner_for_language(language: &str) -> Option<Box<dyn Scanner>> {
    language_for_name(language).map(|language| Box::new(Registered(language)) as Box<dyn Scanner>)
}
