// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Language plugins. A language is one module plus one line in [`REGISTRY`].
//!
//! Each language implements [`LanguagePlugin`] with typed per-file facts. [`DynLanguage`] is
//! its object-safe face, implemented once for every plugin, which erases the facts into
//! [`ErasedFacts`] so that the pipeline can hold every language in one list. The pipeline makes
//! one dynamic call per file (`scan_file`) and a few per scan (`resolve_project`, `finish`);
//! everything inside a file is static code of the plugin.
//!
//! Position: the pipeline (`crate::pipeline`) dispatches source files by extension through
//! [`language_in`] over the registry it is given ([`REGISTRY`] in production), collects each file's [`FileScan`], runs the project passes in
//! registry order and, after material, configuration and manifests are read, the `finish`
//! hooks in registry order. The public `Scanner` trait (`crate::scanner`) is an adapter
//! over the same registry.

pub(crate) mod engine;
pub(crate) mod java;
pub(crate) mod jvm;
pub(crate) mod kotlin;
pub(crate) mod python;
mod semantic;
#[cfg(test)]
mod toy;

use std::any::Any;
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::ecosystem::EcosystemId;
use crate::finding::{Finding, KeepSites};

/// Contract one language implements. Typed for its author; erased by [`DynLanguage`].
///
/// A plugin is a unit struct listed in [`REGISTRY`]. Only `scan_file` is required; the
/// project hooks default to no-ops, which is what a language without cross-file analysis
/// needs.
pub(crate) trait LanguagePlugin: Sync + 'static {
    /// Per-file facts the project pass needs (constants, methods, pending sites).
    type Facts: Send + 'static;

    /// Name matched case-insensitively by `scan_code_str(code, language)`, such as `"Java"`.
    const NAME: &'static str;
    /// Final file extensions this language scans, without the dot (`&["java"]`).
    const EXTENSIONS: &'static [&'static str];
    /// Package ecosystem of this language's imports. Languages of one ecosystem share
    /// self-import suppression: a package one of them declares hides library imports of it
    /// in all of them, and in no other ecosystem.
    const ECOSYSTEM: EcosystemId;
    /// The project pass this language's facts join, by the [`Self::NAME`] of the language that
    /// resolves it. By default its own: the language resolves its facts alone. A language
    /// whose facts have the type of another's and name the same declarations (Kotlin's
    /// `JavaContext`s, resolved with Java's) names that language; the pipeline then hands the
    /// facts of both, in input order, to the first language of the registry in the group.
    const PROJECT: &'static str = Self::NAME;

    /// Parses one file once and runs the queries, the semantic pass and the per-file
    /// filters. `path` is relative to the scan root and is copied into every finding.
    ///
    /// # Errors
    ///
    /// Returns an error when the grammar cannot be loaded or the parser returns no tree.
    /// A tree with syntax errors is not an error: it sets `syntax_errors`.
    fn scan_file(&self, path: &str, code: &str) -> Result<FileOutput<Self::Facts>>;

    /// Resolves the facts of every file of this language's project group (see
    /// [`Self::PROJECT`]) that parsed without errors, in sorted path order, against all
    /// findings of the scan. A single-file scan calls it with the file's own facts. Returns the call sites whose
    /// unresolved asset must stay beside a resolved one.
    fn resolve_project(
        &self,
        _facts: Vec<Self::Facts>,
        _env: &ProjectEnv<'_>,
        _findings: &mut Vec<Finding>,
    ) -> KeepSites {
        KeepSites::default()
    }

    /// Runs after material, configuration and manifests are read, on every finding of the
    /// scan. Not called for single-file scans.
    fn finish(&self, _findings: &mut Vec<Finding>, _env: &ProjectEnv<'_>) {}

    /// The package one file's facts declare (`package org.acme;`), if any. The pipeline
    /// drops library findings of this language's [`Self::ECOSYSTEM`] whose import is that
    /// package or a sub-package, before the project passes run.
    fn declared_package<'f>(&self, _facts: &'f Self::Facts) -> Option<&'f str> {
        None
    }

    /// Whether `stem`, a file name without its final extension (one of
    /// [`Self::EXTENSIONS`]), names a test source (`*Test` for Java, `test_*` for
    /// Python). Test folders are shared and checked by the caller.
    fn is_test_file_name(&self, _stem: &str) -> bool {
        false
    }
}

/// What a plugin's `scan_file` returns, with its typed facts.
#[derive(Debug)]
pub(crate) struct FileOutput<F> {
    /// Findings of the file, in the order the plugin produced them.
    pub(crate) findings: Vec<Finding>,
    /// Facts for the project pass, if the language keeps any.
    pub(crate) facts: Option<F>,
    /// Whether the tree has syntax errors; the findings are then partial and the facts are
    /// not resolved.
    pub(crate) syntax_errors: bool,
}

/// The result of scanning one file: its findings and the erased facts project resolution
/// needs.
///
/// Public through `scanner::FileScan` for compatibility; the field names are those of the
/// previous layout.
#[derive(Debug)]
pub struct FileScan {
    /// The file's project facts, erased.
    pub context: Option<ErasedFacts>,
    /// Findings of the file, in the order the plugin produced them.
    pub findings: Vec<Finding>,
    /// Whether the tree has syntax errors (partial findings, facts not resolved).
    pub syntax_errors: bool,
}

/// Facts of one file with their type erased, tagged with the name of the language that
/// produced them. Opaque outside the `lang` module.
pub struct ErasedFacts {
    language: &'static str,
    facts: Box<dyn Any + Send>,
}

impl ErasedFacts {
    /// [`LanguagePlugin::NAME`] of the language that produced the facts.
    pub(crate) fn language(&self) -> &'static str {
        self.language
    }
}

impl fmt::Debug for ErasedFacts {
    // The facts are erased and have no `Debug`; show the language that owns them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErasedFacts")
            .field("language", &self.language)
            .finish_non_exhaustive()
    }
}

/// What the project passes may read about the scanned tree. Built once by the pipeline.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ProjectEnv<'a> {
    /// The scan root; `None` for a single-file scan (`scan_code_str`), which has no tree.
    pub(crate) root: Option<&'a Path>,
    /// Every walked file, relative to the root with `/` separators, sorted.
    pub(crate) files: &'a [String],
    /// Build files (Maven, Gradle) as (path on disk, relative path), sorted by relative path,
    /// read on demand.
    pub(crate) build_files: &'a [(PathBuf, String)],
}

impl ProjectEnv<'_> {
    /// The environment of a single-file scan: no root and no other files.
    pub(crate) const DETACHED: ProjectEnv<'static> = ProjectEnv {
        root: None,
        files: &[],
        build_files: &[],
    };
}

/// Object-safe face of a [`LanguagePlugin`], implemented for every plugin (Adapter).
///
/// The methods forward to the plugin; `scan_file` erases the facts and `resolve_project`
/// restores their type.
pub(crate) trait DynLanguage: Sync {
    /// [`LanguagePlugin::NAME`].
    fn name(&self) -> &'static str;
    /// [`LanguagePlugin::EXTENSIONS`].
    fn extensions(&self) -> &'static [&'static str];
    /// [`LanguagePlugin::ECOSYSTEM`].
    fn ecosystem(&self) -> EcosystemId;
    /// [`LanguagePlugin::PROJECT`].
    fn project(&self) -> &'static str;
    /// [`LanguagePlugin::scan_file`], with the facts erased.
    ///
    /// # Errors
    ///
    /// Returns the plugin's error.
    fn scan_file(&self, path: &str, code: &str) -> Result<FileScan>;
    /// [`LanguagePlugin::resolve_project`] over facts of this language's project group.
    ///
    /// # Panics
    ///
    /// Panics when a fact does not have this language's facts type. The callers route facts
    /// by their language tag and project group, so this is a programmer error.
    fn resolve_project(
        &self,
        facts: Vec<ErasedFacts>,
        env: &ProjectEnv<'_>,
        findings: &mut Vec<Finding>,
    ) -> KeepSites;
    /// [`LanguagePlugin::finish`].
    fn finish(&self, findings: &mut Vec<Finding>, env: &ProjectEnv<'_>);
    /// [`LanguagePlugin::declared_package`] of facts this language produced.
    ///
    /// # Panics
    ///
    /// Panics when the facts were produced by another language, as `resolve_project`.
    fn declared_package<'f>(&self, facts: &'f ErasedFacts) -> Option<&'f str>;
    /// [`LanguagePlugin::is_test_file_name`].
    fn is_test_file_name(&self, stem: &str) -> bool;
}

impl<L: LanguagePlugin> DynLanguage for L {
    fn name(&self) -> &'static str {
        L::NAME
    }

    fn extensions(&self) -> &'static [&'static str] {
        L::EXTENSIONS
    }

    fn ecosystem(&self) -> EcosystemId {
        L::ECOSYSTEM
    }

    fn project(&self) -> &'static str {
        L::PROJECT
    }

    fn scan_file(&self, path: &str, code: &str) -> Result<FileScan> {
        let out = LanguagePlugin::scan_file(self, path, code)?;
        Ok(FileScan {
            context: out.facts.map(|facts| ErasedFacts {
                language: L::NAME,
                facts: Box::new(facts),
            }),
            findings: out.findings,
            syntax_errors: out.syntax_errors,
        })
    }

    fn resolve_project(
        &self,
        facts: Vec<ErasedFacts>,
        env: &ProjectEnv<'_>,
        findings: &mut Vec<Finding>,
    ) -> KeepSites {
        let typed = facts
            .into_iter()
            .map(|erased| {
                *erased
                    .facts
                    .downcast::<L::Facts>()
                    .expect("facts are routed to the language that produced them")
            })
            .collect();
        LanguagePlugin::resolve_project(self, typed, env, findings)
    }

    fn finish(&self, findings: &mut Vec<Finding>, env: &ProjectEnv<'_>) {
        LanguagePlugin::finish(self, findings, env);
    }

    fn declared_package<'f>(&self, facts: &'f ErasedFacts) -> Option<&'f str> {
        let typed = facts
            .facts
            .downcast_ref::<L::Facts>()
            .expect("facts are routed to the language that produced them");
        LanguagePlugin::declared_package(self, typed)
    }

    fn is_test_file_name(&self, stem: &str) -> bool {
        LanguagePlugin::is_test_file_name(self, stem)
    }
}

/// Every language, in project-resolution order: Java, then Kotlin (the other JVM language),
/// then Python (Java before Python, as before the plugin split). Names and extensions are
/// unique.
pub(crate) static REGISTRY: &[&dyn DynLanguage] = &[&java::Java, &kotlin::Kotlin, &python::Python];

/// The language that scans files with the final extension `ext` (without the dot).
pub(crate) fn language_for_extension(ext: &str) -> Option<&'static dyn DynLanguage> {
    extension_in(REGISTRY, ext)
}

/// The first language of `registry` that scans files with the final extension `ext`.
fn extension_in<'r>(registry: &[&'r dyn DynLanguage], ext: &str) -> Option<&'r dyn DynLanguage> {
    registry
        .iter()
        .copied()
        .find(|language| language.extensions().contains(&ext))
}

/// The language that scans `path`, by its final extension (case-sensitive).
pub(crate) fn language_for_path(path: &Path) -> Option<&'static dyn DynLanguage> {
    language_in(REGISTRY, path)
}

/// The language of `registry` that scans `path`, by its final extension (case-sensitive,
/// D4); the first one wins. [`language_for_path`] is this over [`REGISTRY`].
pub(crate) fn language_in<'r>(
    registry: &[&'r dyn DynLanguage],
    path: &Path,
) -> Option<&'r dyn DynLanguage> {
    extension_in(registry, path.extension()?.to_str()?)
}

/// The language whose [`LanguagePlugin::NAME`] equals `name`, ignoring ASCII case.
pub(crate) fn language_for_name(name: &str) -> Option<&'static dyn DynLanguage> {
    REGISTRY
        .iter()
        .copied()
        .find(|language| language.name().eq_ignore_ascii_case(name))
}

/// Shared rule of the import filters: `path` is `package` or one of its sub-packages
/// (`a.b` for `a`, not `ab`).
pub(crate) fn is_same_or_sub_package(path: &str, package: &str) -> bool {
    path == package
        || path
            .strip_prefix(package)
            .is_some_and(|rest| rest.starts_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_names_and_extensions_are_unique() {
        let names: HashSet<String> = REGISTRY
            .iter()
            .map(|language| language.name().to_ascii_lowercase())
            .collect();
        assert_eq!(names.len(), REGISTRY.len());
        let extensions: Vec<&str> = REGISTRY
            .iter()
            .flat_map(|language| language.extensions().iter().copied())
            .collect();
        let unique: HashSet<&str> = extensions.iter().copied().collect();
        assert_eq!(unique.len(), extensions.len());
    }

    #[test]
    fn registry_order_is_java_kotlin_then_python() {
        let names: Vec<&str> = REGISTRY.iter().map(|language| language.name()).collect();
        assert_eq!(names, ["Java", "Kotlin", "Python"]);
    }

    #[test]
    fn languages_are_found_by_extension_and_name() {
        assert_eq!(
            language_for_path(Path::new("src/A.java")).map(DynLanguage::name),
            Some("Java")
        );
        assert_eq!(
            language_for_path(Path::new("pkg/a.py")).map(DynLanguage::name),
            Some("Python")
        );
        assert!(language_for_path(Path::new("A.JAVA")).is_none());
        assert!(language_for_path(Path::new("a.pyi")).is_none());
        assert!(language_for_path(Path::new("Makefile")).is_none());
        assert_eq!(
            language_for_name("jAvA").map(DynLanguage::name),
            Some("Java")
        );
        assert_eq!(
            language_for_path(Path::new("src/A.kt")).map(DynLanguage::name),
            Some("Kotlin")
        );
        assert!(language_for_path(Path::new("build.gradle.kts")).is_none());
        assert_eq!(
            language_for_name("kotlin").map(DynLanguage::name),
            Some("Kotlin")
        );
        assert!(language_for_name("Scala").is_none());
    }

    #[test]
    fn imports_match_the_rules_of_their_language_ecosystem_only() {
        let purls = |language: &str, path: &str, code: &str| -> Vec<String> {
            language_for_name(language)
                .unwrap()
                .scan_file(path, code)
                .unwrap()
                .findings
                .into_iter()
                .filter_map(|f| f.purl)
                .collect()
        };
        // `tink` and `nacl` are PyPI rules; Java imports of them name no library.
        assert_eq!(
            purls(
                "Java",
                "A.java",
                "import tink.Aead;\nimport nacl.Box;\nimport com.nimbusds.jose.JWSAlgorithm;\nclass A {}\n"
            ),
            ["pkg:maven/com.nimbusds/nimbus-jose-jwt"]
        );
        // A Maven package path imported from Python names no library.
        assert_eq!(
            purls("Python", "a.py", "import com.nimbusds.jose\nimport tink\n"),
            ["pkg:pypi/tink"]
        );
    }

    #[test]
    fn every_plugin_compiles_its_queries_and_scans_an_empty_file() {
        for language in REGISTRY {
            let scan = language.scan_file("empty", "").expect("empty file scans");
            assert!(scan.findings.is_empty());
            assert!(!scan.syntax_errors);
            let facts = scan.context.expect("facts for the project pass");
            assert_eq!(facts.language(), language.name());
        }
    }

    #[test]
    fn test_file_names_follow_each_language() {
        let java = language_for_extension("java").unwrap();
        let python = language_for_extension("py").unwrap();
        let kotlin = language_for_extension("kt").unwrap();
        for stem in ["TokenTest", "TokenTests", "TokenIT"] {
            assert!(java.is_test_file_name(stem), "{stem}");
            assert!(kotlin.is_test_file_name(stem), "{stem}");
            assert!(!python.is_test_file_name(stem), "{stem}");
        }
        assert!(kotlin.is_test_file_name("TokenSpec"), "Kotest");
        assert!(!java.is_test_file_name("TokenSpec"));
        assert!(!kotlin.is_test_file_name("Inspect"));
        for stem in ["test_tokens", "tokens_test", "conftest"] {
            assert!(python.is_test_file_name(stem), "{stem}");
            assert!(!java.is_test_file_name(stem), "{stem}");
            assert!(!kotlin.is_test_file_name(stem), "{stem}");
        }
        assert!(!java.is_test_file_name("Contest"));
        assert!(!python.is_test_file_name("attestation"));
    }

    #[test]
    fn sub_packages_are_dot_separated() {
        assert!(is_same_or_sub_package("org.acme", "org.acme"));
        assert!(is_same_or_sub_package("org.acme.crypto.Keys", "org.acme"));
        assert!(!is_same_or_sub_package("org.acmecorp", "org.acme"));
        assert!(!is_same_or_sub_package("org", "org.acme"));
    }
}
