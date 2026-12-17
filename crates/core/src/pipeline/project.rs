// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Project passes in registry order: self-import suppression by ecosystem, grouping of file
//! facts by project group (Java and Kotlin share one), resolution and the `finish` hooks.
//!
//! Position: `resolve_projects` runs after the parallel source scan, before material,
//! configuration and manifests are read; `finish_projects` runs after those, at the end of
//! `collect_findings_with`. Both follow the order of the registry they are given (the
//! pipeline passes `lang::REGISTRY`: Java, Kotlin, then Python).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::ecosystem::EcosystemId;
use crate::finding::{Finding, FindingKind, KeepSites, drop_superseded_unresolved};
use crate::lang::{DynLanguage, ErasedFacts, ProjectEnv, is_same_or_sub_package, language_in};

/// Drops self-imports of declared packages, runs every project pass in `registry` order over
/// the facts of its group, then drops unresolved assets that a pass superseded, keeping the
/// sites the passes returned.
///
/// A project group is resolved by the first language of `registry` whose
/// [`DynLanguage::project`] names it (Java for Java and Kotlin), over the facts of every
/// language of the group in input order; the other languages of the group run no pass. Every
/// group runs, also without facts.
///
/// # Panics
///
/// Panics when a fact names a language that is not in `registry`, or a group that no language
/// of `registry` resolves (a programmer error).
pub(crate) fn resolve_projects(
    registry: &[&dyn DynLanguage],
    facts: Vec<ErasedFacts>,
    env: &ProjectEnv<'_>,
    findings: &mut Vec<Finding>,
) {
    let declared = declared_packages(registry, &facts);
    suppress_self_imports(registry, &declared, findings);
    let leader = |index: usize| {
        registry
            .iter()
            .position(|language| language.name() == registry[index].project())
            .expect("a project group names a registered language")
    };
    let mut grouped: Vec<Vec<ErasedFacts>> = registry.iter().map(|_| Vec::new()).collect();
    for fact in facts {
        let index = registry
            .iter()
            .position(|language| language.name() == fact.language())
            .expect("facts come from a registered language");
        grouped[leader(index)].push(fact);
    }
    let mut keep = KeepSites::default();
    for (index, (language, group)) in registry.iter().zip(grouped).enumerate() {
        if leader(index) == index {
            keep.extend(language.resolve_project(group, env, findings));
        }
    }
    drop_superseded_unresolved(findings, &keep);
}

/// Packages the files of each ecosystem declare, read by the language that produced each fact.
fn declared_packages(
    registry: &[&dyn DynLanguage],
    facts: &[ErasedFacts],
) -> BTreeMap<EcosystemId, BTreeSet<String>> {
    let mut declared: BTreeMap<EcosystemId, BTreeSet<String>> = BTreeMap::new();
    for fact in facts {
        let language = registry
            .iter()
            .find(|language| language.name() == fact.language())
            .expect("facts come from a registered language");
        if let Some(package) = language.declared_package(fact) {
            declared
                .entry(language.ecosystem())
                .or_default()
                .insert(package.to_string());
        }
    }
    declared
}

/// Drops library findings whose import is a package, or a sub-package of one, that the
/// project declares in the same ecosystem as the finding's file: a Java
/// `import org.acme.Keys` when a Java file declares `package org.acme;`, but never a Python
/// import. A finding whose path no language of `registry` scans is kept.
fn suppress_self_imports(
    registry: &[&dyn DynLanguage],
    declared: &BTreeMap<EcosystemId, BTreeSet<String>>,
    findings: &mut Vec<Finding>,
) {
    if declared.is_empty() {
        return;
    }
    findings.retain(|f| {
        if f.kind != FindingKind::Library {
            return true;
        }
        let Some(import_path) = f.location.snippet.as_deref() else {
            return true;
        };
        let Some(packages) = language_in(registry, Path::new(&f.location.path))
            .and_then(|language| declared.get(&language.ecosystem()))
        else {
            return true;
        };
        !packages
            .iter()
            .any(|package| is_same_or_sub_package(import_path, package))
    });
}

/// Runs every language's `finish` hook in `registry` order.
pub(crate) fn finish_projects(
    registry: &[&dyn DynLanguage],
    findings: &mut Vec<Finding>,
    env: &ProjectEnv<'_>,
) {
    for language in registry {
        language.finish(findings, env);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::FindingKind;
    use crate::lang::engine::asset_finding;
    use crate::lang::{FileOutput, LanguagePlugin};
    use crate::model::CryptoProperties;
    use anyhow::Result;

    /// A finding named `name` at `path:line`, used as a marker of what a hook saw.
    fn marker(name: &str, path: &str, line: usize) -> Finding {
        asset_finding(
            name.to_string(),
            String::new(),
            CryptoProperties::from_material("key"),
            name,
            path,
            line,
            0,
        )
    }

    /// Records its facts (the file text) in a marker named after the language; keeps the
    /// unresolved site of line 2.
    struct First;
    struct Second;

    impl LanguagePlugin for First {
        type Facts = String;
        const NAME: &'static str = "First";
        const EXTENSIONS: &'static [&'static str] = &["first"];
        const ECOSYSTEM: EcosystemId = EcosystemId::Toy;

        fn scan_file(&self, _path: &str, code: &str) -> Result<FileOutput<String>> {
            Ok(FileOutput {
                findings: Vec::new(),
                facts: Some(code.to_string()),
                syntax_errors: false,
            })
        }

        fn resolve_project(
            &self,
            facts: Vec<String>,
            _env: &ProjectEnv<'_>,
            findings: &mut Vec<Finding>,
        ) -> KeepSites {
            findings.push(marker(&format!("First:{}", facts.join(",")), "m", 0));
            KeepSites::from([("f".to_string(), 2, None)])
        }

        fn finish(&self, findings: &mut Vec<Finding>, _env: &ProjectEnv<'_>) {
            findings.push(marker("First:finish", "m", 0));
        }
    }

    impl LanguagePlugin for Second {
        type Facts = String;
        const NAME: &'static str = "Second";
        const EXTENSIONS: &'static [&'static str] = &["second"];
        const ECOSYSTEM: EcosystemId = EcosystemId::Toy;

        fn scan_file(&self, _path: &str, code: &str) -> Result<FileOutput<String>> {
            Ok(FileOutput {
                findings: Vec::new(),
                facts: Some(code.to_string()),
                syntax_errors: false,
            })
        }

        fn resolve_project(
            &self,
            facts: Vec<String>,
            _env: &ProjectEnv<'_>,
            findings: &mut Vec<Finding>,
        ) -> KeepSites {
            findings.push(marker(&format!("Second:{}", facts.join(",")), "m", 0));
            KeepSites::default()
        }

        fn finish(&self, findings: &mut Vec<Finding>, _env: &ProjectEnv<'_>) {
            findings.push(marker("Second:finish", "m", 0));
        }
    }

    fn names(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.name.as_str()).collect()
    }

    #[test]
    fn plugins_resolve_in_registry_order_with_their_own_facts() {
        let registry: [&dyn DynLanguage; 2] = [&First, &Second];
        let facts: Vec<ErasedFacts> = [(1, "b1"), (0, "a1"), (1, "b2"), (0, "a2")]
            .into_iter()
            .map(|(index, code)| {
                registry[index]
                    .scan_file("x", code)
                    .unwrap()
                    .context
                    .unwrap()
            })
            .collect();
        // Line 1 is resolved and not kept, line 2 is resolved and kept by `First`.
        let mut findings = vec![
            marker("AES", "f", 1),
            marker("unresolved-cipher", "f", 1),
            marker("RSA", "f", 2),
            marker("unresolved-signature", "f", 2),
        ];
        resolve_projects(&registry, facts, &ProjectEnv::DETACHED, &mut findings);
        assert_eq!(
            names(&findings),
            [
                "AES",
                "RSA",
                "unresolved-signature",
                "First:a1,a2",
                "Second:b1,b2"
            ]
        );
        assert!(findings.iter().all(|f| f.kind == FindingKind::Asset));

        // Reversing the registry reverses the passes.
        let reversed: [&dyn DynLanguage; 2] = [&Second, &First];
        let mut findings = Vec::new();
        resolve_projects(&reversed, Vec::new(), &ProjectEnv::DETACHED, &mut findings);
        assert_eq!(names(&findings), ["Second:", "First:"]);
    }

    #[test]
    fn languages_of_one_project_group_resolve_together_in_input_order() {
        // `Joining` hands its facts to `First`'s pass and runs none of its own.
        struct Joining;
        impl LanguagePlugin for Joining {
            type Facts = String;
            const NAME: &'static str = "Joining";
            const EXTENSIONS: &'static [&'static str] = &["joining"];
            const ECOSYSTEM: EcosystemId = EcosystemId::Toy;
            const PROJECT: &'static str = "First";

            fn scan_file(&self, _path: &str, code: &str) -> Result<FileOutput<String>> {
                Ok(FileOutput {
                    findings: Vec::new(),
                    facts: Some(code.to_string()),
                    syntax_errors: false,
                })
            }

            fn resolve_project(
                &self,
                _facts: Vec<String>,
                _env: &ProjectEnv<'_>,
                findings: &mut Vec<Finding>,
            ) -> KeepSites {
                findings.push(marker("Joining", "m", 0));
                KeepSites::default()
            }
        }
        let registry: [&dyn DynLanguage; 3] = [&Joining, &Second, &First];
        let facts: Vec<ErasedFacts> = [(2, "f1"), (0, "j1"), (1, "s1"), (2, "f2"), (0, "j2")]
            .into_iter()
            .map(|(index, code)| {
                registry[index]
                    .scan_file("x", code)
                    .unwrap()
                    .context
                    .unwrap()
            })
            .collect();
        let mut findings = Vec::new();
        resolve_projects(&registry, facts, &ProjectEnv::DETACHED, &mut findings);
        // The group runs at its resolver's place in the registry, after `Second`.
        assert_eq!(names(&findings), ["Second:s1", "First:f1,j1,f2,j2"]);
        assert_eq!(Joining.project(), "First");
        assert_eq!(First.project(), "First");
    }

    #[test]
    fn kotlin_facts_join_the_java_project_pass() {
        let names: Vec<(&str, &str)> = crate::lang::REGISTRY
            .iter()
            .map(|language| (language.name(), language.project()))
            .collect();
        assert_eq!(
            names,
            [("Java", "Java"), ("Kotlin", "Java"), ("Python", "Python")]
        );
    }

    /// A library finding of `import_path` in `path`.
    fn library(import_path: &str, path: &str) -> Finding {
        let mut finding = marker(import_path, path, 1);
        finding.kind = FindingKind::Library;
        finding.properties = None;
        finding.location.snippet = Some(import_path.to_string());
        finding
    }

    #[test]
    fn declared_packages_hide_imports_of_their_ecosystem_only() {
        let java = crate::lang::language_for_name("Java").unwrap();
        let facts = vec![
            java.scan_file("Own.java", "package jose;\nclass Own {}\n")
                .unwrap()
                .context
                .unwrap(),
        ];
        let mut findings = vec![
            library("jose", "Use.java"),
            library("jose.Own", "Use.java"),
            library("josex.Other", "Use.java"),
            library("jose", "tokens.py"),
            library("jose", "notes.txt"),
            library("jose", "Use.toyj"),
        ];
        resolve_projects(
            crate::lang::REGISTRY,
            facts,
            &ProjectEnv::DETACHED,
            &mut findings,
        );
        let left: Vec<(&str, &str)> = findings
            .iter()
            .map(|f| (f.name.as_str(), f.location.path.as_str()))
            .collect();
        assert_eq!(
            left,
            [
                ("josex.Other", "Use.java"),
                ("jose", "tokens.py"),
                ("jose", "notes.txt"),
                ("jose", "Use.toyj"),
            ]
        );
    }

    #[test]
    fn languages_of_one_ecosystem_share_declared_packages() {
        // `Second` shares `Declaring`'s ecosystem but declares nothing; `Declaring` declares its text.
        struct Declaring;
        impl LanguagePlugin for Declaring {
            type Facts = String;
            const NAME: &'static str = "Declaring";
            const EXTENSIONS: &'static [&'static str] = &["declaring"];
            const ECOSYSTEM: EcosystemId = EcosystemId::Toy;

            fn scan_file(&self, _path: &str, code: &str) -> Result<FileOutput<String>> {
                Ok(FileOutput {
                    findings: Vec::new(),
                    facts: Some(code.to_string()),
                    syntax_errors: false,
                })
            }

            fn declared_package<'f>(&self, facts: &'f String) -> Option<&'f str> {
                Some(facts)
            }
        }
        let registry: [&dyn DynLanguage; 2] = [&Declaring, &Second];
        let facts = vec![
            registry[0]
                .scan_file("a", "org.acme")
                .unwrap()
                .context
                .unwrap(),
        ];
        let mut findings = vec![
            library("org.acme.Keys", "B.second"),
            library("org.acme.Keys", "B.java"),
        ];
        resolve_projects(&registry, facts, &ProjectEnv::DETACHED, &mut findings);
        let paths: Vec<&str> = findings.iter().map(|f| f.location.path.as_str()).collect();
        assert_eq!(paths, ["B.java", "m"]);
    }

    #[test]
    fn finish_hooks_run_in_registry_order() {
        let mut findings = Vec::new();
        finish_projects(&[&First, &Second], &mut findings, &ProjectEnv::DETACHED);
        finish_projects(&[&Second, &First], &mut findings, &ProjectEnv::DETACHED);
        assert_eq!(
            names(&findings),
            [
                "First:finish",
                "Second:finish",
                "Second:finish",
                "First:finish"
            ]
        );
    }
}
