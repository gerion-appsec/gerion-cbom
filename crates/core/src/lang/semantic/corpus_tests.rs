// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Corpus tests: checks over many real files, by default the Hyperion checkout in
//! `~/.cache/gerion-cbom`, so they are `#[ignore]`d and run with
//! `cargo test --release -p gerion-cbom-core --lib -- --ignored`.

use super::python_frontend::PythonAnalysis;
use super::tests::Silent;
use super::walk::analyse;
use crate::lang::engine::parse_with;
use crate::lang::jvm::JavaAnalysis;
use std::path::{Path, PathBuf};

/// The Hyperion checkout, or the directories in `GERION_CORPUS_ROOTS` (`:`-separated).
fn roots() -> Vec<PathBuf> {
    if let Ok(roots) = std::env::var("GERION_CORPUS_ROOTS") {
        return roots.split(':').map(PathBuf::from).collect();
    }
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
    vec![home.join(".cache/gerion-cbom/hyperion")]
}

/// Every file with extension `ext` under `dir`, sorted.
fn files_with(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() && !path.is_symlink() {
            files_with(&path, ext, out);
        } else if path.extension().is_some_and(|e| e == ext) {
            out.push(path);
        }
    }
}

/// A grammar with an empty role table makes both frontends emit nothing, without a panic, on
/// every file of the corpus roots.
#[test]
#[ignore = "needs the Hyperion checkout in ~/.cache/gerion-cbom; run with --ignored"]
fn silent_grammar_emits_nothing_on_the_corpus() {
    let (mut java, mut python) = (Vec::new(), Vec::new());
    for root in roots() {
        files_with(&root, "java", &mut java);
        files_with(&root, "py", &mut python);
    }
    assert!(!java.is_empty(), "no Java file under {:?}", roots());
    assert!(!python.is_empty(), "no Python file under {:?}", roots());
    let mut noisy = Vec::new();
    for path in &java {
        let Ok(code) = std::fs::read_to_string(path) else {
            continue;
        };
        let Ok(tree) = parse_with(tree_sitter_java::LANGUAGE, &code, "Java") else {
            continue;
        };
        let name = path.to_string_lossy();
        let mut findings = Vec::new();
        analyse(
            Silent(JavaAnalysis::new(&code, &name)),
            tree.root_node(),
            &mut findings,
        );
        if !findings.is_empty() {
            noisy.push(path.display().to_string());
        }
    }
    for path in &python {
        let Ok(code) = std::fs::read_to_string(path) else {
            continue;
        };
        let Ok(tree) = parse_with(tree_sitter_python::LANGUAGE, &code, "Python") else {
            continue;
        };
        let name = path.to_string_lossy();
        let mut findings = Vec::new();
        analyse(
            Silent(PythonAnalysis::new(&code, &name)),
            tree.root_node(),
            &mut findings,
        );
        if !findings.is_empty() {
            noisy.push(path.display().to_string());
        }
    }
    eprintln!(
        "silent grammar: {} Java and {} Python files walked",
        java.len(),
        python.len()
    );
    assert!(noisy.is_empty(), "findings in:\n{}", noisy.join("\n"));
}
