// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Java value tracking reaches what it evaluates. Debug builds, which these tests run in,
//! assert in `ValueIndex::eval` that every parameter, method and field it reads was found
//! reachable; the cases below also check the resolved values.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use anyhow::Result;
use gerion_cbom_core::collect_findings_with;

const LOCAL_CLASS: &str = "\
package p;

import javax.crypto.Cipher;

class X {
    X(String alg) throws Exception {
        class L {
            final String f = alg;
            void go() throws Exception {
                Cipher.getInstance(f);
            }
        }
        new L().go();
    }

    static void run() throws Exception {
        new X(\"AES\");
    }
}
";

const UNRELATED: &str = "\
package p;

import javax.crypto.Cipher;

class Y {
    private final String a;

    Y(String a) {
        this.a = a;
    }

    void go() throws Exception {
        Cipher.getInstance(a);
    }

    static void r() throws Exception {
        new Y(\"DES\").go();
    }
}
";

/// A field from a constructor parameter, supplied through three calls and through `this(…)`,
/// a constant return, and a call on an unknown receiver.
const CHAIN: &str = "\
package q;

import java.security.MessageDigest;
import javax.crypto.Cipher;

class Holder {
    private final String alg;
    Holder(String a) { this.alg = a; }
    Holder(int n, String other) { this(other); }
    Cipher make() throws Exception { return Cipher.getInstance(alg); }
}

class Chain {
    static Holder wrap(String a) { return new Holder(a); }
    static Holder outer(String b) { return wrap(b); }
    static String digest() { return \"SHA-256\"; }
    static MessageDigest md() throws Exception { return MessageDigest.getInstance(digest()); }
    static MessageDigest hash(String h) throws Exception { return MessageDigest.getInstance(h); }
    static Chain any() { return new Chain(); }
    void run() throws Exception {
        outer(\"AES\").make();
        new Holder(1, \"DES\");
        md();
        hash(\"SHA-512\");
        any().hash(\"MD5\");
    }
}
";

/// The asset names at each (file, line) of a scan of `files`.
fn names_by_line(case: &str, files: &[(&str, &str)]) -> Result<BTreeSet<(String, usize, String)>> {
    let root: PathBuf =
        std::env::temp_dir().join(format!("gerion-cbom-n2-{}-{case}", std::process::id()));
    for (name, code) in files {
        let path = root.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, code)?;
    }
    let (findings, _) = collect_findings_with(&root.to_string_lossy(), false);
    fs::remove_dir_all(&root)?;
    Ok(findings
        .into_iter()
        .map(|f| (f.location.path, f.location.line, f.name))
        .collect())
}

fn at(found: &BTreeSet<(String, usize, String)>, path: &str, line: usize) -> BTreeSet<String> {
    found
        .iter()
        .filter(|(p, l, _)| p == path && *l == line)
        .map(|(_, _, n)| n.clone())
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_string()).collect()
}

#[test]
fn field_initialiser_reaches_the_enclosing_constructor() -> Result<()> {
    let alone = names_by_line("alone", &[("p/X.java", LOCAL_CLASS)])?;
    assert_eq!(at(&alone, "p/X.java", 10), set(&["AES"]));
    let both = names_by_line(
        "both",
        &[("p/X.java", LOCAL_CLASS), ("p/Y.java", UNRELATED)],
    )?;
    assert_eq!(at(&both, "p/X.java", 10), set(&["AES"]));
    assert_eq!(at(&both, "p/Y.java", 13), set(&["DES"]));
    Ok(())
}

#[test]
fn chains_resolve_within_what_is_reached() -> Result<()> {
    let found = names_by_line("chain", &[("q/Chain.java", CHAIN)])?;
    assert_eq!(at(&found, "q/Chain.java", 10), set(&["AES", "DES"]));
    assert_eq!(at(&found, "q/Chain.java", 17), set(&["SHA-256"]));
    // `any().hash(…)` has an unknown receiver type: the unresolved asset stays.
    assert_eq!(at(&found, "q/Chain.java", 18), set(&["unresolved-hash"]));
    assert_eq!(at(&found, "q/Chain.java", 24), set(&["SHA-512"]));
    Ok(())
}

/// A final field assigned a constructor parameter in each of two non-delegating
/// constructors, alongside an undeclared constructor call of the same arity.
const TWO_CTORS: &str = "\
package r;

import java.security.MessageDigest;
import java.util.ArrayList;

class Two {
    private final String alg;
    Two(String a) { this.alg = a; }
    Two(int n, String b) { this.alg = b; }
    MessageDigest md() throws Exception { return MessageDigest.getInstance(alg); }
}

class Use {
    void run(int n) throws Exception {
        new ArrayList<>(n);
        new Two(\"SHA-256\").md();
        new Two(1, \"SHA-512\").md();
    }
}
";

#[test]
fn multiple_non_delegating_constructors_resolve_with_undeclared_new() -> Result<()> {
    let found = names_by_line("two-ctors", &[("r/Two.java", TWO_CTORS)])?;
    assert_eq!(at(&found, "r/Two.java", 10), set(&["SHA-256", "SHA-512"]));
    assert_eq!(at(&found, "r/Two.java", 16), set(&["SHA-256"]));
    assert_eq!(at(&found, "r/Two.java", 17), set(&["SHA-512"]));
    Ok(())
}

/// Kotlin primary-constructor parameters (`val`, property initialiser, `init {}`, superclass
/// delegation) reach their callers within the reachability invariant.
const KOTLIN_PRIMARY: &str = "\
package k

import java.security.MessageDigest
import javax.crypto.Cipher

private open class Base(private val alg: String) {
    fun c(): Cipher = Cipher.getInstance(alg)
}

private class Child(a: String) : Base(a)

private class Holder(alg: String) {
    private val copy = alg
    private val late: String
    init { late = alg }
    fun md(): MessageDigest = MessageDigest.getInstance(copy)
    fun md2(): MessageDigest = MessageDigest.getInstance(late)
}

fun run() {
    Child(\"AES/GCM/NoPadding\").c()
    Holder(\"SHA-256\").md()
}
";

#[test]
fn kotlin_primary_constructor_parameters_reach_callers() -> Result<()> {
    let found = names_by_line("kotlin-primary", &[("k/Primary.kt", KOTLIN_PRIMARY)])?;
    assert_eq!(at(&found, "k/Primary.kt", 7), set(&["AES-GCM"]));
    assert_eq!(at(&found, "k/Primary.kt", 16), set(&["SHA-256"]));
    assert_eq!(at(&found, "k/Primary.kt", 17), set(&["SHA-256"]));
    assert_eq!(at(&found, "k/Primary.kt", 21), set(&["AES-GCM"]));
    assert_eq!(at(&found, "k/Primary.kt", 22), set(&["SHA-256"]));
    Ok(())
}
