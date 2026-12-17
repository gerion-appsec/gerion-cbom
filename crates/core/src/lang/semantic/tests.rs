// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Walk-level tests of the shared expression folding, literal sequences and integer literals,
//! and of a grammar that lists no kind (`silent_grammar_*`).
//!
//! Each folding case parses a snippet, runs the shared walk and reads the `Value` of the first
//! node of a kind. The expected values pin the behaviour of both languages, including the
//! overflow and mixed-type cases that fold to `Value::Unknown`.

use super::kotlin_frontend::KotlinAnalysis;
use super::python_frontend::PythonAnalysis;
use super::walk::{Frontend, Grammar, NoneGuard, Role, analyse, walk};
use super::{CoreAccess, Finding, SemanticCore, Value};
use crate::lang::engine::parse_with;
use crate::lang::jvm::JavaAnalysis;
use tree_sitter::Node;

fn first_of_kind<'t>(node: Node<'t>, kind: &str) -> Option<Node<'t>> {
    if node.kind() == kind {
        return Some(node);
    }
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .find_map(|child| first_of_kind(child, kind))
}

/// The value the walk gives the first node of `kind` in the Java source `code`.
fn java_value_of(code: &str, kind: &str) -> Value {
    let tree = parse_with(tree_sitter_java::LANGUAGE, code, "Java").expect("the snippet parses");
    let mut analysis = JavaAnalysis::new(code, "T");
    walk(&mut analysis, tree.root_node(), 0);
    let node = first_of_kind(tree.root_node(), kind)
        .unwrap_or_else(|| panic!("no `{kind}` node in `{code}`"));
    analysis.value(node)
}

/// The value the walk gives the first node of `kind` in the Python source `code`.
fn python_value_of(code: &str, kind: &str) -> Value {
    let tree =
        parse_with(tree_sitter_python::LANGUAGE, code, "Python").expect("the snippet parses");
    let mut analysis = PythonAnalysis::new(code, "T");
    walk(&mut analysis, tree.root_node(), 0);
    let node = first_of_kind(tree.root_node(), kind)
        .unwrap_or_else(|| panic!("no `{kind}` node in `{code}`"));
    analysis.value(node)
}

fn java(expr: &str, kind: &str) -> Value {
    java_value_of(&format!("class T {{ Object x = {expr}; }}"), kind)
}

fn python(expr: &str, kind: &str) -> Value {
    python_value_of(&format!("x = {expr}\n"), kind)
}

fn int(n: u32) -> Value {
    Value::Integer(n)
}

fn lit(s: &str) -> Value {
    Value::Literal(s.into())
}

fn set(items: &[&str]) -> Value {
    Value::LiteralSet(items.iter().map(|s| (*s).into()).collect())
}

#[test]
fn java_folds_shift_multiply_and_add() {
    let fold = |expr: &str| java(expr, "binary_expression");
    assert_eq!(fold("1 << 4"), int(16));
    assert_eq!(fold("1 << 31"), int(1 << 31));
    // The shift keeps only the bits that fit: it never reports an overflow.
    assert_eq!(fold("4 << 31"), int(0));
    assert_eq!(fold("1 << 32"), Value::Unknown);
    assert_eq!(fold("3 * 7"), int(21));
    assert_eq!(fold("65536 * 65536"), Value::Unknown);
    assert_eq!(fold("2 + 3"), int(5));
    assert_eq!(fold("4294967295 + 1"), Value::Unknown);
    assert_eq!(fold("1_000 * 2"), int(2000));
    assert_eq!(fold("(1 << 2) * 8"), int(32));
}

#[test]
fn java_folds_string_concatenation_only_for_two_literals() {
    let fold = |expr: &str| java(expr, "binary_expression");
    assert_eq!(fold(r#""AES" + "/CBC""#), lit("AES/CBC"));
    assert_eq!(fold(r#""a" + "b" + "c""#), lit("abc"));
    assert_eq!(fold(r#""a" + 1"#), Value::Unknown);
    assert_eq!(fold(r#"1 + "a""#), Value::Unknown);
    assert_eq!(fold(r#""a" + unknown"#), Value::Unknown);
}

#[test]
fn java_does_not_fold_other_operators() {
    let fold = |expr: &str| java(expr, "binary_expression");
    assert_eq!(fold("5 - 2"), Value::Unknown);
    assert_eq!(fold("8 / 2"), Value::Unknown);
    assert_eq!(fold("8 >> 1"), Value::Unknown);
    assert_eq!(fold("6 & 3"), Value::Unknown);
}

#[test]
fn java_integer_literals() {
    let parse = |expr: &str| java(expr, "decimal_integer_literal");
    assert_eq!(parse("128"), int(128));
    assert_eq!(parse("1_024"), int(1024));
    assert_eq!(parse("0"), int(0));
    assert_eq!(parse("8L"), int(8));
    assert_eq!(parse("4096L"), int(4096));
    assert_eq!(parse("1_024l"), int(1024));
    assert_eq!(parse("0L"), int(0));
    assert_eq!(parse("4294967295"), int(u32::MAX));
    assert_eq!(parse("4294967295L"), int(u32::MAX));
    assert_eq!(parse("4294967296"), Value::Unknown);
    assert_eq!(parse("4294967296L"), Value::Unknown);
    assert_eq!(java("32L * 1024L", "binary_expression"), int(32 * 1024));
    // Java has no radix handling in the walk: a hexadecimal literal has no value.
    assert_eq!(java("0x10", "hex_integer_literal"), Value::Unknown);
}

#[test]
fn java_array_initializers() {
    let seq = |expr: &str| java(expr, "array_initializer");
    assert_eq!(seq(r#"{"a", "b"}"#), set(&["a", "b"]));
    assert_eq!(seq(r#"{"a"}"#), set(&["a"]));
    assert_eq!(seq("{}"), Value::Unknown);
    assert_eq!(seq(r#"{"a", 1}"#), Value::Unknown);
    assert_eq!(seq(r#"{"a", unknown}"#), Value::Unknown);
    // Java does not skip comments: a comment between the items is not a literal.
    assert_eq!(seq(r#"{"a", /* c */ "b"}"#), Value::Unknown);
}

#[test]
fn python_folds_shift_multiply_and_add() {
    let fold = |expr: &str| python(expr, "binary_operator");
    assert_eq!(fold("1 << 4"), int(16));
    assert_eq!(fold("1 << 31"), int(1 << 31));
    assert_eq!(fold("4 << 31"), int(0));
    assert_eq!(fold("1 << 32"), Value::Unknown);
    assert_eq!(fold("3 * 7"), int(21));
    assert_eq!(fold("65536 * 65536"), Value::Unknown);
    assert_eq!(fold("2 + 3"), int(5));
    assert_eq!(fold("4294967295 + 1"), Value::Unknown);
    assert_eq!(fold("(1 << 2) * 8"), int(32));
}

#[test]
fn python_power_is_limited_to_exponents_up_to_30() {
    let fold = |expr: &str| python(expr, "binary_operator");
    assert_eq!(fold("2 ** 10"), int(1024));
    assert_eq!(fold("2 ** 30"), int(1 << 30));
    assert_eq!(fold("2 ** 31"), Value::Unknown);
    assert_eq!(fold("10 ** 10"), Value::Unknown);
    assert_eq!(fold("10 ** 9"), int(1_000_000_000));
    // The literal `0` has no value in Python, so the power has none either.
    assert_eq!(fold("2 ** 0"), Value::Unknown);
    assert_eq!(fold("2 ** 1"), int(2));
    assert_eq!(fold(r#"2 ** "a""#), Value::Unknown);
    assert_eq!(fold("2 ** unknown"), Value::Unknown);
}

#[test]
fn python_folds_string_concatenation_only_for_two_literals() {
    let fold = |expr: &str| python(expr, "binary_operator");
    assert_eq!(fold(r#""AES" + "-CBC""#), lit("AES-CBC"));
    assert_eq!(fold(r#"'a' + "b" + 'c'"#), lit("abc"));
    assert_eq!(fold(r#""a" + 1"#), Value::Unknown);
    assert_eq!(fold(r#"1 + "a""#), Value::Unknown);
    assert_eq!(fold(r#""a" * 2"#), Value::Unknown);
}

#[test]
fn python_does_not_fold_other_operators() {
    let fold = |expr: &str| python(expr, "binary_operator");
    assert_eq!(fold("5 - 2"), Value::Unknown);
    assert_eq!(fold("8 // 2"), Value::Unknown);
    assert_eq!(fold("8 >> 1"), Value::Unknown);
    assert_eq!(fold("6 % 4"), Value::Unknown);
}

#[test]
fn python_integer_literals_handle_the_radix() {
    let parse = |expr: &str| python(expr, "integer");
    assert_eq!(parse("128"), int(128));
    assert_eq!(parse("1_024"), int(1024));
    assert_eq!(parse("0x10"), int(16));
    assert_eq!(parse("0XFF"), int(255));
    assert_eq!(parse("0o17"), int(15));
    assert_eq!(parse("0b101"), int(5));
    assert_eq!(parse("4294967295"), int(u32::MAX));
    assert_eq!(parse("4294967296"), Value::Unknown);
    // Zero is not a size or a count: Python's literal parser rejects it.
    assert_eq!(parse("0"), Value::Unknown);
    assert_eq!(parse("0x0"), Value::Unknown);
    assert_eq!(python("0x10 * 2", "binary_operator"), int(32));
}

#[test]
fn python_sequences_of_literals() {
    assert_eq!(python(r#"["a", "b"]"#, "list"), set(&["a", "b"]));
    assert_eq!(python(r#"("a", "b")"#, "tuple"), set(&["a", "b"]));
    assert_eq!(python(r#"{"a", "b"}"#, "set"), set(&["a", "b"]));
    assert_eq!(python(r#"["a"]"#, "list"), set(&["a"]));
    assert_eq!(python("[]", "list"), Value::Unknown);
    assert_eq!(python("()", "tuple"), Value::Unknown);
    assert_eq!(python(r#"["a", 1]"#, "list"), Value::Unknown);
    assert_eq!(python(r#"["a", unknown]"#, "list"), Value::Unknown);
}

#[test]
fn python_sequences_skip_comments() {
    assert_eq!(
        python("[\n    \"a\",  # first\n    \"b\",\n]", "list"),
        set(&["a", "b"])
    );
    assert_eq!(python("[  # nothing\n]", "list"), Value::Unknown);
    assert_eq!(
        python("(\n    \"a\",\n    # mid\n    1,\n)", "tuple"),
        Value::Unknown
    );
}

/// A grammar whose role table is empty: every kind is `Role::Other`.
#[derive(Debug)]
pub(super) struct SilentGrammar;

impl Grammar for SilentGrammar {
    fn role(_kind: &str) -> Role {
        Role::Other
    }
    fn integer(_n: Node<'_>, _code: &str) -> Option<u32> {
        None
    }
    fn string(_n: Node<'_>, _code: &str) -> Value {
        Value::Unknown
    }
    fn conditional_branches(_n: Node<'_>) -> [Option<Node<'_>>; 2] {
        [None, None]
    }
}

/// A frontend `F` registered with [`SilentGrammar`]: every hook forwards to `F`, so the only
/// change is the role table.
#[derive(Debug)]
pub(super) struct Silent<F>(pub(super) F);

impl<'a, F: Frontend<'a>> CoreAccess<'a> for Silent<F> {
    fn core(&self) -> &SemanticCore<'a> {
        self.0.core()
    }
    fn core_mut(&mut self) -> &mut SemanticCore<'a> {
        self.0.core_mut()
    }
}

impl<'a, F: Frontend<'a>> Frontend<'a> for Silent<F> {
    type Grammar = SilentGrammar;
    type Saved = F::Saved;
    type Facts = F::Facts;
    const BINDING_CONFIDENCE: bool = F::BINDING_CONFIDENCE;

    fn import(&mut self, n: Node<'_>) {
        self.0.import(n);
    }
    fn package(&mut self, n: Node<'_>) {
        self.0.package(n);
    }
    fn enter(&mut self, n: Node<'_>, role: Role) -> F::Saved {
        self.0.enter(n, role)
    }
    fn bind_parameters(&mut self, n: Node<'_>) {
        self.0.bind_parameters(n);
    }
    fn none_guard(&self, n: Node<'_>, role: Role) -> Option<NoneGuard> {
        self.0.none_guard(n, role)
    }
    fn children_done(&mut self, n: Node<'_>, role: Role) {
        self.0.children_done(n, role);
    }
    fn identifier(&mut self, n: Node<'_>, bound: Option<&Value>) {
        self.0.identifier(n, bound);
    }
    fn unbound(&self, name: &str) -> Option<Value> {
        self.0.unbound(name)
    }
    fn field_access(&mut self, n: Node<'_>) -> Value {
        self.0.field_access(n)
    }
    fn call(&mut self, n: Node<'_>) -> Value {
        self.0.call(n)
    }
    fn assignment(&mut self, n: Node<'_>) -> Value {
        self.0.assignment(n)
    }
    fn specific(&mut self, n: Node<'_>) -> Value {
        self.0.specific(n)
    }
    fn post_visit(&mut self, n: Node<'_>, value: &Value) {
        self.0.post_visit(n, value);
    }
    fn exit(&mut self, n: Node<'_>, role: Role, saved: F::Saved) {
        self.0.exit(n, role, saved);
    }
    fn after_scope(&mut self, n: Node<'_>, role: Role) {
        self.0.after_scope(n, role);
    }
    fn finish(self, findings: &mut Vec<Finding>) -> F::Facts {
        self.0.finish(findings)
    }
}

const JAVA_CRYPTO: &str = r#"package p;
import javax.crypto.Cipher;
import java.security.*;
class T {
    static final String ALG = "AES/CBC/PKCS5Padding";
    private Cipher c;
    T(String mode) { this.c = null; }
    void run(boolean b) throws Exception {
        Cipher c = Cipher.getInstance(b ? "AES/GCM/NoPadding" : ALG);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1 << 11);
        for (String a : new String[] {"MD5", "SHA-1"}) { MessageDigest.getInstance(a); }
        java.util.Random r = new java.util.Random();
        byte[] iv = new byte[16];
        r.nextBytes(iv);
        md.digest((byte[]) iv);
    }
}
"#;

const PYTHON_CRYPTO: &str = r#"import hashlib
import random
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa

KEY_SIZE = 1024 * 2
ALG = hashlib.sha1

class Box:
    def __init__(self, key=None):
        if key is None:
            key = b"0123456789abcdef"
        self.key = key
        self.cipher = Cipher(algorithms.AES(key), modes.ECB())

def make(token=None):
    digest = hashlib.md5(b"x" if token else b"y").hexdigest()
    session_token = random.random()
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE), digest
"#;

/// The findings `frontend` emits for the file whose tree is `root`.
fn findings_of<'a, F: Frontend<'a>>(frontend: F, root: Node<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    analyse(frontend, root, &mut findings);
    findings
}

#[test]
fn silent_grammar_emits_nothing_on_java() {
    let tree = parse_with(tree_sitter_java::LANGUAGE, JAVA_CRYPTO, "Java").expect("parses");
    let root = tree.root_node();
    let found = findings_of(JavaAnalysis::new(JAVA_CRYPTO, "T.java"), root);
    assert!(
        found.len() >= 3,
        "the Java frontend finds the snippet's assets"
    );
    let mut silent = Silent(JavaAnalysis::new(JAVA_CRYPTO, "T.java"));
    walk(&mut silent, root, 0);
    assert!(silent.core().values.is_empty());
    assert!(silent.core().bindings.is_empty());
    assert!(silent.0.java.project.package_name().is_none());
    assert!(findings_of(silent, root).is_empty());
}

const KOTLIN_CRYPTO: &str = r#"package p
import javax.crypto.Cipher
import java.security.*
class T(private val mode: String) {
    private var c: Cipher? = null
    init { this.c = null }
    fun run(b: Boolean) {
        val c = Cipher.getInstance(if (b) "AES/GCM/NoPadding" else ALG)
        val md = MessageDigest.getInstance("SHA-$BITS")
        val kpg = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
        kpg.initialize(1 shl 11)
        for (a in listOf("MD5", "SHA-1")) { MessageDigest.getInstance(a) }
        val r = java.util.Random()
        val iv = ByteArray(16)
        r.nextBytes(iv)
        md.digest(iv as ByteArray)
    }
    companion object {
        const val ALG = "AES/CBC/PKCS5Padding"
        const val BITS = 256
    }
}
"#;

#[test]
fn silent_grammar_emits_nothing_on_kotlin() {
    let tree = parse_with(
        tree_sitter_kotlin_codanna::LANGUAGE,
        KOTLIN_CRYPTO,
        "Kotlin",
    )
    .expect("parses");
    let root = tree.root_node();
    assert!(!root.has_error());
    let found = findings_of(KotlinAnalysis::new(KOTLIN_CRYPTO, "T.kt"), root);
    assert!(
        found.len() >= 3,
        "the Kotlin frontend finds the snippet's assets"
    );
    let mut silent = Silent(KotlinAnalysis::new(KOTLIN_CRYPTO, "T.kt"));
    walk(&mut silent, root, 0);
    assert!(silent.core().values.is_empty());
    assert!(silent.core().bindings.is_empty());
    assert!(silent.0.jvm.java.project.package_name().is_none());
    assert!(findings_of(silent, root).is_empty());
}

#[test]
fn silent_grammar_emits_nothing_on_python() {
    let tree = parse_with(tree_sitter_python::LANGUAGE, PYTHON_CRYPTO, "Python").expect("parses");
    let root = tree.root_node();
    let found = findings_of(PythonAnalysis::new(PYTHON_CRYPTO, "t.py"), root);
    assert!(
        found.len() >= 3,
        "the Python frontend finds the snippet's assets"
    );
    let mut silent = Silent(PythonAnalysis::new(PYTHON_CRYPTO, "t.py"));
    walk(&mut silent, root, 0);
    assert!(silent.core().values.is_empty());
    assert!(silent.core().bindings.is_empty());
    assert!(silent.0.py.class_stack.is_empty() && silent.0.py.classes_done.is_empty());
    assert!(findings_of(silent, root).is_empty());
}
