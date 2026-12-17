// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The values of the local analysis: what an expression is known to stand for.
//!
//! The walk attaches a `Value` to visited expression nodes and to bindings. `Value::Unknown` is
//! the default for anything the analysis cannot resolve.

use crate::finding::Confidence;

/// What an expression is known to stand for. `Unknown` is the default.
#[derive(Clone, Debug, Default, PartialEq)]
pub(in crate::lang) enum Value {
    #[default]
    Unknown,
    Path(String),
    Literal(String),
    LiteralSet(Vec<String>),
    Integer(u32),
    Algorithm(String),
    Curve(String),
    Bytes(u32),
    ParameterSet(String),
    Factory {
        origin: usize,
        class: String,
        algorithm: String,
        provider: Option<String>,
        bits: Option<u32>,
        confidence: Confidence,
    },
    Service {
        origin: Option<usize>,
        class: String,
        algorithm: String,
        mode: Option<String>,
        padding: Option<String>,
        bits: Option<u32>,
        provider: Option<String>,
    },
    Argon2Builder {
        variant: String,
        memory: Option<u32>,
        iterations: Option<u32>,
        parallelism: Option<u32>,
    },
    Mode(String),
    Operation {
        origin: usize,
        class: String,
        initialized: Option<usize>,
    },
    Key(usize, Option<u32>),
    /// An object of a recognised kind: its [`InstanceKind`], a kind-specific payload (a keystore
    /// type, a class path, a hash, a protocol) and the provider, if any.
    Instance(InstanceKind, String, Option<String>),
    JoseAlg {
        jwa_id: String,
        origin: Option<usize>,
        provider: Option<String>,
    },
    JoseKey {
        jwa_id: String,
        bits: Option<u32>,
        provider: Option<String>,
    },
    JoseSigner {
        family: String,
        function: String,
        origin: usize,
        provider: Option<String>,
    },
    JoseContext {
        kind: String,
        jwa_ids: Vec<String>,
        origins: Vec<usize>,
        key_origin: Option<usize>,
        bits: Option<u32>,
        provider: Option<String>,
    },
    /// An Android keystore key specification being built (`KeyGenParameterSpec.Builder`,
    /// `KeyProtection.Builder`) or built.
    KeystoreSpec(Box<KeystoreSpec>),
    /// An `OkHttp` `CertificatePinner.Builder`: the finding at its constructor, suppressed until
    /// a pin names its hash, and the pin hashes added so far.
    PinnerBuilder {
        anchor: usize,
        hashes: Vec<String>,
    },
    /// A JVM string built from literals and the names of enum entries (`E.X.name`,
    /// `"Hmac" + E.X`, `"…${E.X}"`), which the project pass resolves once it knows the
    /// project's enums. At least one part is a [`TextPart::Entry`].
    Text(Vec<TextPart>),
}

/// A part of a [`Value::Text`].
#[derive(Clone, Debug, PartialEq)]
pub(in crate::lang) enum TextPart {
    Literal(String),
    /// The name of the entry the path `Owner.ENTRY` reads, as written (`E.X`, `a.b.E.X`).
    /// `to_string` is set when the name comes from `toString()` (a template, a concatenation,
    /// an explicit call), which an enum can override; `name`/`name()` cannot be.
    Entry {
        path: String,
        to_string: bool,
    },
}

/// Whether the path `p` may name an enum entry: `Owner.ENTRY` with an owner whose last
/// segment starts with an upper-case letter.
pub(in crate::lang) fn is_entry_path(p: &str) -> bool {
    p.rsplit_once('.').is_some_and(|(owner, entry)| {
        !entry.is_empty()
            && entry.chars().all(|c| c.is_alphanumeric() || c == '_')
            && owner
                .rsplit('.')
                .next()
                .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_uppercase()))
    })
}

/// The text parts of `v` as an operand of a JVM string concatenation or template: a literal,
/// a [`Value::Text`], or an enum entry read through its `toString()`. `None` for anything else.
pub(in crate::lang) fn text_parts(v: &Value) -> Option<Vec<TextPart>> {
    match v {
        Value::Literal(s) => Some(vec![TextPart::Literal(s.clone())]),
        Value::Text(parts) => Some(parts.clone()),
        Value::Path(p) if is_entry_path(p) => Some(vec![TextPart::Entry {
            path: p.clone(),
            to_string: true,
        }]),
        _ => None,
    }
}

/// `parts` as a value: one literal when no part is an entry, a [`Value::Text`] otherwise.
/// Adjacent literals are merged.
pub(in crate::lang) fn text_value(parts: impl IntoIterator<Item = TextPart>) -> Value {
    let mut out: Vec<TextPart> = Vec::new();
    for part in parts {
        match (out.last_mut(), part) {
            (Some(TextPart::Literal(prev)), TextPart::Literal(s)) => prev.push_str(&s),
            (_, part) => out.push(part),
        }
    }
    match out.as_slice() {
        [] => Value::Literal(String::new()),
        [TextPart::Literal(s)] => Value::Literal(s.clone()),
        _ => Value::Text(out),
    }
}

/// [`fold_common`] plus the JVM string concatenation of a string (a literal or a
/// [`Value::Text`]) with another string or an enum entry, which reads the entry's `toString()`.
pub(in crate::lang) fn fold_jvm(left: &Value, op: &str, right: &Value) -> Value {
    if op != "+" {
        return fold_common(left, op, right);
    }
    // The operand kinds first: no allocation unless both are text operands.
    let is_string = |v: &Value| matches!(v, Value::Literal(_) | Value::Text(_));
    let is_operand = |v: &Value| match v {
        Value::Literal(_) | Value::Text(_) => true,
        Value::Path(p) => is_entry_path(p),
        _ => false,
    };
    let both_literals = matches!((left, right), (Value::Literal(_), Value::Literal(_)));
    if both_literals
        || !(is_string(left) || is_string(right))
        || !is_operand(left)
        || !is_operand(right)
    {
        return fold_common(left, op, right);
    }
    match (text_parts(left), text_parts(right)) {
        (Some(l), Some(r)) => text_value(l.into_iter().chain(r)),
        _ => Value::Unknown,
    }
}

/// What an Android keystore key specification says about its key, as JCA names. The
/// algorithm usually comes from the `KeyGenerator` or `KeyPairGenerator` the specification
/// initialises; `sites` are its findings (at the builder and at the constants written in its
/// setters), suppressed while the algorithm is unknown and rewritten whenever it changes.
#[derive(Clone, Debug, Default, PartialEq)]
pub(in crate::lang) struct KeystoreSpec {
    /// Indexes of the findings that stand for the specified key.
    pub(in crate::lang) sites: Vec<usize>,
    /// Block modes (`GCM`, `CBC`), in order.
    pub(in crate::lang) modes: Vec<String>,
    /// Encryption and signature paddings (`NoPadding`, `PKCS7Padding`, `OAEPPadding`, `PSS`).
    pub(in crate::lang) paddings: Vec<String>,
    /// The key size in bits (`setKeySize`).
    pub(in crate::lang) size: Option<u32>,
    /// The algorithm named by `setAlgorithmParameterSpec` (`EC`, `RSA`).
    pub(in crate::lang) algorithm: Option<String>,
    /// The curve of an `ECGenParameterSpec`.
    pub(in crate::lang) curve: Option<String>,
}

/// The kind of a [`Value::Instance`]. The kinds are internal to the analysis: none reaches the
/// output, and none is compared to data read at runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::lang) enum InstanceKind {
    /// A `KeyStore` of some type.
    Keystore,
    /// A `java.util.Random`-family generator that is not cryptographically secure.
    WeakRandom,
    /// A Python `ssl.SSLContext` with its protocol.
    SslContext,
    /// A `bcrypt.gensalt` salt with its rounds.
    BcryptSalt,
    /// A `random.SystemRandom` generator.
    SystemRandom,
    /// A `PyJWT` module or instance.
    PyJwt,
    /// An instance of a project class, by class path.
    PyClass,
    /// A `padding.MGF1` mask generation function with its hash.
    Mgf1,
    /// A `padding.PSS` scheme.
    RsaPss,
    /// A `padding.PKCS1v15` scheme.
    RsaPkcs1v15,
    /// A `padding.OAEP` scheme.
    RsaOaep,
    /// A Diffie-Hellman parameter object.
    DhParameters,
    /// An `ec.ECDSA` signature algorithm with its hash.
    Ecdsa,
    /// A Tink key template, by its `KeyTemplates` name.
    TinkTemplate,
}

/// The value of `left op right` for the operators both languages fold: `<<`, `*` and `+` on
/// integers, and `+` on two string literals (concatenation). Anything else, a result that
/// overflows `u32` and a shift by 32 or more are `Value::Unknown`. The shift does not detect
/// bits shifted out of the top.
pub(in crate::lang) fn fold_common(left: &Value, op: &str, right: &Value) -> Value {
    match (left, op, right) {
        (Value::Integer(a), "<<", Value::Integer(b)) if *b < 32 => {
            a.checked_shl(*b).map(Value::Integer).unwrap_or_default()
        }
        (Value::Integer(a), "*", Value::Integer(b)) => {
            a.checked_mul(*b).map(Value::Integer).unwrap_or_default()
        }
        (Value::Integer(a), "+", Value::Integer(b)) => {
            a.checked_add(*b).map(Value::Integer).unwrap_or_default()
        }
        (Value::Literal(a), "+", Value::Literal(b)) => Value::Literal(format!("{a}{b}")),
        _ => Value::Unknown,
    }
}

/// [`fold_common`] plus Python's `**`, for exponents up to 30.
pub(in crate::lang) fn fold_python(left: &Value, op: &str, right: &Value) -> Value {
    match (left, op, right) {
        (Value::Integer(a), "**", Value::Integer(b)) if *b <= 30 => {
            a.checked_pow(*b).map(Value::Integer).unwrap_or_default()
        }
        _ => fold_common(left, op, right),
    }
}

/// The set of the string literals in `items`: `Value::LiteralSet` when there is at least one
/// item and every item is a `Value::Literal`, `Value::Unknown` otherwise. Stops at the first
/// item that is not a literal.
pub(super) fn literal_set(items: impl IntoIterator<Item = Value>) -> Value {
    let mut literals = Vec::new();
    for item in items {
        let Value::Literal(text) = item else {
            return Value::Unknown;
        };
        literals.push(text);
    }
    if literals.is_empty() {
        Value::Unknown
    } else {
        Value::LiteralSet(literals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int(n: u32) -> Value {
        Value::Integer(n)
    }

    fn lit(s: &str) -> Value {
        Value::Literal(s.into())
    }

    #[test]
    fn common_folding_covers_shift_multiply_add_and_concatenation() {
        assert_eq!(fold_common(&int(1), "<<", &int(4)), int(16));
        assert_eq!(fold_common(&int(1), "<<", &int(31)), int(1 << 31));
        assert_eq!(fold_common(&int(4), "<<", &int(31)), int(0));
        assert_eq!(fold_common(&int(1), "<<", &int(32)), Value::Unknown);
        assert_eq!(fold_common(&int(3), "*", &int(7)), int(21));
        assert_eq!(fold_common(&int(65536), "*", &int(65536)), Value::Unknown);
        assert_eq!(fold_common(&int(2), "+", &int(3)), int(5));
        assert_eq!(fold_common(&int(u32::MAX), "+", &int(1)), Value::Unknown);
        assert_eq!(fold_common(&lit("a"), "+", &lit("b")), lit("ab"));
    }

    #[test]
    fn common_folding_rejects_mixed_and_other_operands() {
        assert_eq!(fold_common(&lit("a"), "+", &int(1)), Value::Unknown);
        assert_eq!(fold_common(&int(1), "+", &lit("a")), Value::Unknown);
        assert_eq!(fold_common(&lit("a"), "*", &lit("b")), Value::Unknown);
        assert_eq!(fold_common(&int(5), "-", &int(2)), Value::Unknown);
        assert_eq!(fold_common(&int(8), ">>", &int(1)), Value::Unknown);
        assert_eq!(fold_common(&int(2), "**", &int(3)), Value::Unknown);
        assert_eq!(fold_common(&Value::Unknown, "+", &int(1)), Value::Unknown);
        assert_eq!(
            fold_common(&Value::Path("p".into()), "+", &lit("a")),
            Value::Unknown
        );
    }

    fn entry(path: &str, to_string: bool) -> TextPart {
        TextPart::Entry {
            path: path.into(),
            to_string,
        }
    }

    #[test]
    fn entry_paths_need_an_upper_case_owner() {
        assert!(is_entry_path("OtpAlgorithm.SHA1"));
        assert!(is_entry_path("a.b.Outer.Kind.AesGcm"));
        assert!(!is_entry_path("OtpAlgorithm"));
        assert!(!is_entry_path("a.b.OtpAlgorithm"));
        assert!(!is_entry_path("alg.SHA1"));
        assert!(!is_entry_path("E."));
    }

    #[test]
    fn jvm_concatenation_reads_entries_through_to_string() {
        let sha1 = Value::Path("Algo.SHA1".into());
        assert_eq!(
            fold_jvm(&lit("Hmac"), "+", &sha1),
            Value::Text(vec![
                TextPart::Literal("Hmac".into()),
                entry("Algo.SHA1", true)
            ])
        );
        let name = Value::Text(vec![entry("Algo.SHA1", false)]);
        assert_eq!(
            fold_jvm(&fold_jvm(&lit("Hmac"), "+", &name), "+", &lit("x")),
            Value::Text(vec![
                TextPart::Literal("Hmac".into()),
                entry("Algo.SHA1", false),
                TextPart::Literal("x".into()),
            ])
        );
        // Without a string operand it is no concatenation; the common folds are unchanged.
        assert_eq!(fold_jvm(&sha1, "+", &sha1), Value::Unknown);
        assert_eq!(fold_jvm(&lit("a"), "+", &lit("b")), lit("ab"));
        assert_eq!(fold_jvm(&int(2), "+", &int(3)), int(5));
        assert_eq!(
            fold_jvm(&lit("a"), "+", &Value::Path("alg".into())),
            Value::Unknown
        );
        assert_eq!(fold_jvm(&lit("a"), "-", &sha1), Value::Unknown);
    }

    #[test]
    fn text_values_merge_literals_and_drop_to_a_literal_without_entries() {
        assert_eq!(
            text_value([TextPart::Literal("a".into()), TextPart::Literal("b".into())]),
            lit("ab")
        );
        assert_eq!(text_value([]), lit(""));
        assert_eq!(
            text_parts(&Value::Path("x.y".into())),
            None,
            "a lower-case owner is no type"
        );
    }

    #[test]
    fn python_adds_the_power_for_exponents_up_to_30() {
        assert_eq!(fold_python(&int(2), "**", &int(10)), int(1024));
        assert_eq!(fold_python(&int(2), "**", &int(30)), int(1 << 30));
        assert_eq!(fold_python(&int(2), "**", &int(31)), Value::Unknown);
        assert_eq!(fold_python(&int(10), "**", &int(10)), Value::Unknown);
        assert_eq!(fold_python(&int(2), "**", &lit("a")), Value::Unknown);
        assert_eq!(fold_python(&int(1), "<<", &int(4)), int(16));
        assert_eq!(fold_python(&lit("a"), "+", &lit("b")), lit("ab"));
        assert_eq!(fold_python(&int(5), "-", &int(2)), Value::Unknown);
    }

    #[test]
    fn literal_sets_need_one_or_more_literals_and_nothing_else() {
        assert_eq!(
            literal_set([lit("a"), lit("b")]),
            Value::LiteralSet(vec!["a".into(), "b".into()])
        );
        assert_eq!(literal_set([lit("a")]), Value::LiteralSet(vec!["a".into()]));
        assert_eq!(literal_set([]), Value::Unknown);
        assert_eq!(literal_set([lit("a"), int(1)]), Value::Unknown);
        assert_eq!(literal_set([lit("a"), Value::Unknown]), Value::Unknown);
        assert_eq!(
            literal_set([Value::LiteralSet(vec!["a".into()])]),
            Value::Unknown
        );
    }
}
