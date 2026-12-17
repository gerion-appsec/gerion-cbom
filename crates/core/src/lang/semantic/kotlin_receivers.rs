// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Kotlin implicit receivers: the scope functions whose block calls the members of a receiver
//! (`apply`, `run`, `with`) or names it as a parameter (`also`, `let`), and what a receiver of
//! a known value has as members.
//!
//! Kotlin resolves an unqualified call `m(…)` inside such a block on the innermost implicit
//! receiver that has a member `m`, and only then on the enclosing class. The analysis knows a
//! receiver's members only when its value is one the JVM handlers recognise, so a call is
//! routed to the receiver when the receiver is known and the method is one of the members
//! listed here; any other name keeps the behaviour of an unqualified call. A receiver of
//! unknown value, and the lambda of any other call (which may have a receiver of its own),
//! hide the receivers outside them.

use super::{InstanceKind, Value};

/// How the lambda of a call relates to the receivers of the calls inside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScopeKind {
    /// `x.apply { … }`, `x.run { … }`, `with(x) { … }`: `x` is `this` in the block.
    This,
    /// `x.also { … }`, `x.let { … }`: `x` is the lambda's parameter (`it`).
    Param,
    /// The trailing lambda of any other call made while a receiver is in scope: it may have a
    /// receiver of its own, which would hide the outer ones.
    Opaque,
}

/// What a receiver of a known value has as members, by the kind of its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Members {
    /// JCA engines, key generators and factories, keys, keystores and generators of
    /// predictable numbers: the methods of their class.
    Jca,
    /// Builders and services of the libraries (Shiro, Spring, Password4j, Argon2, the Android
    /// keystore specification, JOSE): their `set…` and `with…` methods and [`BUILDER_VERBS`].
    Builder,
    /// An `OkHttp` `CertificatePinner.Builder`: `add` and `build`.
    Pinner,
    /// `SSLParameters`, `SSLEngine`, `SSLSocket`, `SSLServerSocket`: their `set…` methods.
    Tls,
    /// An `OkHttp` `ConnectionSpec.Builder`: [`CONNECTION_SPEC_MEMBERS`].
    ConnectionSpec,
}

/// One scope-function call (or opaque lambda) being walked.
#[derive(Debug)]
pub(super) struct Scope {
    /// The id of the call whose trailing lambda this is.
    pub(super) call: usize,
    /// The id of that lambda.
    pub(super) lambda: usize,
    pub(super) kind: ScopeKind,
    /// The id of the receiver expression; `None` for an opaque lambda.
    pub(super) receiver: Option<usize>,
    /// The receiver's name when it is a simple name, rebound after the block.
    pub(super) name: Option<String>,
    /// The class path of a receiver that is a constructor call (`ConnectionSpec.Builder(…)`),
    /// for a receiver whose value is unknown.
    pub(super) class: Option<String>,
    /// Whether the walk is inside the lambda.
    pub(super) active: bool,
    /// The members of the receiver; `None` while unknown.
    pub(super) members: Option<Members>,
    /// The receiver's value on entering the lambda.
    pub(super) initial: Value,
    /// The receiver's value, updated by the calls made on it in the block.
    pub(super) value: Value,
    /// The lambda's parameter, for [`ScopeKind::Param`] (`it` when not named).
    pub(super) param: Option<String>,
}

/// Methods of every JCA engine class and key generator.
const JCA_COMMON: &[&str] = &["getAlgorithm", "getProvider"];

/// Methods of `Cipher`.
const CIPHER: &[&str] = &[
    "init",
    "update",
    "updateAAD",
    "doFinal",
    "wrap",
    "unwrap",
    "getIV",
    "getParameters",
    "getBlockSize",
    "getOutputSize",
];

/// Methods of `Signature`.
const SIGNATURE: &[&str] = &[
    "initSign",
    "initVerify",
    "update",
    "sign",
    "verify",
    "getParameters",
    "setParameter",
];

/// Methods of `Mac`.
const MAC: &[&str] = &["init", "update", "doFinal", "reset", "getMacLength"];

/// Methods of `MessageDigest`.
const DIGEST: &[&str] = &["update", "digest", "reset", "getDigestLength"];

/// Methods of `KeyAgreement`.
const AGREEMENT: &[&str] = &["init", "doPhase", "generateSecret"];

/// Methods of `KeyGenerator`.
const KEY_GENERATOR: &[&str] = &["init", "generateKey"];

/// Methods of `KeyPairGenerator`.
const KEY_PAIR_GENERATOR: &[&str] = &["initialize", "generateKeyPair", "genKeyPair"];

/// Methods of `SecretKeyFactory` and `KeyFactory`.
const KEY_FACTORY: &[&str] = &[
    "generateSecret",
    "generatePrivate",
    "generatePublic",
    "getKeySpec",
    "translateKey",
];

/// Methods of a key or a key pair.
const KEY: &[&str] = &["getEncoded", "getFormat", "getPublic", "getPrivate"];

/// Methods of `KeyStore`.
const KEYSTORE: &[&str] = &[
    "load",
    "getKey",
    "getEntry",
    "getCertificate",
    "containsAlias",
];

/// Methods of `java.util.Random` and `kotlin.random.Random`.
const RANDOM: &[&str] = &[
    "nextInt",
    "nextLong",
    "nextBytes",
    "nextDouble",
    "nextFloat",
    "nextBoolean",
    "nextGaussian",
    "nextBits",
    "nextUInt",
    "nextULong",
    "nextUBytes",
    "ints",
    "longs",
    "doubles",
    "setSeed",
];

/// Whether the JCA object `value` (a [`Members::Jca`] receiver) has the method `method`, by
/// its class.
fn jca_member(value: &Value, method: &str) -> bool {
    let members: &[&str] = match value {
        Value::Operation { class, .. } | Value::Factory { class, .. } => match class.as_str() {
            "Cipher" => CIPHER,
            "Signature" | "LibOqsSignature" => SIGNATURE,
            "Mac" => MAC,
            "MessageDigest" => DIGEST,
            "KeyAgreement" => AGREEMENT,
            "KeyGenerator" => KEY_GENERATOR,
            "KeyPairGenerator" => KEY_PAIR_GENERATOR,
            "SecretKeyFactory" | "KeyFactory" => KEY_FACTORY,
            _ => &[],
        },
        Value::Key(..) => KEY,
        Value::Instance(InstanceKind::Keystore, ..) => KEYSTORE,
        Value::Instance(InstanceKind::WeakRandom, ..) => RANDOM,
        _ => return false,
    };
    members.contains(&method) || JCA_COMMON.contains(&method)
}

/// Methods of a [`Members::Builder`] receiver besides its `set…` and `with…` methods.
const BUILDER_VERBS: &[&str] = &[
    "build",
    "sign",
    "verify",
    "verifySignature",
    "encrypt",
    "decrypt",
    "compact",
    "computeHash",
    "generateNewKey",
    "signWith",
    "encryptWith",
    "verifyWith",
    "decryptWith",
    "key",
    "keyPair",
    "getCompactSerialization",
    "getPlaintextString",
    "getPlaintextBytes",
    "getKeyBitLength",
    "getMinKeyBitLength",
];

/// Methods of an `OkHttp` `ConnectionSpec.Builder`.
const CONNECTION_SPEC_MEMBERS: &[&str] = &[
    "tlsVersions",
    "cipherSuites",
    "allEnabledTlsVersions",
    "allEnabledCipherSuites",
    "supportsTlsExtensions",
    "build",
];

/// Functions whose trailing lambda has no receiver, so the receivers outside it stay in scope
/// (`pins.forEach { add(…) }` inside `CertificatePinner.Builder().apply { … }`). The lambda of
/// any other call is opaque.
const TRANSPARENT: &[&str] = &[
    "forEach",
    "forEachIndexed",
    "onEach",
    "map",
    "mapIndexed",
    "mapNotNull",
    "flatMap",
    "filter",
    "filterNot",
    "filterIndexed",
    "any",
    "all",
    "none",
    "count",
    "first",
    "firstOrNull",
    "find",
    "fold",
    "sumOf",
    "sortedBy",
    "groupBy",
    "associate",
    "associateBy",
    "associateWith",
    "repeat",
    "takeIf",
    "takeUnless",
    "use",
    "also",
    "let",
    "run",
    "synchronized",
    "lazy",
];

/// Whether the trailing lambda of a call of `method` keeps the outer receivers in scope.
pub(super) fn is_transparent(method: &str) -> bool {
    TRANSPARENT.contains(&method)
}

/// Whether a receiver with `members`, whose value is `value`, has the method `method`.
pub(super) fn has_member(members: Members, value: &Value, method: &str) -> bool {
    match members {
        Members::Jca => jca_member(value, method),
        Members::Builder => {
            method.starts_with("set")
                || method.starts_with("with")
                || BUILDER_VERBS.contains(&method)
        }
        Members::Pinner => matches!(method, "add" | "build"),
        Members::Tls => method.starts_with("set"),
        Members::ConnectionSpec => CONNECTION_SPEC_MEMBERS.contains(&method),
    }
}

/// The members of a receiver whose value is `value`, when that value is one the JVM handlers
/// know; class paths are classified by the caller.
pub(super) fn members_of_value(value: &Value) -> Option<Members> {
    match value {
        Value::Factory { .. } | Value::Operation { .. } | Value::Key(..) | Value::Instance(..) => {
            Some(Members::Jca)
        }
        Value::Service { .. }
        | Value::Argon2Builder { .. }
        | Value::KeystoreSpec(_)
        | Value::JoseAlg { .. }
        | Value::JoseKey { .. }
        | Value::JoseSigner { .. }
        | Value::JoseContext { .. } => Some(Members::Builder),
        Value::PinnerBuilder { .. } => Some(Members::Pinner),
        _ => None,
    }
}

/// Whether `path` names one of the TLS classes whose setters the TLS handler reads.
pub(super) fn is_tls_class(path: &str) -> bool {
    let (package, class) = path.rsplit_once('.').unwrap_or(("", path));
    matches!(
        class,
        "SSLParameters" | "SSLEngine" | "SSLSocket" | "SSLServerSocket"
    ) && matches!(package, "" | "javax.net.ssl")
}

/// Whether a call that returned `result` updated a receiver whose value is `current`: both
/// are the same kind of object (a builder chain returns the builder). Paths never are.
pub(super) fn updates(result: &Value, current: &Value) -> bool {
    !matches!(result, Value::Unknown | Value::Path(_))
        && std::mem::discriminant(result) == std::mem::discriminant(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_follow_the_receiver_kind() {
        let any = Value::Unknown;
        let op = |class: &str| Value::Operation {
            origin: 0,
            class: class.into(),
            initialized: None,
        };
        assert!(has_member(Members::Jca, &op("Cipher"), "init"));
        assert!(has_member(Members::Jca, &op("Cipher"), "wrap"));
        assert!(has_member(Members::Jca, &op("Mac"), "getAlgorithm"));
        assert!(
            !has_member(Members::Jca, &op("Mac"), "wrap"),
            "a Cipher method"
        );
        assert!(!has_member(Members::Jca, &op("Cipher"), "log"));
        assert!(!has_member(Members::Jca, &any, "init"));
        assert!(has_member(Members::Builder, &any, "setBlockModes"));
        assert!(has_member(Members::Builder, &any, "withMemoryAsKB"));
        assert!(!has_member(Members::Builder, &any, "toString"));
        assert!(has_member(Members::Pinner, &any, "add"));
        assert!(!has_member(Members::Pinner, &any, "setX"));
        assert!(has_member(Members::Tls, &any, "setProtocols"));
        assert!(!has_member(Members::Tls, &any, "getProtocols"));
        assert!(has_member(Members::ConnectionSpec, &any, "tlsVersions"));
        assert!(!has_member(Members::ConnectionSpec, &any, "add"));
    }

    #[test]
    fn known_values_have_members_and_paths_do_not() {
        let factory = Value::Factory {
            origin: 0,
            class: "KeyGenerator".into(),
            algorithm: "AES".into(),
            provider: None,
            bits: None,
            confidence: crate::finding::Confidence::Direct,
        };
        assert_eq!(members_of_value(&factory), Some(Members::Jca));
        assert_eq!(
            members_of_value(&Value::PinnerBuilder {
                anchor: 0,
                hashes: Vec::new()
            }),
            Some(Members::Pinner)
        );
        assert_eq!(members_of_value(&Value::Path("SSLEngine".into())), None);
        assert_eq!(members_of_value(&Value::Unknown), None);
        assert!(is_tls_class("SSLEngine"));
        assert!(is_tls_class("javax.net.ssl.SSLParameters"));
        assert!(!is_tls_class("com.acme.SSLEngine"));
        assert!(!is_tls_class("SSLContext"));
    }

    #[test]
    fn only_same_kind_values_update_a_receiver() {
        let spec = |size| {
            Value::KeystoreSpec(Box::new(super::super::KeystoreSpec {
                size,
                ..Default::default()
            }))
        };
        assert!(updates(&spec(Some(256)), &spec(None)));
        assert!(!updates(&Value::Unknown, &spec(None)));
        assert!(!updates(&Value::Path("a".into()), &Value::Path("b".into())));
        assert!(!updates(&Value::Literal("x".into()), &spec(None)));
    }

    #[test]
    fn plain_lambdas_are_transparent() {
        assert!(is_transparent("forEach"));
        assert!(!is_transparent("buildString"));
        assert!(!is_transparent("engine"));
    }
}
