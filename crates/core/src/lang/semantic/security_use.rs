// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Names the security use that a predictable random value reaches (key, IV, salt, nonce,
//! token or password), shared by the Java and Python handlers.

use crate::finding::{Confidence, FileLocation, Finding, FindingKind};
use crate::lang::language_for_extension;
use crate::model::{AlgorithmProperties, CryptoProperties};
use tree_sitter::Node;

/// Prefix of the occurrence context of a non-cryptographic generator at a security use.
/// The policy builds its reason from the rest of the context.
pub(super) const USE_PREFIX: &str = "predictable generator feeds ";

/// Split an identifier (dotted, `snake_case` or camelCase) into lowercase words.
pub(super) fn identifier_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    for ch in name.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            prev_lower = false;
        } else if ch.is_ascii_uppercase() && prev_lower {
            tokens.push(std::mem::take(&mut current));
            current.push(ch.to_ascii_lowercase());
            prev_lower = false;
        } else {
            current.push(ch.to_ascii_lowercase());
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Words that make a bare `key` a cryptographic key rather than a map or cache key.
const KEY_QUALIFIERS: &[&str] = &[
    "secret",
    "private",
    "signing",
    "sign",
    "encryption",
    "encrypt",
    "enc",
    "aes",
    "hmac",
    "mac",
    "master",
    "api",
    "crypto",
    "cipher",
    "symmetric",
    "shared",
    "session",
    "access",
];

/// Words that make `code` a one-time secret, as in a password-reset or verification code.
const CODE_QUALIFIERS: &[&str] = &[
    "reset",
    "verification",
    "verify",
    "activation",
    "confirmation",
    "recovery",
    "login",
    "auth",
];

/// Words that make a name a property of a security value (`tokenLength`, `saltSize`)
/// rather than the value itself.
const PROPERTY_WORDS: &[&str] = &[
    "length",
    "len",
    "size",
    "count",
    "index",
    "idx",
    "position",
    "pos",
    "timeout",
    "delay",
    "ttl",
    "expiry",
    "expires",
    "expiration",
    "attempts",
    "retries",
    "interval",
    "offset",
    "limit",
    "max",
    "min",
    "bits",
    "age",
    "lifetime",
    "id",
    "ids",
    "start",
    "end",
    "range",
];

/// `session_id`, `sessionId`: a session token, although `id` is a property word.
fn names_session_id(tokens: &[String]) -> bool {
    let mut properties = tokens
        .iter()
        .filter(|t| PROPERTY_WORDS.contains(&t.as_str()));
    tokens.iter().any(|t| t == "session")
        && tokens.iter().any(|t| t == "id")
        && properties.all(|t| t == "id")
}

/// The security use named by identifier words, with its article (`a token`, `an IV`).
fn use_of_tokens(tokens: &[String]) -> Option<&'static str> {
    let has = |words: &[&str]| tokens.iter().any(|t| words.contains(&t.as_str()));
    if names_session_id(tokens) {
        return Some("a session token");
    }
    if has(PROPERTY_WORDS) {
        return None;
    }
    if has(&["password", "passwords", "passwd", "pwd", "passphrase"]) {
        Some("a password")
    } else if has(&["otp", "totp", "hotp"]) {
        Some("a one-time password")
    } else if has(&["salt", "salts"]) {
        Some("a salt")
    } else if has(&["nonce", "nonces"]) {
        Some("a nonce")
    } else if has(&["iv", "ivs"]) {
        Some("an IV")
    } else if has(&["session"]) && has(&["id", "token", "key", "cookie", "secret"]) {
        Some("a session token")
    } else if has(&["token", "tokens", "csrf", "xsrf"])
        || (has(&["code", "codes"]) && has(CODE_QUALIFIERS))
    {
        Some("a token")
    } else if has(&["secret", "secrets"]) || (has(&["key", "keys"]) && has(KEY_QUALIFIERS)) {
        Some("a key")
    } else {
        None
    }
}

/// Word stems of every security use; a name without one cannot name a use.
const STEMS: &[&[u8]] = &[
    b"pass", b"pwd", b"otp", b"salt", b"nonce", b"iv", b"session", b"token", b"csrf", b"xsrf",
    b"code", b"secret", b"key",
];

/// Cheap check, without allocating, that `name` may name a security use.
fn may_name_use(name: &str) -> bool {
    let bytes = name.as_bytes();
    STEMS.iter().any(|stem| {
        bytes
            .windows(stem.len())
            .any(|w| w.eq_ignore_ascii_case(stem))
    })
}

/// Leading words of a boolean that tests a value (`isToken`, `has_password`).
const PREDICATE_PREFIXES: &[&str] = &["is", "has"];

/// The security use an identifier names: key, IV, salt, nonce, token or password. A
/// predicate name (`isToken`, `has_password`) names a boolean, not the value.
pub(in crate::lang) fn security_use(name: &str) -> Option<&'static str> {
    if !may_name_use(name) {
        return None;
    }
    let tokens = identifier_tokens(name);
    if tokens
        .first()
        .is_some_and(|t| PREDICATE_PREFIXES.contains(&t.as_str()))
    {
        return None;
    }
    use_of_tokens(&tokens)
}

/// Leading verbs of methods that store their argument as the value their name gives.
const STORE_VERBS: &[&str] = &[
    "set", "with", "put", "store", "save", "update", "change", "assign", "use",
];

/// A call that stores its argument as a security value: `setPassword(x)`, `withSalt(x)`,
/// or a name that is only the noun, `password(x)`; not `decapSecret(x)`,
/// `enterRecoveryCode(x)`, `tokenExpired(x)` or `passwordMatches(x)`.
pub(in crate::lang) fn security_sink_call(name: &str) -> Option<&'static str> {
    if !may_name_use(name) {
        return None;
    }
    let tokens = identifier_tokens(name);
    let first = tokens.first()?;
    let stores = STORE_VERBS.contains(&first.as_str()) || tokens.len() == 1;
    stores.then(|| use_of_tokens(&tokens)).flatten()
}

/// Leading verbs of methods that test or select a value rather than produce it.
const PREDICATE_VERBS: &[&str] = &[
    "is", "has", "check", "verify", "validate", "compare", "contains", "matches", "equals", "find",
    "pick", "select", "choose", "lookup", "log", "print",
];

/// A function whose return value is security material: `generateToken`, `sessionToken`,
/// `new_password`; not a predicate or lookup (`isToken`, `findKey`).
pub(in crate::lang) fn security_generator(name: &str) -> Option<&'static str> {
    if !may_name_use(name) {
        return None;
    }
    let tokens = identifier_tokens(name);
    if tokens
        .first()
        .is_some_and(|first| PREDICATE_VERBS.contains(&first.as_str()))
    {
        return None;
    }
    use_of_tokens(&tokens)
}

/// The use of argument `index` of a JCA parameter or key specification constructor.
pub(in crate::lang) fn crypto_spec_use(class: &str, index: usize) -> Option<&'static str> {
    let class = class.rsplit('.').next().unwrap_or(class);
    match (class, index) {
        ("IvParameterSpec" | "RC2ParameterSpec" | "RC5ParameterSpec", _)
        | ("GCMParameterSpec", 1) => Some("an IV"),
        ("ChaCha20ParameterSpec", 0) => Some("a nonce"),
        ("SecretKeySpec" | "DESKeySpec" | "DESedeKeySpec", 0) => Some("a key"),
        ("PBEKeySpec", 0) => Some("a password"),
        ("PBEKeySpec", 1) | ("PBEParameterSpec", 0) => Some("a salt"),
        _ => None,
    }
}

/// Syntax depth below which the taint scans of a draw's later uses do not descend. The
/// scans recurse; very deep expressions (long generated concatenations) would otherwise
/// overflow the stack.
pub(in crate::lang) const MAX_SCAN_DEPTH: usize = 200;

/// Identifiers under `node` (itself included) for which `wanted` holds, in source order,
/// without recursion.
pub(in crate::lang) fn collect_identifiers<'t>(
    node: Node<'t>,
    mut wanted: impl FnMut(Node<'t>) -> bool,
) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" && wanted(n) {
            out.push(n);
            continue;
        }
        let mut c = n.walk();
        let children: Vec<Node<'t>> = n.named_children(&mut c).collect();
        stack.extend(children.into_iter().rev());
    }
    out
}

/// Folders of test sources, where a predictable value cannot be acted on.
const TEST_FOLDERS: &[&str] = &["test", "tests", "testsuite", "testFixtures"];

/// A test source by its path: a test folder (`src/test/`, `tests/`), or a file name that the
/// language of its extension calls a test (`LanguagePlugin::is_test_file_name`: `test_*.py`,
/// `*_test.py`, `conftest.py`, `*Test.java`, `*Tests.java`, `*IT.java`, or the same and
/// `*Spec` in Kotlin).
/// A path under `src/main/` is production code, whatever its package or file name.
pub(in crate::lang) fn is_test_source(path: &str) -> bool {
    let segments: Vec<&str> = path.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    let Some((file, folders)) = segments.split_last() else {
        return false;
    };
    if folders.windows(2).any(|w| w == ["src", "main"]) {
        return false;
    }
    if folders.iter().any(|s| TEST_FOLDERS.contains(s)) {
        return true;
    }
    file.rsplit_once('.').is_some_and(|(stem, ext)| {
        language_for_extension(ext).is_some_and(|language| language.is_test_file_name(stem))
    })
}

/// A non-cryptographic generator asset whose output reaches `use_`.
pub(in crate::lang) fn weak_random_finding(
    name: &str,
    use_: &str,
    mut location: FileLocation,
    confidence: Confidence,
) -> Finding {
    location.confidence = confidence;
    location.snippet = Some(format!("{USE_PREFIX}{use_}"));
    Finding {
        direct_algorithm: None,
        provider_purl: None,
        kind: FindingKind::Asset,
        name: name.into(),
        description: format!("Predictable generator feeds {use_}"),
        properties: Some(CryptoProperties {
            asset_type: "algorithm".into(),
            oid: None,
            related_crypto_material_properties: None,
            protocol_properties: None,
            certificate_properties: None,
            algorithm_properties: Some(AlgorithmProperties {
                primitive: Some("other".into()),
                classical_security_level: Some(0),
                crypto_functions: vec!["generate".into()],
                observed_functions: true,
                ..Default::default()
            }),
        }),
        purl: None,
        location,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_security_uses() {
        assert_eq!(security_use("sessionToken"), Some("a session token"));
        assert_eq!(security_use("csrfToken"), Some("a token"));
        assert_eq!(security_use("sessionId"), Some("a session token"));
        assert_eq!(security_use("passwordResetCode"), Some("a password"));
        assert_eq!(security_use("reset_code"), Some("a token"));
        assert_eq!(security_use("ivBytes"), Some("an IV"));
        assert_eq!(security_use("secretKey"), Some("a key"));
        assert_eq!(security_use("cacheKey"), None);
        assert_eq!(security_use("key"), None);
        assert_eq!(security_use("jitter"), None);
        assert_eq!(security_use("derivative"), None);
        assert_eq!(security_sink_call("setPassword"), Some("a password"));
        assert_eq!(security_sink_call("getToken"), None);
        assert_eq!(security_generator("generateToken"), Some("a token"));
        assert_eq!(security_generator("sessionToken"), Some("a session token"));
        assert_eq!(security_generator("findKey"), None);
        assert_eq!(security_generator("isValidToken"), None);
        assert_eq!(security_generator("randomString"), None);
        assert_eq!(security_use("tokenLength"), None);
        assert_eq!(security_use("saltSize"), None);
    }

    #[test]
    fn identifiers_and_bounds_are_not_uses() {
        assert_eq!(security_use("start_nonce"), None);
        assert_eq!(security_use("nextTotpKeyId"), None);
        assert_eq!(security_use("token_range"), None);
        assert_eq!(security_use("session_id"), Some("a session token"));
        assert_eq!(security_use("sessionIds"), None);
    }

    #[test]
    fn sink_calls_need_a_store_verb_or_the_bare_noun() {
        assert_eq!(security_sink_call("decap_secret"), None);
        assert_eq!(security_sink_call("enterRecoveryAuthnCode"), None);
        assert_eq!(security_sink_call("getToken"), None);
        assert_eq!(security_sink_call("password"), Some("a password"));
        assert_eq!(security_sink_call("setNewPassword"), Some("a password"));
        assert_eq!(security_sink_call("with_salt"), Some("a salt"));
        assert_eq!(security_sink_call("tokenExpired"), None);
        assert_eq!(security_sink_call("passwordMatches"), None);
        assert_eq!(security_sink_call("token"), Some("a token"));
    }

    #[test]
    fn predicates_are_not_security_values() {
        assert_eq!(security_use("isToken"), None);
        assert_eq!(security_use("is_token"), None);
        assert_eq!(security_use("hasPassword"), None);
        assert_eq!(security_use("history_token"), Some("a token"));
    }

    #[test]
    fn test_sources() {
        assert!(is_test_source("src/test/java/p/TokenTest.java"));
        assert!(is_test_source("core/src/testFixtures/java/p/Keys.java"));
        assert!(is_test_source("tests/rest/admin/helpers.py"));
        assert!(is_test_source("pkg/test_tokens.py"));
        assert!(is_test_source("pkg/tokens_test.py"));
        assert!(is_test_source("conftest.py"));
        assert!(is_test_source("src/it/java/p/TokenIT.java"));
        assert!(!is_test_source("src/main/java/p/TokenIT.java"));
        assert!(!is_test_source("src/main/java/com/acme/test/Tokens.java"));
        assert!(!is_test_source("module/src/main/java/p/TokenTest.java"));
        assert!(is_test_source("src\\test\\java\\p\\Tokens.java"));
        assert!(is_test_source("pkg\\tests\\helpers.py"));
        assert!(!is_test_source("src\\main\\java\\p\\test\\Tokens.java"));
        assert!(!is_test_source("src/main/java/p/Tokens.java"));
        assert!(!is_test_source("pkg/attestation.py"));
        assert!(!is_test_source("src/main/java/p/Contest.java"));
    }
}
