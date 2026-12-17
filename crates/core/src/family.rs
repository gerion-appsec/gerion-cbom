// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Algorithm family of a catalog name (`HMAC`, `SHA-3`, ...). The exporter uses it to map an
//! algorithm name onto the `CycloneDX` 1.7 cryptography registry.

// Canonical names from the CycloneDX 1.7 cryptography registry. Generic RSA
// has no registry entry: the encryption/signature scheme must be known.
pub(crate) fn family(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_uppercase();
    let base = n.split(['-', '/']).next()?;
    Some(match n.as_str() {
        s if s.starts_with("HMAC") => "HMAC",
        s if s.starts_with("SHA3-") || s.starts_with("SHAKE") => "SHA-3",
        "SHA1" | "SHA-1" => "SHA-1",
        s if ["SHA-224", "SHA-256", "SHA-384", "SHA-512"]
            .iter()
            .any(|d| s == *d || s.starts_with(&format!("{d}/"))) =>
        {
            "SHA-2"
        }
        // Without a digest, `RSA-PKCS1-1.5[-{keyLength}]` is the encryption scheme.
        s if s.strip_prefix("RSA-PKCS1-1.5").is_some_and(|rest| {
            rest.is_empty() || rest[1..].bytes().all(|b| b.is_ascii_digit())
        }) =>
        {
            "RSAES-PKCS1"
        }
        s if s.ends_with("WITHRSA") || s.starts_with("RSA-PKCS1-1.5-") => "RSASSA-PKCS1",
        s if s.starts_with("RSASSA-PSS") || s.starts_with("RSA-PSS") => "RSASSA-PSS",
        "RSASSA-PKCS1" => "RSASSA-PKCS1",
        "RSAES-PKCS1" => "RSAES-PKCS1",
        s if s.ends_with("WITHECDSA") => "ECDSA",
        s if s.ends_with("WITHDSA") => "DSA",
        "SP800-108-COUNTERKDF" => "SP800-108",
        s if s == "RSA-OAEP" || s.starts_with("RSA-OAEP-") => "RSAES-OAEP",
        s if s.starts_with("ML-KEM") => "ML-KEM",
        s if s.starts_with("ML-DSA") => "ML-DSA",
        s if s.starts_with("SLH-DSA") || s.starts_with("HASH-SLH-DSA-") => "SLH-DSA",
        s if s.starts_with("BLAKE2") => "BLAKE2",
        "AESGCM" | "AESCCM" | "AESOCB3" => "AES",
        "CHACHA20POLY1305" => "ChaCha20",
        "EDDSA" | "ED25519" | "ED448" => "EdDSA",
        "X25519" | "X448" | "XDH" => "ECDH",

        _ => match base {
            "ARGON2ID" | "ARGON2I" | "ARGON2D" => "Argon2",
            "DH" => "FFDH",
            "AES" => "AES",
            "DES" => "DES",
            "3DES" => "3DES",
            "DSA" => "DSA",
            "CMAC" => "CMAC",
            "ECDH" => "ECDH",
            "ECMQV" => "MQV",
            "HSS" | "LMS" => "LMS",
            "ECDSA" => "ECDSA",
            "ECIES" => "ECIES",
            "PBKDF2" => "PBKDF2",
            "HKDF" => "HKDF",
            "SCRYPT" => "scrypt",
            "CHACHA20" => "ChaCha20",
            "POLY1305" => "Poly1305",
            "BCRYPT" => "bcrypt",
            "KBKDF" => "SP800-108",
            "BLAKE3" => "BLAKE3",
            "CAMELLIA" => "CAMELLIA",
            "MD2" => "MD2",
            "MD4" => "MD4",
            "MD5" => "MD5",
            "SM2" => "SM2",
            "ELGAMAL" => "ElGamal",
            "SM3" => "SM3",
            "SM4" => "SM4",
            "RC2" => "RC2",
            "RC4" => "RC4",
            "RC5" => "RC5",
            "RC6" => "RC6",
            "CAST5" => "CAST5",
            "IDEA" => "IDEA",
            "ARIA" => "ARIA",
            "SEED" => "SEED",
            "SERPENT" => "Serpent",
            "BLOWFISH" => "Blowfish",
            "TWOFISH" => "Twofish",
            "WHIRLPOOL" => "Whirlpool",
            "SIPHASH" => "SipHash",
            "ASCON" => "Ascon",
            "GOST" => "GOST",
            _ => return None,
        },
    })
}
