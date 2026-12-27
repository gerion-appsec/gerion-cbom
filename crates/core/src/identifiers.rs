// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Standard algorithm identifier tables (JWA, SSH, TLS, Noise) mapped to `CycloneDX` registry names.
//!
//! Kept language-neutral so both the Python and Java handlers reuse it. Lookups return a
//! [`StandardIdentifier`] naming the standard, the algorithm and its primitive.

/// What a standard algorithm identifier (`HS256`, `ssh-ed25519`, a TLS cipher suite) stands
/// for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StandardIdentifier {
    /// The standard the identifier comes from: `jwa`, `ssh`, `tls` or `noise`.
    pub standard: &'static str,
    /// The exported algorithm name (`HMAC-SHA-256`).
    pub algorithm: &'static str,
    /// The `CycloneDX` primitive (`mac`, `signature`, ...).
    pub primitive: &'static str,
    /// The cipher mode, when the identifier fixes one.
    pub mode: Option<&'static str>,
    /// The elliptic curve (`nist/P-256`), when the identifier fixes one.
    pub curve: Option<&'static str>,
    /// The key size in bits, when the identifier fixes one.
    pub key_bits: Option<u32>,
    /// The name to look up in the catalog for the OID and security levels; empty when the
    /// catalog has no entry.
    pub catalog_key: &'static str,
}

impl StandardIdentifier {
    const fn new(
        standard: &'static str,
        algorithm: &'static str,
        primitive: &'static str,
        catalog_key: &'static str,
    ) -> Self {
        Self {
            standard,
            algorithm,
            primitive,
            mode: None,
            curve: None,
            key_bits: None,
            catalog_key,
        }
    }

    const fn with_mode(mut self, mode: &'static str) -> Self {
        self.mode = Some(mode);
        self
    }

    const fn with_curve(mut self, curve: &'static str) -> Self {
        self.curve = Some(curve);
        self
    }

    const fn with_bits(mut self, bits: u32) -> Self {
        self.key_bits = Some(bits);
        self
    }
}

/// Look up a JWA (RFC 7518 / 8037 / 8812) algorithm identifier.
/// Does not match `"none"` — callers handling JWS must check `"none"` explicitly.
pub fn lookup_jwa(id: &str) -> Option<StandardIdentifier> {
    Some(match id {
        // JWS MACs & Signatures
        "HS256" => StandardIdentifier::new("jwa", "HMAC-SHA-256", "mac", "HMAC-SHA-256"),
        "HS384" => StandardIdentifier::new("jwa", "HMAC-SHA-384", "mac", "HMAC-SHA-384"),
        "HS512" => StandardIdentifier::new("jwa", "HMAC-SHA-512", "mac", "HMAC-SHA-512"),
        "RS256" => StandardIdentifier::new(
            "jwa",
            "RSA-PKCS1-1.5-SHA-256",
            "signature",
            "RSA-PKCS1-1.5-SHA-256",
        ),
        "RS384" => StandardIdentifier::new(
            "jwa",
            "RSA-PKCS1-1.5-SHA-384",
            "signature",
            "RSA-PKCS1-1.5-SHA-384",
        ),
        "RS512" => StandardIdentifier::new(
            "jwa",
            "RSA-PKCS1-1.5-SHA-512",
            "signature",
            "RSA-PKCS1-1.5-SHA-512",
        ),
        "PS256" => {
            StandardIdentifier::new("jwa", "RSA-PSS-SHA-256", "signature", "RSA-PSS-SHA-256")
        }
        "PS384" => {
            StandardIdentifier::new("jwa", "RSA-PSS-SHA-384", "signature", "RSA-PSS-SHA-384")
        }
        "PS512" => {
            StandardIdentifier::new("jwa", "RSA-PSS-SHA-512", "signature", "RSA-PSS-SHA-512")
        }
        "ES256" => StandardIdentifier::new(
            "jwa",
            "ECDSA-P-256-SHA-256",
            "signature",
            "ECDSA-P-256-SHA-256",
        )
        .with_curve("nist/P-256"),
        "ES384" => StandardIdentifier::new(
            "jwa",
            "ECDSA-P-384-SHA-384",
            "signature",
            "ECDSA-P-384-SHA-384",
        )
        .with_curve("nist/P-384"),
        "ES512" => StandardIdentifier::new(
            "jwa",
            "ECDSA-P-521-SHA-512",
            "signature",
            "ECDSA-P-521-SHA-512",
        )
        .with_curve("nist/P-521"),
        "ES256K" => StandardIdentifier::new(
            "jwa",
            "ECDSA-secp256k1-SHA-256",
            "signature",
            "ECDSA-SECP256K1-SHA-256",
        )
        .with_curve("secg/secp256k1"),
        "EdDSA" => StandardIdentifier::new("jwa", "Ed25519", "signature", "ED25519"),

        // JWE Key Management
        "RSA1_5" => StandardIdentifier::new("jwa", "RSA-PKCS1-1.5", "pke", "RSA"),
        "RSA-OAEP" => StandardIdentifier::new("jwa", "RSA-OAEP", "pke", "RSA-OAEP"),
        "RSA-OAEP-256" => StandardIdentifier::new("jwa", "RSA-OAEP-SHA-256", "pke", "RSA-OAEP"),
        "RSA-OAEP-384" => StandardIdentifier::new("jwa", "RSA-OAEP-SHA-384", "pke", "RSA-OAEP"),
        "RSA-OAEP-512" => StandardIdentifier::new("jwa", "RSA-OAEP-SHA-512", "pke", "RSA-OAEP"),
        "A128KW" => {
            StandardIdentifier::new("jwa", "AES-128-KeyWrap", "key-wrap", "AES-128").with_bits(128)
        }
        "A192KW" => {
            StandardIdentifier::new("jwa", "AES-192-KeyWrap", "key-wrap", "AES-192").with_bits(192)
        }
        "A256KW" => {
            StandardIdentifier::new("jwa", "AES-256-KeyWrap", "key-wrap", "AES-256").with_bits(256)
        }
        "A128GCMKW" | "A128GCM" => StandardIdentifier::new("jwa", "AES-128-GCM", "ae", "AES-128")
            .with_mode("gcm")
            .with_bits(128),
        "A192GCMKW" | "A192GCM" => StandardIdentifier::new("jwa", "AES-192-GCM", "ae", "AES-192")
            .with_mode("gcm")
            .with_bits(192),
        "A256GCMKW" | "A256GCM" => StandardIdentifier::new("jwa", "AES-256-GCM", "ae", "AES-256")
            .with_mode("gcm")
            .with_bits(256),
        "A128CBC-HS256" => StandardIdentifier::new("jwa", "AES-128-CBC", "ae", "AES-128")
            .with_mode("cbc")
            .with_bits(128),
        "A192CBC-HS384" => StandardIdentifier::new("jwa", "AES-192-CBC", "ae", "AES-192")
            .with_mode("cbc")
            .with_bits(192),
        "A256CBC-HS512" => StandardIdentifier::new("jwa", "AES-256-CBC", "ae", "AES-256")
            .with_mode("cbc")
            .with_bits(256),
        "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A192KW" | "ECDH-ES+A256KW" => {
            StandardIdentifier::new("jwa", "ECDH", "key-agree", "ECDH")
        }
        "PBES2-HS256+A128KW" => StandardIdentifier::new("jwa", "PBKDF2-SHA-256", "kdf", "PBKDF2"),
        "PBES2-HS384+A192KW" => StandardIdentifier::new("jwa", "PBKDF2-SHA-384", "kdf", "PBKDF2"),
        "PBES2-HS512+A256KW" => StandardIdentifier::new("jwa", "PBKDF2-SHA-512", "kdf", "PBKDF2"),
        _ => return None,
    })
}

/// Look up an IANA / OpenSSH algorithm identifier (ciphers, MACs, KEX, host keys).
pub fn lookup_ssh(id: &str) -> Option<StandardIdentifier> {
    Some(match id {
        // Ciphers
        "aes128-ctr" => StandardIdentifier::new("ssh", "AES-128-CTR", "block-cipher", "AES-128")
            .with_mode("ctr")
            .with_bits(128),
        "aes192-ctr" => StandardIdentifier::new("ssh", "AES-192-CTR", "block-cipher", "AES-192")
            .with_mode("ctr")
            .with_bits(192),
        "aes256-ctr" => StandardIdentifier::new("ssh", "AES-256-CTR", "block-cipher", "AES-256")
            .with_mode("ctr")
            .with_bits(256),
        "aes128-cbc" => StandardIdentifier::new("ssh", "AES-128-CBC", "block-cipher", "AES-128")
            .with_mode("cbc")
            .with_bits(128),
        "aes192-cbc" => StandardIdentifier::new("ssh", "AES-192-CBC", "block-cipher", "AES-192")
            .with_mode("cbc")
            .with_bits(192),
        "aes256-cbc" => StandardIdentifier::new("ssh", "AES-256-CBC", "block-cipher", "AES-256")
            .with_mode("cbc")
            .with_bits(256),
        "aes128-gcm@openssh.com" => StandardIdentifier::new("ssh", "AES-128-GCM", "ae", "AES-128")
            .with_mode("gcm")
            .with_bits(128),
        "aes256-gcm@openssh.com" => StandardIdentifier::new("ssh", "AES-256-GCM", "ae", "AES-256")
            .with_mode("gcm")
            .with_bits(256),
        "chacha20-poly1305@openssh.com" => {
            StandardIdentifier::new("ssh", "ChaCha20-Poly1305", "ae", "CHACHA20POLY1305")
        }
        "3des-cbc" => {
            StandardIdentifier::new("ssh", "3DES", "block-cipher", "3DES").with_mode("cbc")
        }
        "blowfish-cbc" => {
            StandardIdentifier::new("ssh", "BLOWFISH", "block-cipher", "BLOWFISH").with_mode("cbc")
        }
        "arcfour" | "arcfour128" | "arcfour256" => {
            StandardIdentifier::new("ssh", "RC4", "stream-cipher", "RC4")
        }

        // MACs
        "hmac-sha2-256" | "hmac-sha2-256-etm@openssh.com" => {
            StandardIdentifier::new("ssh", "HMAC-SHA-256", "mac", "HMAC-SHA-256")
        }
        "hmac-sha2-512" | "hmac-sha2-512-etm@openssh.com" => {
            StandardIdentifier::new("ssh", "HMAC-SHA-512", "mac", "HMAC-SHA-512")
        }
        "hmac-sha1" | "hmac-sha1-96" | "hmac-sha1-etm@openssh.com" => {
            StandardIdentifier::new("ssh", "HMAC-SHA-1", "mac", "HMAC-SHA-1")
        }
        "hmac-md5" | "hmac-md5-96" => StandardIdentifier::new("ssh", "HMAC-MD5", "mac", "HMAC-MD5"),

        // Key Exchange (KEX)
        "curve25519-sha256" | "curve25519-sha256@libssh.org" => {
            StandardIdentifier::new("ssh", "X25519", "key-agree", "X25519")
        }
        "curve448-sha512" => StandardIdentifier::new("ssh", "X448", "key-agree", "X448"),
        "ecdh-sha2-nistp256" => {
            StandardIdentifier::new("ssh", "ECDH", "key-agree", "ECDH").with_curve("nist/P-256")
        }
        "ecdh-sha2-nistp384" => {
            StandardIdentifier::new("ssh", "ECDH", "key-agree", "ECDH").with_curve("nist/P-384")
        }
        "ecdh-sha2-nistp521" => {
            StandardIdentifier::new("ssh", "ECDH", "key-agree", "ECDH").with_curve("nist/P-521")
        }
        "diffie-hellman-group1-sha1"
        | "diffie-hellman-group14-sha1"
        | "diffie-hellman-group14-sha256"
        | "diffie-hellman-group15-sha512"
        | "diffie-hellman-group16-sha512"
        | "diffie-hellman-group17-sha512"
        | "diffie-hellman-group18-sha512"
        | "diffie-hellman-group-exchange-sha1"
        | "diffie-hellman-group-exchange-sha256"
        | "diffie-hellman-group14-sha224@ssh.com"
        | "diffie-hellman-group14-sha256@ssh.com"
        | "diffie-hellman-group15-sha256@ssh.com"
        | "diffie-hellman-group15-sha384@ssh.com"
        | "diffie-hellman-group16-sha384@ssh.com"
        | "diffie-hellman-group16-sha512@ssh.com"
        | "diffie-hellman-group18-sha512@ssh.com" => {
            StandardIdentifier::new("ssh", "DH", "key-agree", "DH")
        }
        // Hybrid key exchanges, named as their TLS groups (RFC 10024): ML-KEM with a
        // classical exchange is neither on its own.
        "mlkem768x25519-sha256" => StandardIdentifier::new("ssh", "X25519MLKEM768", "kem", ""),
        "mlkem768nistp256-sha256" => StandardIdentifier::new("ssh", "SecP256r1MLKEM768", "kem", ""),
        "mlkem1024nistp384-sha384" => {
            StandardIdentifier::new("ssh", "SecP384r1MLKEM1024", "kem", "")
        }
        "sntrup761x25519-sha512" | "sntrup761x25519-sha512@openssh.com" => {
            StandardIdentifier::new("ssh", "sntrup761", "kem", "")
        }

        // Host key & signature algorithms
        "ssh-rsa" | "ssh-rsa-cert-v01@openssh.com" => StandardIdentifier::new(
            "ssh",
            "RSA-PKCS1-1.5-SHA-1",
            "signature",
            "RSA-PKCS1-1.5-SHA-1",
        ),
        "rsa-sha2-256" | "rsa-sha2-256-cert-v01@openssh.com" => StandardIdentifier::new(
            "ssh",
            "RSA-PKCS1-1.5-SHA-256",
            "signature",
            "RSA-PKCS1-1.5-SHA-256",
        ),
        "rsa-sha2-512" | "rsa-sha2-512-cert-v01@openssh.com" => StandardIdentifier::new(
            "ssh",
            "RSA-PKCS1-1.5-SHA-512",
            "signature",
            "RSA-PKCS1-1.5-SHA-512",
        ),
        "ssh-dss" | "ssh-dss-cert-v01@openssh.com" => {
            StandardIdentifier::new("ssh", "DSA", "signature", "DSA")
        }
        "ssh-ed25519" | "ssh-ed25519-cert-v01@openssh.com" => {
            StandardIdentifier::new("ssh", "Ed25519", "signature", "ED25519")
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp256-cert-v01@openssh.com" => {
            StandardIdentifier::new(
                "ssh",
                "ECDSA-P-256-SHA-256",
                "signature",
                "ECDSA-P-256-SHA-256",
            )
            .with_curve("nist/P-256")
        }
        "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp384-cert-v01@openssh.com" => {
            StandardIdentifier::new(
                "ssh",
                "ECDSA-P-384-SHA-384",
                "signature",
                "ECDSA-P-384-SHA-384",
            )
            .with_curve("nist/P-384")
        }
        "ecdsa-sha2-nistp521" | "ecdsa-sha2-nistp521-cert-v01@openssh.com" => {
            StandardIdentifier::new(
                "ssh",
                "ECDSA-P-521-SHA-512",
                "signature",
                "ECDSA-P-521-SHA-512",
            )
            .with_curve("nist/P-521")
        }
        _ => return None,
    })
}

/// Look up an IANA TLS 1.2 / 1.3 cipher-suite name (e.g. `TLS_AES_256_GCM_SHA384`,
/// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`).
pub fn lookup_tls_cipher_suite(id: &str) -> Option<StandardIdentifier> {
    if !id.starts_with("TLS_") {
        return None;
    }
    Some(match id {
        "TLS_AES_128_GCM_SHA256" => StandardIdentifier::new("tls", "AES-128-GCM", "ae", "AES-128")
            .with_mode("gcm")
            .with_bits(128),
        "TLS_AES_256_GCM_SHA384" => StandardIdentifier::new("tls", "AES-256-GCM", "ae", "AES-256")
            .with_mode("gcm")
            .with_bits(256),
        "TLS_CHACHA20_POLY1305_SHA256" => {
            StandardIdentifier::new("tls", "ChaCha20-Poly1305", "ae", "CHACHA20POLY1305")
        }
        "TLS_AES_128_CCM_SHA256" | "TLS_AES_128_CCM_8_SHA256" => {
            StandardIdentifier::new("tls", "AES-128-CCM", "ae", "AES-128")
                .with_mode("ccm")
                .with_bits(128)
        }
        _ => {
            let (_, bulk) = id.split_once("_WITH_")?;
            if bulk.starts_with("AES_128_GCM_") {
                StandardIdentifier::new("tls", "AES-128-GCM", "ae", "AES-128")
                    .with_mode("gcm")
                    .with_bits(128)
            } else if bulk.starts_with("AES_256_GCM_") {
                StandardIdentifier::new("tls", "AES-256-GCM", "ae", "AES-256")
                    .with_mode("gcm")
                    .with_bits(256)
            } else if bulk.starts_with("AES_128_CBC_") {
                StandardIdentifier::new("tls", "AES-128-CBC", "block-cipher", "AES-128")
                    .with_mode("cbc")
                    .with_bits(128)
            } else if bulk.starts_with("AES_256_CBC_") {
                StandardIdentifier::new("tls", "AES-256-CBC", "block-cipher", "AES-256")
                    .with_mode("cbc")
                    .with_bits(256)
            } else if bulk.starts_with("AES_128_CCM") {
                StandardIdentifier::new("tls", "AES-128-CCM", "ae", "AES-128")
                    .with_mode("ccm")
                    .with_bits(128)
            } else if bulk.starts_with("AES_256_CCM") {
                StandardIdentifier::new("tls", "AES-256-CCM", "ae", "AES-256")
                    .with_mode("ccm")
                    .with_bits(256)
            } else if bulk.starts_with("CHACHA20_POLY1305_") {
                StandardIdentifier::new("tls", "ChaCha20-Poly1305", "ae", "CHACHA20POLY1305")
            } else if bulk.starts_with("3DES_EDE_CBC_") {
                StandardIdentifier::new("tls", "3DES", "block-cipher", "3DES").with_mode("cbc")
            } else if bulk.starts_with("RC4_128_") {
                StandardIdentifier::new("tls", "RC4", "stream-cipher", "RC4")
            } else {
                return None;
            }
        }
    })
}

/// The key exchange, cipher and hash of a Noise protocol name
/// (`Noise_XX_25519_ChaChaPoly_SHA256`, Noise specification section 8). `None` unless every
/// part of the name is known.
pub fn lookup_noise(id: &str) -> Option<[StandardIdentifier; 3]> {
    let parts: Vec<&str> = id.strip_prefix("Noise_")?.split('_').collect();
    let [pattern, exchange, cipher, hash] = parts.as_slice() else {
        return None;
    };
    // A pattern is its letters, with `1` for a deferred one, then optional `+`-joined modifiers (`XXpsk3`).
    let split = pattern
        .find(|c| !matches!(c, 'N' | 'K' | 'X' | 'I' | '1'))
        .unwrap_or(pattern.len());
    let (letters, modifiers) = pattern.split_at(split);
    if !matches!(letters.len(), 1..=4)
        || letters.starts_with('1')
        || !modifiers
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '+')
    {
        return None;
    }
    let exchange = match *exchange {
        "25519" => StandardIdentifier::new("noise", "X25519", "key-agree", "X25519"),
        "448" => StandardIdentifier::new("noise", "X448", "key-agree", "X448"),
        "secp256k1" => StandardIdentifier::new("noise", "ECDH", "key-agree", "ECDH")
            .with_curve("secg/secp256k1"),
        _ => return None,
    };
    let cipher = match *cipher {
        "ChaChaPoly" => {
            StandardIdentifier::new("noise", "ChaCha20-Poly1305", "ae", "CHACHA20POLY1305")
        }
        "AESGCM" => StandardIdentifier::new("noise", "AES-256-GCM", "ae", "AES-256")
            .with_mode("gcm")
            .with_bits(256),
        _ => return None,
    };
    let hash = match *hash {
        "SHA256" => StandardIdentifier::new("noise", "SHA-256", "hash", "SHA-256"),
        "SHA512" => StandardIdentifier::new("noise", "SHA-512", "hash", "SHA-512"),
        "BLAKE2s" => StandardIdentifier::new("noise", "BLAKE2S-256", "hash", "BLAKE2S-256"),
        "BLAKE2b" => StandardIdentifier::new("noise", "BLAKE2B-512", "hash", "BLAKE2B-512"),
        _ => return None,
    };
    Some([exchange, cipher, hash])
}

/// Look up any standard JWA, SSH, or TLS algorithm identifier string.
pub fn lookup_standard_identifier(id: &str) -> Option<StandardIdentifier> {
    lookup_jwa(id)
        .or_else(|| lookup_ssh(id))
        .or_else(|| lookup_tls_cipher_suite(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_names_split_into_their_algorithms() {
        let names = |id| lookup_noise(id).map(|parts| parts.map(|p| p.algorithm));
        assert_eq!(
            names("Noise_XX_25519_ChaChaPoly_SHA256"),
            Some(["X25519", "ChaCha20-Poly1305", "SHA-256"])
        );
        assert_eq!(
            names("Noise_IKpsk2_448_AESGCM_BLAKE2b"),
            Some(["X448", "AES-256-GCM", "BLAKE2B-512"])
        );
        assert_eq!(
            names("Noise_X1X_25519_AESGCM_SHA512"),
            Some(["X25519", "AES-256-GCM", "SHA-512"])
        );
        for id in [
            "Noise",
            "Noise_XX",
            "Noise_XX_25519_ChaChaPoly",
            "Noise_XX_25519_ChaChaPoly_SHA256_extra",
            "Noise_level_25519_ChaChaPoly_SHA256",
            "Noise_XX_25519_ROT13_SHA256",
            "noise_XX_25519_ChaChaPoly_SHA256",
        ] {
            assert_eq!(names(id), None, "{id}");
        }
    }

    #[test]
    fn jwa_identifiers_map_to_registry_names() {
        assert_eq!(
            lookup_jwa("RS256").map(|s| s.algorithm),
            Some("RSA-PKCS1-1.5-SHA-256")
        );
        assert_eq!(
            lookup_jwa("ES256K").map(|s| (s.algorithm, s.curve)),
            Some(("ECDSA-secp256k1-SHA-256", Some("secg/secp256k1")))
        );
        assert_eq!(
            lookup_jwa("HS512").map(|s| s.algorithm),
            Some("HMAC-SHA-512")
        );
        assert_eq!(lookup_jwa("EdDSA").map(|s| s.algorithm), Some("Ed25519"));
        assert_eq!(lookup_jwa("none"), None);
    }

    #[test]
    fn ssh_identifiers_map_to_registry_names() {
        assert_eq!(
            lookup_ssh("aes256-ctr").map(|s| (s.algorithm, s.mode, s.key_bits)),
            Some(("AES-256-CTR", Some("ctr"), Some(256)))
        );
        assert_eq!(
            lookup_ssh("hmac-sha2-256").map(|s| s.algorithm),
            Some("HMAC-SHA-256")
        );
        assert_eq!(
            lookup_ssh("ecdh-sha2-nistp256").map(|s| (s.algorithm, s.curve)),
            Some(("ECDH", Some("nist/P-256")))
        );
        assert_eq!(
            lookup_ssh("curve25519-sha256").map(|s| s.algorithm),
            Some("X25519")
        );
        assert_eq!(
            lookup_ssh("mlkem768x25519-sha256").map(|s| (s.algorithm, s.primitive)),
            Some(("X25519MLKEM768", "kem"))
        );
        assert_eq!(
            lookup_ssh("rsa-sha2-512").map(|s| s.algorithm),
            Some("RSA-PKCS1-1.5-SHA-512")
        );
    }

    #[test]
    fn tls_cipher_suites_map_to_registry_names() {
        assert_eq!(
            lookup_tls_cipher_suite("TLS_AES_256_GCM_SHA384").map(|s| s.algorithm),
            Some("AES-256-GCM")
        );
        assert_eq!(
            lookup_tls_cipher_suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").map(|s| s.algorithm),
            Some("AES-128-GCM")
        );
        assert_eq!(
            lookup_tls_cipher_suite("TLS_CHACHA20_POLY1305_SHA256").map(|s| s.algorithm),
            Some("ChaCha20-Poly1305")
        );
    }
}
