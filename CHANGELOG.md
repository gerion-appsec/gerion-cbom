# Changelog

Changes that a user can notice. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- No two components share a name. A block cipher's name carries its mode, and its padding where the CycloneDX registry has room for one: `3DES-CBC`, `3DES-CTR`, `AES-256-CBC-PKCS5`, `AES-CBC-NoPadding`. Fernet's cipher is `AES-128-CBC-PKCS7`.
- RSA encryption with PKCS #1 v1.5 padding is `RSA-PKCS1-1.5`, the registry name, from JCA strings, Bouncy Castle, Spring Security, pyca, PyCryptodome and JOSE alike.
- JCA and X.509 ECDSA signatures name the digest only: `SHA256withECDSA` is `ECDSA-SHA-256`, with the curve added when the key gives it. They were reported on a guessed curve, `ECDSA-P-256-SHA-256`, whatever the key.
- JCA signature names that the catalog does not list use the registry spelling: `SHA3-256withECDSA` is `ECDSA-SHA3-256`, `SHA256withDSA` is `DSA-SHA-256`.
- `check` classifies `ML-KEM` and `ML-DSA` without a parameter set as quantum-safe, except with `--profile cnsa-2.0`, and `PBEWithMD5AndDES` and the other JCA password-based schemes with DES, RC2, RC4, MD2 or MD5 as weak.

### Fixed

- `XDH`, the JCA name of X25519 and X448 key agreement, and `ECMQV` are classical key agreement, and `check` reports them as quantum-vulnerable instead of unknown.
- A cipher that `Cipher(algorithms.AES(key), modes.CBC(iv))` or a Bouncy Castle wrapper (`new CBCBlockCipher(new AESEngine())`) takes is reported once, with its mode. The CTR, OFB and CFB wrappers of Bouncy Castle are recognised.
- pyca `private_key.sign(data, ec.ECDSA(hashes.SHA256()))` is one signature with its digest and the key's curve, `ECDSA-P-384-SHA-256`.
- A project's own class named like a JOSE algorithm enum (`KeyAlgorithm.EC_BC`) reports nothing; only JJWT's and Spring Security's are read.
- JCA names that were unknown or misread: `HSS/LMS`, `SHA256withECDSAinP1363Format`, `SHA512/256withRSA`, `SHA256withRSA/PSS`, `HmacSHA512/256`, `AESCMAC`, `HmacRIPEMD160`, `HmacPBESHA256`, `BLAKE2B-256`, `GOST3411`, `SipHash`, `ECDHC`, `SunTls12Prf`.
- SHA-512/256 from `hashes.SHA512_256()` and `hashlib.new("sha512_256")`; the second was not reported at all.
- AES with a key size and no mode, or a mode without a NIST OID such as CTR, has the AES OID. It had the OID of AES-CBC with that key size.
- `ECDH` without a curve no longer states a 256-bit size, and ChaCha20 and Poly1305 on their own no longer carry the OID of ChaCha20-Poly1305.

## [0.7.0] - 2026-12-17

### Changed

- **Breaking:** CycloneDX 1.7 is the default output. Pass `--spec-version 1.6`, or `spec_version="1.6"` in Python, for the previous one.
- Elliptic-curve algorithms and keys carry their curve in the name: `EC-P-256`, `ECDSA-P-384`, `EC-secp256k1`. A plain `EC` is on an unknown curve. Their `bom-ref` changes too, so comparing a new CBOM with an older one shows these as replaced.
- Two spellings of one algorithm are one component: AES-GCM with and without `NoPadding`, and RSA-OAEP from a JCA string or a JOSE constant.
- `check` needs wasmtime 51.

### Added

- Wheels for Linux, macOS and Windows. One wheel per platform serves Python 3.12 and later.

### Removed

- **Breaking:** the deprecated `--cbomkit-compat` option and the `cbomkit_compat` argument of `scan_directory`.
- **Breaking:** the deprecated Rust modules `orchestrator`, `lib_catalog` and `scanners`, the functions `execute_scan_with_options` and `scan_version`, and the type `ViewerProfile`. Use `scan_with_options`.

### Fixed

- A generated RSA, DSA or DH key is reported once. It also appeared with the size repeated, as `RSA-2048-2048`.
- A declared key (`KeyPair pair = generator.generateKeyPair()`) is no longer a second key.
- PBKDF2 through `SecretKeyFactory` is reported once, as a key derivation function.
- A cipher takes the size of its key everywhere: `AES-256-GCM`, not also `AES-GCM`.
- Elliptic-curve keys generated in Python have the primitive `pke` instead of `other`.
- Values are followed through field initialisers, `final` fields set by several constructors, and Kotlin primary constructors.
- Named, default and `vararg` arguments of Kotlin functions reach the right parameter.
- A constructor reference (`Hasher::new`) counts as a caller that may pass any value, so the unresolved asset stays.
- Java `long` literals (`8L`) are read as integers.
- `check` no longer says that a key for an approved symmetric cipher is linked to a post-quantum algorithm.
- `check` and the viewer rate `kotlin.random.Random` as `weak`. The packaged policy was older than its source.
- The viewer fits narrow screens without scrolling sideways.
