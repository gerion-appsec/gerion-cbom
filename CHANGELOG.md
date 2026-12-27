# Changelog

Changes that a user can notice. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.10.0] - 2026-12-27

### Changed

- **Breaking:** a key whose code does not say its algorithm, such as one loaded with `load_pem_private_key`, is named by its type alone (`private-key`) and links to no algorithm. It took the name of the nearest compatible algorithm in the file, with confidence 0.4, which could be another key's. Comparing a new CBOM with an older one shows these keys as replaced.

### Added

- Kotlin: Auth0 `Algorithm.RSA256(…)` and the other factories, as in Java.
- Java and Kotlin: Nimbus algorithm families (`JWSAlgorithm.Family.EC`), as the algorithm without a hash or a curve.
- Java and Kotlin: `DHParameterSpec` and the RSA, EC, DSA and DH key specifications, as their algorithm.
- Java and Kotlin: TLS opened through Apache HttpClient 4 and 5, Netty (also as gRPC repackages it) and `HttpsURLConnection`, with the versions the call lists as strings or library constants. Apache HttpClient and Netty are recognised as libraries when their TLS classes are imported.
- Python: pyca certificates that are loaded or built (`x509.load_pem_x509_certificate`, `x509.CertificateBuilder`), as an `X.509` certificate, and `x509.random_serial_number`, as `os.urandom`, which it draws from.
- Python: pyca Ed25519, Ed448, X25519 and X448 key classes in a table that maps names to them.
- Python: SSH, JWA and TLS identifiers written as bytes (`b"ssh-ed25519"`) or as the default of a parameter, the latter with confidence 0.6.
- Python: the `ecdsa` library (keys, curve, signatures and ECDH) and TLS credentials of gRPC (`grpc.ssl_channel_credentials`, `grpc.ssl_server_credentials`).
- Python: Noise protocol names (`"Noise_XX_25519_ChaChaPoly_SHA256"`), as their key exchange, cipher and hash.

### Fixed

- Keys of algorithms whose registry name differs from the library's, such as pyca's `X25519PrivateKey.generate()`, link to their own algorithm.
- Java and Kotlin: a key taken from a known pair (`PrivateKey key = pair.getPrivate()`) links to the algorithm of that pair, with its confidence.
- Java and Kotlin: constructing a project class that shares its name with one of the JCA, Bouncy Castle or Spring Security, such as an own `SecureRandom`, `AESEngine` or `BCryptPasswordEncoder`, reports nothing. The constructor was matched by its bare name, whatever the file imported or declared.
- Java and Kotlin: `new java.security.SecureRandom()` and, in Kotlin, `SecureRandom` imported under an alias are reported.
- Kotlin: a value cast to a class (`(x as SSLSocket).enabledProtocols = arrayOf("TLSv1.2")`) is read as that class, as in Java.

## [0.9.0] - 2026-12-18

### Added

- A GitHub Action, [gerion-cbom-action](https://github.com/gerion-appsec/gerion-cbom-action), runs the scan and the check in a workflow and uploads the SARIF report to code scanning. The [CI guide](docs/guides/ci.md) uses it.

### Changed

- **Breaking:** the algorithms whose OID is corrected below get a new `bom-ref`, because an algorithm's `bom-ref` holds its OID. Comparing a new CBOM with an older one shows them as replaced.

### Fixed

- Blowfish has the OID of its cryptlib arc, `1.3.6.1.4.1.3029.1.1`. Twofish has no OID, because none is registered. Blowfish had `1.3.6.1.4.1.3029.1.2`, a different cryptlib arc, and Twofish had `1.3.6.1.4.1.3029.1.2.1`, which is cryptlib's ElGamal.
- Algorithm OIDs name the algorithm they are attached to:
  - Skipjack is `2.16.840.1.101.2.1.1.4`, not Triple DES's OIW OID.
  - Serpent is `1.3.6.1.4.1.11591.13.2`, not the Tiger/192 hash's.
  - ECMQV is `1.3.132.1.13`, `id-ecMQV`.
  - AES-GCM-SIV keeps the AES arc instead of taking AES-GCM's OID.
  - RC6, XSalsa20, ECIES, HKDF, bcrypt, Argon2, KBKDF and the SunEC and SunJCE providers have no OID. Each carried another algorithm's OID, a digest variant its name does not state, or an unregistered arc.

## [0.8.0] - 2026-12-17

### Changed

- **Breaking:** asset names follow the CycloneDX cryptography registry more closely and no two components share one, as the entries below describe. An algorithm's `bom-ref` changes with its name, so comparing a new CBOM with an older one shows these algorithms as replaced.
- A key's name always states its type: `RSA-2048-private-key`, `RSA-2048-public-key`, `AES-256-secret-key`. A key of known size was named like its algorithm (`RSA-2048`), so a private key, a public key and the algorithm could share one name.
- Names use the spelling of the CycloneDX cryptography registry: `ChaCha20`, `Poly1305`, `Blowfish`, `Twofish`, `BLAKE2b-256`, `Whirlpool`, `ElGamal`, `x25519`, `x448`. RSASSA-PSS without a digest is `RSA-PSS`.
- A pyjwt call whose algorithm is chosen at runtime gives `unresolved-signature`, like every other unresolved choice, instead of `JWS`.
- No two components share a name. A block cipher's name carries its mode, and its padding where the CycloneDX registry has room for one: `3DES-CBC`, `3DES-CTR`, `AES-256-CBC-PKCS5`, `AES-CBC-NoPadding`. Fernet's cipher is `AES-128-CBC-PKCS7`.
- RSA encryption with PKCS #1 v1.5 padding is `RSA-PKCS1-1.5`, the registry name, from JCA strings, Bouncy Castle, Spring Security, pyca, PyCryptodome and JOSE alike.
- JCA and X.509 ECDSA signatures name the digest only: `SHA256withECDSA` is `ECDSA-SHA-256`, with the curve added when the key gives it. They were reported on a guessed curve, `ECDSA-P-256-SHA-256`, whatever the key.
- JCA signature names use the registry spelling: `SHA3-256withECDSA` is `ECDSA-SHA3-256`, `SHA1withDSA` is `DSA-SHA-1`.
- `check` classifies `ML-KEM` and `ML-DSA` without a parameter set as quantum-safe, except with `--profile cnsa-2.0`, and `PBEWithMD5AndDES` and the other JCA password-based schemes with DES, RC2, RC4, MD2 or MD5 as weak.

### Fixed

- The SSH hybrid key exchanges `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` are reported as hybrids, `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. The first was reported as ML-KEM-768 alone, and the other two were missing. `curve448-sha512` and the Diffie-Hellman groups 15 and 17 are recognised.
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
