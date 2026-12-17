# Changelog

Changes that a user can notice. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
