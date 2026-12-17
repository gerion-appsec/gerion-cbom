# Quantum-safety policy

`gerion-cbom check` and the viewer evaluate the same policy, [`quantum_safe.rego`](../../policies/quantum_safe.rego), compiled to WebAssembly and shipped in the package.

## Verdicts

| Verdict | Meaning | Denied | Action |
| --- | --- | --- | --- |
| `weak` | Broken today, without a quantum computer. | yes | Replace now. |
| `quantum-vulnerable` | Sound today, breakable by a quantum computer, or below the profile's parameters. | yes | Plan the migration before `deadline`. |
| `unknown` | The algorithm is not known. | no | Review the occurrence by hand. |
| `quantum-safe` | Meets the profile. | no | None. |
| `na` | The profile does not judge it. | no | None. |

`check` exits 4 when at least one asset is denied. With `--fail-before YEAR`, only `weak` assets and those with a deadline up to `YEAR` are denied.

Rules apply in this order: unresolved assets are `unknown`, then `weak` is tested, then the profile decides.

## What is `weak`

The same in every profile:

| Asset | Weak when |
| --- | --- |
| Hash | MD2, MD4, MD5, SHA-0, SHA-1 |
| Signature | Made over MD5 or SHA-1 |
| Cipher | DES, triple DES, RC2, RC4, Blowfish |
| Password-based encryption | A JCA `PBEWith…` scheme with DES, RC2, RC4, MD2 or MD5 (`PBEWithMD5AndDES`) |
| RSA, DSA, finite-field DH | Key under 2048 bits |
| Elliptic curve | Under 224 bits |
| Random generator | Non-cryptographic, where its value becomes a secret |
| Protocol | SSL 2.0 and 3.0, `SSLv2Hello`, TLS 1.0 and 1.1, DTLS 1.0 |
| Cipher suites | An enabled suite or keyword with RC4, DES, IDEA, RC2, NULL, EXPORT, LOW, anonymous key exchange or MD5 |

HMAC-SHA-1, PBKDF2 with SHA-1 and SHA1PRNG are not `weak`: they do not depend on collision resistance.

## Profiles

| Profile | `quantum-safe` | `quantum-vulnerable` | Deadline |
| --- | --- | --- | --- |
| `default` | ML-KEM, ML-DSA, SLH-DSA, LMS/HSS, XMSS, hybrid KEMs, composite ML-DSA, also without a parameter set (`ML-KEM`). Symmetric ciphers and hashes are `na`. | Classical public-key algorithms | none |
| `nist-ir-8547` | The above, and approved ciphers and hashes of 128 bits or more | Classical public-key algorithms; 112-bit parameters such as SHA-224 | 2030 (disallowed after 2035) |
| `cnsa-2.0` | ML-KEM-1024, ML-DSA-87, LMS, XMSS, AES-256, SHA-384, SHA-512 and their HMACs, and hybrids with those parameters | Everything else, including AES-128, SHA-256 and ML-KEM-768 | 2030 for ciphers and hashes; by category for public-key algorithms |

CNSA 2.0 public-key deadlines by `--cnsa-category`:

| Category | Deadline |
| --- | ---: |
| `software-and-firmware-signing` | 2030 |
| `traditional-networking-equipment` | 2030 |
| `web-browsers-servers-and-cloud-services` (default) | 2033 |
| `operating-systems` | 2033 |
| `niche-equipment` | 2033 |
| `custom-applications-and-legacy-equipment` | 2033 |

Sources: NIST IR 8547, NIST SP 800-131A Rev. 2, NSA CNSA 2.0 (U/OO/194427-22).

## Keys, certificates and protocols

- A key or certificate takes the **worst** verdict of its algorithms and the earliest deadline among them. A certificate counts both its signature and its public key.
- A keystore is `unknown`: its contents are not read.
- A protocol gets a verdict only when it is `weak`.
- Certificate expiry is recorded in the CBOM but not judged.

## Documents from other tools

`check` accepts any CycloneDX JSON. It reads the NIST category first, then OIDs, names, families and primitives. Only top-level components are judged.

Tests: `policies/quantum_safe_test.rego`, `tests/test_check.py`.
