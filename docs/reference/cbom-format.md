# CBOM format

The output is a [CycloneDX](https://cyclonedx.org/specification/overview/) 1.7 or 1.6 JSON document. This page covers what gerion-cbom writes in it.

## Components

There is **one component per distinct asset**. Every place where the asset appears is an entry in `evidence.occurrences`.

| `cryptoProperties.assetType` | Asset | `bom-ref` |
| --- | --- | --- |
| `algorithm` | Algorithm, or an [unresolved](#unresolved-assets) one | `crypto/algorithm/<name>[@<oid>]` |
| `related-crypto-material` | Key, keystore or TLS credential | `crypto/<type>/<name>` |
| `certificate` | Certificate read from a file, or loaded or built in code | `crypto/certificate/<name>` |
| `protocol` | TLS, SSL or DTLS | `crypto/protocol/<name>` |
| none (`type` is `library`) | Crypto library | the unversioned PURL |

`bom-ref` values are unique and stable for the same tree. A collision gets the suffix `-2`, `-3` and so on. Long names are shortened with a hash. Use `bom-ref` as an identifier and do not parse it.

### Occurrences

| Field | Content |
| --- | --- |
| `location` | Path relative to the scanned root, with `/` separators. For a single-file scan, the file name. |
| `line` | 1-based line. |
| `offset` | Byte column. |
| `symbol` | The API or reader, such as `Cipher.getInstance` or `certificate file`. |
| `additionalContext` | The matched source text, or how the value got there (`reaches <file>:<line>`). |

### Confidence

`evidence.identity[].confidence` is the strongest observation of the asset.

| Value | Meaning |
| ---: | --- |
| 1.0 | Written at that place. |
| 0.8 | Resolved through a constant, binding or attribute. |
| 0.6 | A configuration default that a deployment can override. |
| 0.4 | Inferred: through a method call, one branch of a conditional, or an unresolved call. |

### Algorithms

| Field in `algorithmProperties` | Content |
| --- | --- |
| `primitive` | `block-cipher`, `hash`, `signature`, `kem`, `mac`, `drbg`, `unknown` and so on. Key wrapping is `key-wrap` in 1.7 and `other` in 1.6. |
| `cryptoFunctions` | Operations seen in the code. If none was seen, the algorithm's capabilities. |
| `parameterSetIdentifier`, `mode`, `padding` | When the code states them. |
| `algorithmFamily`, `ellipticCurve` (1.7), `curve` (1.6) | CycloneDX registry values. |
| `classicalSecurityLevel` | Classical strength in bits. 0 for broken algorithms. |
| `nistQuantumSecurityLevel` | NIST category, 1 to 5. 0 for classical public-key algorithms. |

Names follow the CycloneDX cryptography registry, in its spelling, and include what is known: `AES-128-GCM`, `RSA-PKCS1-1.5-SHA-256`, `RSA-PSS-SHA-256`, `DSA-SHA-1`, `ChaCha20`, `Twofish-CBC`, `x25519`. A hybrid key exchange has the name of its TLS group, `X25519MLKEM768`, also when SSH negotiates it. Two components never share a name, so a name states what tells two uses apart:

- A block cipher carries its mode, and its padding where the registry has room for one: `3DES-CBC`, `AES-256-CBC-PKCS5`, `AES-CBC-NoPadding`. A padding the code does not state is left out of the name, and uses whose paddings differ under one name (`3DES-CBC`) give the component no `padding`.
- RSA encryption carries its scheme: `RSA-OAEP-SHA-256`, `RSA-PKCS1-1.5`. A plain `RSA` states none.
- Elliptic-curve names carry the curve when it is known: `EC-P-256`, `ECDSA-P-256-SHA-256`, `EC-secp256k1`. A plain `EC` is on an unknown curve. A JCA or X.509 signature name states only the digest (`SHA256withECDSA` is `ECDSA-SHA-256`); the curve is added when the key gives it.

`Fernet` is reported as its two parts, `AES-128-CBC-PKCS7` and `HMAC-SHA-256`.

### Keys and other material

`relatedCryptoMaterialProperties` has `type` (`key`, `private-key`, `public-key`, `secret-key`, `credential`, or `other` for keystores), `size`, `format` and `algorithmRef`.

A key is named after its algorithm, its size when known, and its type: `RSA-2048-private-key`, `RSA-2048-public-key`, `AES-256-secret-key`, `EC-P-256-private-key`. A private and a public key are never one name, nor a key and its algorithm. The same key read from a file and generated in code are two components, because `format` differs.

A key links to the algorithm it was created with. Without that evidence, it links to the nearest compatible algorithm in the same file, with confidence 0.4. A key with no compatible algorithm is still reported, without a link.

Files are covered in [Files and TLS](detection/files-and-tls.md).

### Libraries

One component per PURL, with every import as an occurrence. `version` and a versioned `purl` are added when the [manifests](detection/files-and-tls.md#library-versions) pin exactly one version.

## Unresolved assets

A crypto call whose algorithm cannot be determined from the source is reported, not dropped.

```java
Cipher.getInstance(config.get("alg"))   // unresolved-cipher
```

The component is named `unresolved-<role>`, has confidence 0.4, the argument's source text in `additionalContext`, and the property `gerion:cbom:unresolved` = `true`. Its policy verdict is always `unknown`.

| Call | Name |
| --- | --- |
| `Cipher.getInstance` | `unresolved-cipher` |
| `MessageDigest.getInstance`, `hashlib.new`, pyca `hashes.Hash` | `unresolved-hash` |
| `Mac.getInstance` | `unresolved-mac` |
| `Signature.getInstance` | `unresolved-signature` |
| `KeyGenerator.getInstance`, `KeyPairGenerator.getInstance` | `unresolved-key-generator`, `unresolved-key-pair-generator` |
| `KeyFactory.getInstance`, `SecretKeyFactory.getInstance` | `unresolved-key-factory`, `unresolved-secret-key-factory` |
| `KeyAgreement.getInstance` | `unresolved-key-agreement` |
| `SecureRandom.getInstance` | `unresolved-random` |
| `AlgorithmParameters.getInstance` | `unresolved-algorithm-parameters` |
| `SSLContext.getInstance`, TLS settings with a placeholder | `unresolved-protocol` |
| Keystore type with a placeholder in configuration | `unresolved-keystore` |

An unresolved asset can appear next to resolved ones for the same call. That means some values are known and others may exist.

Not reported as unresolved: `KeyStore.getInstance` with a computed type, `hmac.new` with a computed digest (reported as `HMAC`), and PyCryptodome ciphers with a computed mode (reported without the mode).

## Dependency graph

| From | Edge | To |
| --- | --- | --- |
| Application `app:<name>` | `dependsOn` | every component |
| Library | `provides` | algorithms and protocols used through its import |
| Key | `dependsOn` | its algorithm |
| Certificate | `dependsOn` | its signature algorithm and public key |
| TLS credential | `dependsOn` (1.6), `relatedCryptographicAssets` (1.7) | the certificate and private key it loads |

Every reference resolves inside the document.

## Metadata

`metadata.component` is the scanned application. Its `version` comes from `pyproject.toml` or `pom.xml`. Repository scans add the URL in `externalReferences` and the commit in `pedigree.commits`.

### Scan coverage

In `metadata.properties`:

| Property | Content |
| --- | --- |
| `gerion:cbom:files-scanned` | Source files parsed without errors. |
| `gerion:cbom:files-failed` | Source files with errors. Recovered findings are kept. |
| `gerion:cbom:walk-errors` | Paths that could not be read, or exceeded the size limit. |
| `gerion:cbom:scan-error` | One message per problem. |
| `gerion:cbom:jws-none` | A JWT or JWS call that uses the `none` algorithm. |
| `gerion:cbom:jws-unverified` | A JWT decoded without verifying its signature. |

The last two are security problems with no algorithm to attach to, so they are **not** components and `check` does not deny them. Look for them separately.

### Component properties

| Property | Content |
| --- | --- |
| `gerion:cbom:unresolved` | `true` on unresolved assets. |
| `gerion:cbom:material-kind` | `keystore` on keystores. |
| `gerion:cbom:cipher-string` | An OpenSSL cipher string as written, when it has keywords or exclusions. |

## Reproducible output

With `SOURCE_DATE_EPOCH` set, two scans of the same tree are byte-identical on any machine: the timestamp is fixed and the serial number is derived from the content. Without it, only the timestamp and serial number change.

## Data that is never written

Key bytes, private values and passwords never reach the output. Keys are decoded in memory to read their type and size.

Tests: `tests/test_cbom_export.py`, `tests/test_semantic.py`, `tests/test_recursive.py`, `tests/test_material.py`, `crates/core/tests/exporter.rs`.
