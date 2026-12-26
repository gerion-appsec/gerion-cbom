# Detection in Java and Kotlin

Files: `.java` and `.kt`. Kotlin scripts (`.kts`) are not scanned. Java and Kotlin follow the same rules and are resolved together, so each can use constants and methods of the other.

A rule applies only to the real library class: imported by name, by wildcard, or written fully qualified. A project class with the same name reports nothing.

## Contents

- [JCA and JCE](#jca-and-jce)
- [How values are followed](#how-values-are-followed)
- [Libraries](#libraries)
- [Predictable random generators](#predictable-random-generators)
- [What is not reported](#what-is-not-reported)
- [Kotlin specifics](#kotlin-specifics)

## JCA and JCE

| Code | Result |
| --- | --- |
| `Cipher.getInstance("AES/GCM/NoPadding")` | `AES-GCM`, with mode and padding |
| `Signature.getInstance("SHA256withRSA")` | `RSA-PKCS1-1.5-SHA-256` |
| `KeyGenerator` for `AES`, then `init(256)` and `generateKey()` | `AES-256` and a linked 256-bit `secret-key` |
| `new RSAPublicKeySpec(n, e)`, `new DHParameterSpec(p, g)` | `RSA`, `DH`: the algorithm the specification belongs to |
| `KeyStore.getInstance("PKCS12")` | Keystore `PKCS12` |
| `SSLContext.getInstance("TLSv1.2")` | Protocol `TLSv1.2` |
| `MessageDigest.getInstance(f ? "SHA-256" : "MD5")` | Both, with confidence 0.4 |
| `Cipher.getInstance(name)` with an unknown `name` | [`unresolved-cipher`](../cbom-format.md#unresolved-assets) |

Operations on the returned object (`init`, `digest`, `sign`) are added as occurrences and crypto functions. An algorithm name that the catalog does not know is kept as written, with primitive `unknown`. Provider names such as `BC` or `SunJCE` are not algorithms.

## How values are followed

An algorithm name does not have to be a literal at the call.

| Source of the value | Followed when |
| --- | --- |
| Constant, in any file | `static final`, or a Kotlin `val`, `const val`, `object` or `companion object` member |
| Field | `private` or `final`, with exactly one value |
| Method or constructor parameter | Every project call site is read, through at most 3 calls |
| Method result | Every `return` is a literal or a constant |
| Static wrapper around a JCA factory | Its signature is unambiguous |
| Enum entry name | `E.X.name()`, `E.X.toString()`, `"Hmac" + E.X`, and `E.X.name` in Kotlin, unless `toString()` is overridden |

```java
private Cipher open(String name) throws Exception {
    return Cipher.getInstance(name);        // AES-GCM, "called from <file>:<line>"
}

void run() throws Exception {
    open("AES/GCM/NoPadding");              // AES-GCM, "reaches <file>:<line>"
}
```

Values that arrive through a call have confidence 0.4 and are reported at every call site that supplies them. A value that does not fit the factory is dropped (`"AES"` in `MessageDigest.getInstance`).

**The unresolved asset stays** next to the known values when other values are possible:

- the method or constructor is `public` or `protected`;
- a caller passes something that cannot be resolved;
- a call of the same method name has an unknown receiver;
- there is a method or constructor reference (`this::open`, `C::new`);
- more than 8 distinct values reach the call.

## Libraries

| Library | What is read |
| --- | --- |
| Bouncy Castle | Engines, digests, modes, signers, key pair generators and their parameters, including Keccak, RIPEMD-160, BLAKE2, SM3, SM4, Twofish, Serpent, Camellia, Salsa20 and ChaCha20 |
| Android Keystore | `KeyProperties` constants. `KeyGenParameterSpec.Builder` and `KeyProtection.Builder`: algorithm, size, mode, padding, curve and digests |
| AndroidX Security | `MasterKey`, `MasterKeys`, `EncryptedSharedPreferences`, `EncryptedFile` and their schemes |
| JJWT, jose4j, Nimbus JOSE+JWT, Auth0 java-jwt | JWA identifiers, signers, encrypters and key generators, and Nimbus algorithm families (`JWSAlgorithm.Family.EC` is `ECDSA`, without a hash or a curve). The `none` algorithm is [recorded as a property](../cbom-format.md#scan-coverage) |
| OkHttp | `CertificatePinner` hashes, `TlsVersion`, `ConnectionSpec`, `CipherSuite` |
| Apache HttpClient 4 and 5, Netty, `HttpsURLConnection` | [TLS](files-and-tls.md#tls-configuration) connections: `SSLConnectionSocketFactory`, `SslContextBuilder`, `SslContext.newHandler`, `SslHandler`, `setSSLSocketFactory` |
| Okio | Hashes and HMACs on `ByteString`, `Buffer`, `HashingSink` and `HashingSource` |
| Google Tink | `KeyTemplates`, key manager templates, `KeysetHandle.generateNew` |
| Spring Security Crypto, Apache Shiro | Password encoders, ciphers and hash services |
| liboqs-java | Post-quantum KEMs and signatures |
| XML Digital Signature, OpenSAML, WebAuthn4J | Algorithm identifiers |
| kotpass | Cipher engines and Argon2 variants with their parameters |

Other libraries are [recognised from imports](../../../README.md#supported-languages-and-libraries) only. They become a `library` component without algorithms.

## Predictable random generators

`java.util.Random`, `ThreadLocalRandom`, `SplittableRandom`, `Math.random()`, `kotlin.random.Random` and commons-lang `RandomStringUtils` are reported **only when the value becomes a key, IV, salt, nonce, token or password**.

```java
String sessionToken = "" + new Random().nextInt();   // reported, weak
int delay = new Random().nextInt(500);               // not reported
```

| A security use is | Examples |
| --- | --- |
| An assignment to a name for a secret | `sessionToken`, `resetCode`, `ivBytes` |
| An argument of a crypto API with that role | `new IvParameterSpec(x)`, `new SecretKeySpec(x, …)` |
| A call that stores a secret | `setPassword(x)`, `saveToken(x)` |
| The return of a method named for one | `generateToken()` |

- The value is followed through local variables, string and byte conversions, concatenation, and one method call.
- It is not followed through arithmetic, conditions or comparisons.
- Names that describe a secret without being one do not count: `tokenLength`, `keyId`, `isValidToken`.
- Test sources are excluded: `src/test/`, `test/` and `tests/` directories, `*Test.java`, `*Tests.kt`, `*IT.java`, `*Spec.kt` and similar. A path under `src/main/` is never a test.
- Suppress one with `@SuppressFBWarnings("PREDICTABLE_RANDOM")`, `@SuppressWarnings("java:S2245")` or `@Suppress("kotlin:S2245")`.
- The static `RandomStringUtils` methods of commons-lang3 are secure from version 3.16. The version is read from the build files. If it is unknown, the finding says so.

This rule is narrow on purpose. To audit every use of a weak generator, add Sonar S2245.

## What is not reported

| Code | Why |
| --- | --- |
| `private Cipher cipher;`, a parameter, a return type, a cast, `instanceof` | Names a type without using it |
| `"RS256".equals(alg)`, `case "MD5":` | Only compares a name |
| `mock(Cipher.class)`, `@Mock` fields, Mockito and MockK stubbing and verification blocks | Test double |
| `enum OtpAlgorithm { SHA1, SHA256 }` and references to its entries | The application's own name for a choice. The algorithm is reported where a crypto API receives it |
| `KeyAlgorithm.EC`, `MacAlgorithm.HS256` from a class that is not JJWT's or Spring Security's | The same class names as the libraries' algorithm enums, without their import |
| Imports of packages declared in the scanned project | The project itself, not a library |

A declaration with an initialiser is a use and is reported.

## Kotlin specifics

A Kotlin file gives the same assets as its Java translation. These idioms are understood:

| Idiom | Example |
| --- | --- |
| Named, default, `vararg` and trailing-lambda arguments | `digest(name = "MD5")` |
| String templates with known parts | `"$ALGORITHM/$MODE/NoPadding"` |
| `if` and `when` as values | Each branch is reported |
| Property access for getters and setters | `pair.private`, `engine.enabledProtocols = arrayOf("TLSv1.3")` |
| Scope functions: `apply`, `run`, `with`, `also`, `let` | `SSLParameters().apply { protocols = arrayOf("TLSv1.3") }` |
| Top-level functions and constants, seen from Java | `FooKt.DIGEST`, `@file:JvmName` |

Not resolved:

- a top-level constant of another file in the same package, used without an import;
- calls inside a lambda whose receiver is unknown;
- the result of `run`, `with` and `let`;
- an enum-typed parameter read with `.name`.

Tests: `tests/test_semantic.py`, `tests/test_value_tracking.py`, `tests/test_kotlin.py`, `tests/test_kotlin_receivers.py`, `tests/test_jvm_platform.py`, `tests/test_jvm_precision.py`, `tests/test_jvm_enum_names.py`, `tests/test_jvm_kotpass.py`.
