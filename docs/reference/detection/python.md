# Detection in Python

Files: `.py`. Imports and aliases are resolved, so a local module or variable named like a crypto library reports nothing. Names that arrive through `from module import *` are not resolved: only the library is reported.

## APIs

| Library | What is read |
| --- | --- |
| `hashlib` | Hashes, `new`, `pbkdf2_hmac`, `scrypt` |
| `hmac` | `new`, `digest`, with the digest when known |
| `secrets`, `os.urandom` | Cryptographic random generators |
| `ssl` | Contexts, protocol and minimum versions, `set_ciphers`, `load_cert_chain`, `load_verify_locations` |
| pyca/cryptography | Hashes, ciphers and modes, AEADs, MACs, KDFs, key wrapping, RSA, DSA, EC, DH, Ed25519, X25519, ML-KEM, Fernet, PKCS#12, X.509 certificates (not requests) and their random serial numbers |
| PyCryptodome, PyCryptodomex | Ciphers with mode and key size, hashes, public keys, KDFs |
| PyJWT, python-jose | Algorithms of `encode` and `decode`. [`none` and unverified decoding](../cbom-format.md#scan-coverage) are recorded as properties |
| PyNaCl | Boxes, secret boxes, signing keys, hashes, password hashing |
| ecdsa | Signing and verifying keys with their curve, signatures, ECDH |
| gRPC | TLS credentials of channels and servers |
| argon2-cffi, bcrypt, passlib | Schemes with their parameters |
| PyOTP | HOTP and TOTP with their hash |
| liboqs-python | KEMs and signatures |
| pyOpenSSL | PKCS#12 stores |

Other libraries are [recognised from imports](../../../README.md#supported-languages-and-libraries) only.

```python
hashlib.new(name)  # unresolved-hash
hashlib.new("sha256" if strong else "md5")  # SHA-256 and MD5, confidence 0.4
```

SSH, JWA and TLS identifiers (`"ssh-ed25519"`, `b"ssh-ed25519"`, `"RS256"`) and Noise protocol names (`"Noise_XX_25519_ChaChaPoly_SHA256"`: `x25519`, `ChaCha20-Poly1305` and `SHA-256`) are reported where code assigns, passes, returns, compares or tabulates them, and as the default of a parameter with confidence 0.6.

## How values are followed

| Source of the value | Followed when |
| --- | --- |
| Module constant, in any file | Assigned once |
| Class attribute, or instance attribute set in `__init__` | Assigned once |
| `BaseSettings` or `BaseModel` default | Declared in the class; confidence 0.6 when a deployment can override it |
| Django `PASSWORD_HASHERS`, passlib `CryptContext` schemes | Literal, or through the above |

Absolute imports are resolved from the scan root and from `pyproject.toml` and `src` roots. Relative imports are resolved too.

Not resolved: function parameters, `os.environ`, values assigned in several places, values computed at runtime and dynamic dispatch. Such a hash is reported as [`unresolved-hash`](../cbom-format.md#unresolved-assets).

## Predictable random generators

`random.*` is reported **only when the value becomes a key, IV, salt, nonce, token or password**.

```python
token = str(random.random())  # reported, weak
delay = random.random() * 5  # not reported
```

The value is followed through local variables, string and byte conversions, f-strings, and one call of a function in the same module. A security use is an assignment to a name for a secret, a call that stores one, the return of a function named for one, or a crypto argument with that role (`key=`, `iv=`, `nonce=`, `salt=`, `password=`).

Test sources are excluded: `test/` and `tests/` directories, `test_*.py`, `*_test.py` and `conftest.py`. Django's `tests.py` is not recognised as a test.

To audit every use of `random`, add Bandit B311.

Tests: `tests/test_detection.py`, `tests/test_semantic.py`, `tests/test_python_ecosystem.py`, `tests/test_python_project.py`, `tests/test_value_tracking.py`.
