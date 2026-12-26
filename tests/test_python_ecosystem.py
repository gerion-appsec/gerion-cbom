# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

VERSIONS = [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]


def scan_and_validate(root: Path, version: str, schema: SchemaVersion) -> dict:
    raw = gerion_cbom.scan_directory(str(root), spec_version=version)
    error = JsonStrictValidator(schema).validate_str(raw)
    assert error is None, f"CycloneDX {version} validation failed: {error}"
    bom = json.loads(raw)
    assert_all_refs_resolve(bom)
    return bom


def assert_all_refs_resolve(bom: dict) -> None:
    valid_refs = {c["bom-ref"] for c in bom["components"]}
    if app_component := bom.get("metadata", {}).get("component"):
        valid_refs.add(app_component["bom-ref"])
    for edge in bom.get("dependencies", []):
        assert edge["ref"] in valid_refs
        for target in edge.get("dependsOn", []):
            assert target in valid_refs
        for target in edge.get("provides", []):
            assert target in valid_refs
    for component in bom["components"]:
        material = component.get("cryptoProperties", {}).get("relatedCryptoMaterialProperties", {})
        if "algorithmRef" in material:
            assert material["algorithmRef"] in valid_refs
        for asset in material.get("relatedCryptographicAssets", []):
            assert asset["ref"] in valid_refs


def algorithms_by_name(bom: dict) -> dict[str, dict]:
    return {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_stdlib_hmac(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "macs.py").write_text(
        "import hashlib\n"
        "import hmac\n"
        "hmac.new(k, msg, hashlib.sha256)\n"
        'hmac.digest(k, msg, "sha512")\n'
        "def sign(keys, signing_input):\n"
        "    return hmac.new(keys[1].encode(), signing_input, hashlib.sha256).digest()\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert algos.keys() == {"HMAC-SHA-256", "HMAC-SHA-512"}
    assert algos["HMAC-SHA-256"]["cryptoProperties"]["oid"] == "1.2.840.113549.2.9"
    assert algos["HMAC-SHA-256"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "mac"
    assert len(algos["HMAC-SHA-256"]["evidence"]["occurrences"]) == 2
    assert algos["HMAC-SHA-512"]["cryptoProperties"]["oid"] == "1.2.840.113549.2.11"
    assert algos["HMAC-SHA-512"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "mac"


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_stdlib_ssl(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "tls.py").write_text(
        "import ssl\n"
        "ctx1 = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n"
        "ctx2 = ssl.create_default_context(cafile=b)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    protocols = [
        c for c in bom["components"] if c.get("cryptoProperties", {}).get("assetType") == "protocol"
    ]
    assert len(protocols) == 2
    by_version = {c["cryptoProperties"]["protocolProperties"].get("version"): c for c in protocols}
    assert set(by_version.keys()) == {"1.2", None}
    for comp in protocols:
        assert comp["cryptoProperties"]["protocolProperties"]["type"] == "tls"


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_hashlib_kdfs(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "kdfs.py").write_text(
        "import hashlib\n"
        'hashlib.pbkdf2_hmac("sha256", p, s, 600000)\n'
        "hashlib.scrypt(p, salt=s, n=16384, r=8, p=1)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert {"PBKDF2-SHA-256-600000", "scrypt-16384-8-1"} <= algos.keys()
    assert (
        algos["PBKDF2-SHA-256-600000"]["cryptoProperties"]["algorithmProperties"]["primitive"]
        == "kdf"
    )
    assert (
        algos["scrypt-16384-8-1"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "kdf"
    )


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_password_hashing_libraries(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "pw.py").write_text(
        "from argon2 import PasswordHasher, Type\n"
        "import bcrypt\n"
        "from passlib.context import CryptContext\n"
        "from passlib.hash import pbkdf2_sha256\n"
        "ph1 = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, type=Type.ID)\n"
        "ph1.verify(stored, pw)\n"
        "ph2 = PasswordHasher()\n"
        "bcrypt.hashpw(p, bcrypt.gensalt(12))\n"
        "bcrypt.kdf(password=p, salt=s, desired_key_bytes=32, rounds=16)\n"
        'ctx = CryptContext(schemes=["bcrypt", "md5_crypt", "sha512_crypt"])\n'
        "pbkdf2_sha256.hash(p)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert "Argon2id-65536-3-4" in algos
    assert algos["Argon2id-65536-3-4"]["evidence"]["identity"][0]["confidence"] == 1.0
    assert algos["Argon2id-65536-3-4"]["cryptoProperties"]["algorithmProperties"][
        "cryptoFunctions"
    ] == ["digest", "verify"]
    assert "Argon2id" in algos
    assert algos["Argon2id"]["evidence"]["identity"][0]["confidence"] == 0.6
    assert "bcrypt-12" in algos
    assert "bcrypt-16" in algos
    assert "bcrypt" in algos
    assert "MD5" in algos
    assert "SHA-512" in algos
    assert algos["SHA-512"]["evidence"]["identity"][0]["confidence"] == 0.6
    assert "PBKDF2-SHA-256" in algos

    libs = {c["name"] for c in bom["components"] if c["type"] == "library"}
    assert {"argon2-cffi", "bcrypt", "passlib"} <= libs


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_pycryptodome_and_cryptodomex(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "dom.py").write_text(
        "from Crypto.Cipher import AES\n"
        "from Cryptodome.Cipher import ChaCha20_Poly1305 as _ChaCha\n"
        "from Crypto.Hash import SHA256, HMAC\n"
        "from Crypto.PublicKey import RSA, ECC\n"
        "AES.new(k, AES.MODE_GCM)\n"
        "_ChaCha.new(key=k)\n"
        "SHA256.new(data)\n"
        "HMAC.new(k, digestmod=SHA256)\n"
        "RSA.generate(2048)\n"
        'ECC.generate(curve="P-384")\n'
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert "AES-GCM" in algos
    assert algos["AES-GCM"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "ae"
    assert algos["AES-GCM"]["cryptoProperties"]["algorithmProperties"]["mode"] == "gcm"
    assert "ChaCha20-Poly1305" in algos
    assert "SHA-256" in algos
    assert "HMAC-SHA-256" in algos
    assert "RSA-2048" in algos
    assert "EC-P-384" in algos
    ec_props = algos["EC-P-384"]["cryptoProperties"]["algorithmProperties"]
    if version == "1.7":
        assert ec_props["ellipticCurve"] == "nist/P-384"
    else:
        assert ec_props["curve"] == "nist/P-384"

    materials = [
        c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "related-crypto-material"
    ]
    by_ref = {c["bom-ref"]: c for c in bom["components"]}
    rsa_key = next(
        m
        for m in materials
        if by_ref[m["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]]["name"]
        == "RSA-2048"
    )
    assert rsa_key["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] == 2048
    ec_key = next(
        m
        for m in materials
        if by_ref[m["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]]["name"]
        == "EC-P-384"
    )
    assert ec_key["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"] == "private-key"


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_pyjwt_and_python_jose(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "tokens.py").write_text(
        "import jwt\n"
        "from jose import jws\n"
        'jwt.encode(p, k, algorithm="RS256")\n'
        'jwt.decode(t, k, algorithms=["ES256", "HS256"])\n'
        'jws.sign(p, k, algorithm="PS256")\n'
        'jws.verify(t, k, algorithms=["EdDSA"])\n'
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert algos["RSA-PKCS1-1.5-SHA-256"]["cryptoProperties"]["oid"] == "1.2.840.113549.1.1.11"
    assert algos["RSA-PKCS1-1.5-SHA-256"]["cryptoProperties"]["algorithmProperties"][
        "cryptoFunctions"
    ] == ["sign"]
    assert algos["ECDSA-P-256-SHA-256"]["cryptoProperties"]["oid"] == "1.2.840.10045.4.3.2"
    assert algos["ECDSA-P-256-SHA-256"]["cryptoProperties"]["algorithmProperties"][
        "cryptoFunctions"
    ] == ["verify"]
    assert algos["HMAC-SHA-256"]["cryptoProperties"]["oid"] == "1.2.840.113549.2.9"
    assert algos["HMAC-SHA-256"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == [
        "verify"
    ]
    assert algos["RSA-PSS-SHA-256"]["cryptoProperties"]["algorithmProperties"][
        "cryptoFunctions"
    ] == ["sign"]
    assert algos["Ed25519"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == [
        "verify"
    ]


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_jwt_default_unresolved_none_and_unverified(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "jwt_cases.py").write_text(
        "import jwt\n"
        "from config import ALG\n"
        "jwt.encode(p, k)\n"
        "jwt.encode(p, k, algorithm=ALG)\n"
        'jwt.encode(p, k, algorithm="none")\n'
        'jwt.decode(t, options={"verify_signature": False})\n'
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    # An algorithm chosen at runtime is `unresolved-signature`, as everywhere else.
    assert set(algos.keys()) == {"HMAC-SHA-256", "unresolved-signature"}

    # PyJWT default HS256 when omitted
    assert algos["HMAC-SHA-256"]["evidence"]["identity"][0]["confidence"] == 0.8

    # Unresolved algorithm=ALG -> confidence 0.4, additionalContext names ALG
    jws = algos["unresolved-signature"]
    assert jws["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature"
    assert "oid" not in jws["cryptoProperties"]
    assert jws["evidence"]["identity"][0]["confidence"] == 0.4
    assert jws["evidence"]["occurrences"][0]["additionalContext"] == "ALG"

    # algorithm="none" and verify_signature=False emit metadata properties, no algorithm
    meta_props = {(p["name"], p["value"]) for p in bom["metadata"]["properties"]}
    assert ("gerion:cbom:jws-none", "jwt_cases.py:5") in meta_props
    assert ("gerion:cbom:jws-unverified", "jwt_cases.py:6") in meta_props


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_pyotp(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "otp.py").write_text(
        "import hashlib\n"
        "import pyotp\n"
        "pyotp.TOTP(secret)\n"
        "pyotp.TOTP(secret, digest=hashlib.sha256)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert set(algos.keys()) == {"HMAC-SHA-1", "HMAC-SHA-256"}
    assert algos["HMAC-SHA-1"]["evidence"]["occurrences"][0]["symbol"] == "pyotp.TOTP"
    assert algos["HMAC-SHA-256"]["evidence"]["occurrences"][0]["symbol"] == "pyotp.TOTP"
    libs = {c["name"] for c in bom["components"] if c["type"] == "library"}
    assert "PyOTP" in libs


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_shadowed_and_local_imports_safety(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "oqs").mkdir()
    (tmp_path / "oqs" / "__init__.py").write_text("")
    (tmp_path / "safe.py").write_text(
        "from unrelated import jwt, hmac\n"
        "from services.jwt_service import jwt_service\n"
        "from .secrets_scan import secrets_scan\n"
        "import oqs\n"
        'jwt.encode(p, k, algorithm="RS256")\n'
        "hmac.new(k, msg, 'sha256')\n"
        "jwt_service.encode(p, k)\n"
        "secrets_scan.token_hex(16)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    libs = [c for c in bom["components"] if c["type"] == "library"]
    assert libs == [], f"Shadowed/local imports must not emit libraries: {libs}"
    assert bom["components"] == []

    # Verify the exact acceptance snippet with zero cryptographic findings:
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "app.py").write_text(
        "from unrelated import jwt, hmac\n"
        "from services.jwt_service import jwt_service\n"
        "from .secrets_scan import secrets_scan\n"
        'jwt.encode(p, k, algorithm="RS256")\n'
    )
    clean_bom = scan_and_validate(clean_dir, version, schema)
    assert clean_bom["components"] == []


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_references_identifiers_pyca_mlkem_and_pynacl(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "refs.py").write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives import hashes, serialization\n"
        "from cryptography.hazmat.primitives.ciphers import algorithms, modes\n"
        "from cryptography.hazmat.primitives.asymmetric import ec, mlkem, padding, x25519\n"
        "import nacl.signing\n"
        "import nacl.secret\n"
        'DIGESTS = {"sha256": hashlib.sha256, "h": hashes.SHA512}\n'
        'SSH_CIPHERS = {"aes256-ctr": (algorithms.AES, modes.CTR), "mlkem768x25519-sha256": None}\n'
        'TLS_SUITES = ["TLS_AES_256_GCM_SHA384"]\n'
        'assert alg == "HS384"\n'
        "priv = x25519.X25519PrivateKey.generate()\n"
        "peer = x25519.X25519PublicKey.from_public_bytes(raw)\n"
        "priv.exchange(peer)\n"
        "ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)\n"
        "key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())\n"
        "serialization.load_pem_private_key(pem, password=None)\n"
        "kem_priv = mlkem.MLKEM768PrivateKey.generate()\n"
        "ct, ss = kem_priv.public_key().encapsulate()\n"
        "kem_priv.decapsulate(ct)\n"
        "nacl.signing.SigningKey.generate()\n"
        "nacl.secret.SecretBox(k)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert "SHA-256" in algos
    assert "SHA-512" in algos
    assert "AES-256-CTR" in algos
    assert "AES-256-GCM" in algos
    assert "HMAC-SHA-384" not in algos  # assert statement ignored
    assert "x25519" in algos
    assert (
        "keyderive" in algos["x25519"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]
    )
    assert "RSA-PSS-SHA-256" in algos
    assert "ML-KEM-768" in algos
    kem_props = algos["ML-KEM-768"]["cryptoProperties"]["algorithmProperties"]
    assert kem_props["primitive"] == "kem"
    assert kem_props["nistQuantumSecurityLevel"] == 3
    assert set(kem_props["cryptoFunctions"]) >= {"keygen", "encapsulate", "decapsulate"}
    assert "Ed25519" in algos
    assert "XSALSA20" in algos


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_weak_randomness_security_context_only(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "rng.py").write_text(
        "import os\n"
        "import random\n"
        "import secrets\n"
        "def non_security(servers, keys):\n"
        "    seed = random.randint(0, 1000)\n"
        "    idx = random.randint(1, len(servers) - 1)\n"
        "    rv = random.choice(keys)\n"
        "    return rv\n"
        "def make_auth_token(alphabet):\n"
        "    token = random.choice(alphabet)\n"
        "    r = random.getrandbits(128)\n"
        "    csrf = hex(r)\n"
        "    sr = random.SystemRandom()\n"
        "    return token, csrf, secrets.token_hex(16), os.urandom(16), sr\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    # Only lines 10 and 11 (token, r -> csrf) reach a security use, not lines 5-7.
    weak = algos["random"]["evidence"]["occurrences"]
    assert {o["line"]: o["additionalContext"] for o in weak} == {
        10: "predictable generator feeds a token",
        11: "predictable generator feeds a token",
    }
    assert {"secrets", "os.urandom", "random.SystemRandom"} <= algos.keys()
    assert (
        algos["random.SystemRandom"]["cryptoProperties"]["algorithmProperties"]["primitive"]
        == "drbg"
    )


def _lines(bom: dict) -> dict[str, list[int]]:
    """Cryptographic asset name -> sorted occurrence lines."""
    return {
        c["name"]: sorted(o["line"] for o in c["evidence"]["occurrences"])
        for c in bom["components"]
        if c["type"] == "cryptographic-asset"
    }


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_pyca_certificates_and_serial_numbers(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "certs.py").write_text(
        "from cryptography import x509\n"
        "from cryptography.x509 import CertificateSigningRequestBuilder\n"
        "cert = x509.load_pem_x509_certificate(data)\n"
        "builder = x509.CertificateBuilder()\n"
        "csr = CertificateSigningRequestBuilder()\n"
        "serial = x509.random_serial_number()\n"
        "name = x509.Name([])\n"
        "def check(c: x509.Certificate): return isinstance(c, x509.Certificate)\n"
    )
    (tmp_path / "own.py").write_text(
        "from myapp import x509\nx509.CertificateBuilder()\nx509.random_serial_number()\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    assert _lines(bom) == {"X.509": [3, 4], "os.urandom": [6]}
    certificate = next(c for c in bom["components"] if c["name"] == "X.509")
    assert certificate["cryptoProperties"]["assetType"] == "certificate"


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_pyca_key_classes_in_a_table(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "keys.py").write_text(
        "from typing import Union\n"
        "from cryptography.hazmat.primitives.asymmetric import x448\n"
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
        "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey\n"
        "KEYS = {\n"
        '    "a": Ed25519PrivateKey,\n'
        '    "b": X25519PublicKey,\n'
        '    "c": x448.X448PrivateKey,\n'
        "}\n"
        "AnyKey = Union[Ed25519PrivateKey, X25519PublicKey]\n"
        "def load(key: Ed25519PrivateKey) -> X25519PublicKey:\n"
        "    assert isinstance(key, (Ed25519PrivateKey, X25519PublicKey))\n"
    )
    assert _lines(scan_and_validate(tmp_path, version, schema)) == {
        "Ed25519": [6],
        "x25519": [7],
        "x448": [8],
    }


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_standard_identifiers_as_bytes_and_defaults(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "ids.py").write_text(
        'PREFIX = b"ssh-ed25519"\n'
        'def sign(data, alg="RS256"):\n'
        "    pass\n"
        'def verify(data, alg: str = "ES384"):\n'
        "    pass\n"
        'def open_file(path, mode="fast", secret=b"do-not-copy-this"):\n'
        "    pass\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    assert _lines(bom) == {
        "Ed25519": [1],
        "RSA-PKCS1-1.5-SHA-256": [2],
        "ECDSA-P-384-SHA-384": [4],
    }
    assert "do-not-copy-this" not in json.dumps(bom)
    confidence = {
        c["name"]: c["evidence"]["identity"][0]["confidence"]
        for c in bom["components"]
        if c["type"] == "cryptographic-asset"
    }
    assert confidence["RSA-PKCS1-1.5-SHA-256"] == confidence["ECDSA-P-384-SHA-384"] == 0.6


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_python_ecdsa(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "keys.py").write_text(
        "import ecdsa\n"
        "from ecdsa import ECDH, SECP256k1, SigningKey, VerifyingKey\n"
        "from ecdsa.curves import Ed25519\n"
        "key = SigningKey.generate(curve=ecdsa.NIST256p)\n"
        "key.sign(b'data')\n"
        "public = VerifyingKey.from_string(raw, curve=SECP256k1)\n"
        "loaded = SigningKey.from_pem(pem)\n"
        "default = SigningKey.generate()\n"
        "edwards = SigningKey.generate(Ed25519)\n"
        "exchange = ECDH(curve=ecdsa.NIST384p)\n"
        "unknown = SigningKey.generate(curve=chosen)\n"
        "options = SigningKey.generate(**options)\n"
        "parts = SigningKey.from_string(*parts)\n"
    )
    (tmp_path / "own.py").write_text("from myapp.ecdsa import SigningKey\nSigningKey.generate()\n")
    bom = scan_and_validate(tmp_path, version, schema)
    algorithms = {name: _lines(bom)[name] for name in algorithms_by_name(bom)}
    assert algorithms == {
        "ECDSA-P-256": [4, 5],
        "ECDSA-secp256k1": [6],
        "ECDSA": [7, 11, 12, 13],
        "ECDSA-P-192": [8],
        "Ed25519": [9],
        "ECDH-P-384": [10],
    }
    assert any(c.get("purl") == "pkg:pypi/ecdsa" for c in bom["components"])


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_grpc_tls_credentials(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "channels.py").write_text(
        "import grpc\n"
        "client = grpc.ssl_channel_credentials(ca)\n"
        "server = grpc.ssl_server_credentials(pairs)\n"
        "plain = grpc.insecure_channel('localhost:50051')\n"
    )
    (tmp_path / "plain.py").write_text("import grpc\ngrpc.insecure_channel('localhost:50051')\n")
    assert _lines(scan_and_validate(tmp_path, version, schema)) == {"TLS": [2, 3]}


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_noise_protocol_names(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "noise.py").write_text(
        'connection = NoiseConnection.from_name(b"Noise_XX_25519_ChaChaPoly_SHA256")\n'
        'PROTOCOL = "Noise_IK_448_AESGCM_SHA512"\n'
        'LABEL = "Noise_level_of_the_room"\n'
    )
    assert _lines(scan_and_validate(tmp_path, version, schema)) == {
        "x25519": [1],
        "ChaCha20-Poly1305": [1],
        "SHA-256": [1],
        "x448": [2],
        "AES-256-GCM": [2],
        "SHA-512": [2],
    }


@pytest.mark.parametrize("literal", ['b"ssh-ed25519"', "B'ssh-ed25519'", 'b"""ssh-ed25519"""'])
def test_identifiers_in_bytes_literals(tmp_path: Path, literal: str) -> None:
    (tmp_path / "names.py").write_text(f"NAMES = [{literal}]\n")
    assert _lines(scan_and_validate(tmp_path, *VERSIONS[-1])) == {"Ed25519": [1]}


def test_typed_dict_fields_are_not_uses(tmp_path: Path) -> None:
    (tmp_path / "types.py").write_text(
        "from typing import TypedDict\n"
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
        'Fields = TypedDict("Fields", {"key": Ed25519PrivateKey})\n'
        'CLASSES = dict({"ed25519": Ed25519PrivateKey})\n'
    )
    assert _lines(scan_and_validate(tmp_path, *VERSIONS[-1])) == {"Ed25519": [4]}
