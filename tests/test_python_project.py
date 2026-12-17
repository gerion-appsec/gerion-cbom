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


def occurrences_in(component: dict, location: str) -> list[dict]:
    return [o for o in component["evidence"]["occurrences"] if o["location"] == location]


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_cross_module_constant(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "constants.py").write_text('JWT_ALGORITHM_RS256 = "RS256"\n')
    (tmp_path / "svc.py").write_text(
        "import jwt\n"
        "from core.constants import JWT_ALGORITHM_RS256\n"
        "def sign(payload, key):\n"
        "    return jwt.encode(payload, key, algorithm=JWT_ALGORITHM_RS256)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert "unresolved-signature" not in algos
    rsa = algos["RSA-PKCS1-1.5-SHA-256"]
    assert rsa["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["sign"]
    assert rsa["evidence"]["identity"][0]["confidence"] == pytest.approx(0.8)
    svc_occs = occurrences_in(rsa, "svc.py")
    assert len(svc_occs) == 1
    assert svc_occs[0]["symbol"] == "jwt.encode"
    assert svc_occs[0]["additionalContext"] == 'core/constants.py:1 JWT_ALGORITHM_RS256 = "RS256"'


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_pyproject_subproject_root_resolution(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    gw = tmp_path / "services" / "gateway"
    (gw / "core").mkdir(parents=True)
    (gw / "pyproject.toml").write_text('[project]\nname = "gateway"\nversion = "1.0.0"\n')
    (gw / "core" / "constants.py").write_text('JWT_ALGORITHM_RS256 = "RS256"\n')
    (gw / "jwt_service.py").write_text(
        "import jwt\n"
        "from core.constants import JWT_ALGORITHM_RS256\n"
        "jwt.encode(payload, key, algorithm=JWT_ALGORITHM_RS256)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert "unresolved-signature" not in algos
    rsa = algos["RSA-PKCS1-1.5-SHA-256"]
    occs = occurrences_in(rsa, "services/gateway/jwt_service.py")
    assert len(occs) == 1
    assert (
        occs[0]["additionalContext"]
        == 'services/gateway/core/constants.py:1 JWT_ALGORITHM_RS256 = "RS256"'
    )


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_settings_default(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "config.py").write_text(
        "from pydantic_settings import BaseSettings\n"
        "from pydantic import BaseModel, Field\n"
        "class Settings(BaseSettings):\n"
        '    JWT_ALGORITHM: str = "RS256"\n'
        '    ALT_ALGORITHM: str = Field(default="ES256")\n'
        "class OtherConfig(BaseModel):\n"
        '    TOKEN_ALG: str = "PS256"\n'
        "settings = Settings()\n"
        "other = OtherConfig()\n"
    )
    (tmp_path / "auth.py").write_text(
        "import jwt\n"
        "from core.config import settings, other\n"
        "jwt.decode(token, key, algorithms=[settings.JWT_ALGORITHM])\n"
        "jwt.decode(token, key, algorithms=[settings.ALT_ALGORITHM])\n"
        "jwt.encode(payload, key, algorithm=other.TOKEN_ALG)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert "unresolved-signature" not in algos

    rsa = algos["RSA-PKCS1-1.5-SHA-256"]
    assert rsa["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["verify"]
    assert rsa["evidence"]["identity"][0]["confidence"] == pytest.approx(0.6)
    auth_occs = occurrences_in(rsa, "auth.py")
    assert len(auth_occs) == 1
    assert auth_occs[0]["symbol"] == "jwt.decode"
    assert auth_occs[0]["additionalContext"] == 'core/config.py:4 JWT_ALGORITHM = "RS256"'

    ecdsa = algos["ECDSA-P-256-SHA-256"]
    assert ecdsa["evidence"]["identity"][0]["confidence"] == pytest.approx(0.6)
    assert len(occurrences_in(ecdsa, "auth.py")) == 1

    pss = algos["RSA-PSS-SHA-256"]
    assert pss["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["sign"]
    assert pss["evidence"]["identity"][0]["confidence"] == pytest.approx(0.6)
    assert len(occurrences_in(pss, "auth.py")) == 1


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_instance_attribute_in_init(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "config.py").write_text(
        "from pydantic_settings import BaseSettings\n"
        "class Settings(BaseSettings):\n"
        '    JWT_ALGORITHM: str = "RS256"\n'
        "settings = Settings()\n"
    )
    (tmp_path / "auth_service.py").write_text(
        "import jwt\n"
        "from core.config import settings\n"
        "class AuthService:\n"
        "    def __init__(self):\n"
        "        self.algorithm = settings.JWT_ALGORITHM\n"
        "    def verify_token(self, token, key):\n"
        "        return jwt.decode(token, key, algorithms=[self.algorithm])\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert "unresolved-signature" not in algos
    rsa = algos["RSA-PKCS1-1.5-SHA-256"]
    assert rsa["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["verify"]
    assert rsa["evidence"]["identity"][0]["confidence"] == pytest.approx(0.6)
    occs = occurrences_in(rsa, "auth_service.py")
    assert len(occs) == 1
    assert occs[0]["symbol"] == "jwt.decode"
    assert occs[0]["additionalContext"] == 'core/config.py:3 JWT_ALGORITHM = "RS256"'


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_relative_import(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "pkg" / "sub").mkdir(parents=True)
    (tmp_path / "pkg" / "__init__.py").write_text("")
    (tmp_path / "pkg" / "constants.py").write_text('ALG = "RS256"\n')
    (tmp_path / "pkg" / "svc.py").write_text(
        "import jwt\nfrom .constants import ALG\njwt.encode(payload, key, algorithm=ALG)\n"
    )
    (tmp_path / "pkg" / "sub" / "nested.py").write_text(
        "import jwt\nfrom ..constants import ALG\njwt.decode(token, key, algorithms=[ALG])\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert "unresolved-signature" not in algos
    rsa = algos["RSA-PKCS1-1.5-SHA-256"]
    assert rsa["evidence"]["identity"][0]["confidence"] == pytest.approx(0.8)
    assert sorted(rsa["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]) == [
        "sign",
        "verify",
    ]
    assert len(occurrences_in(rsa, "pkg/svc.py")) == 1
    assert len(occurrences_in(rsa, "pkg/sub/nested.py")) == 1


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_ambiguity_stays_unresolved(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    # 1. Constant assigned twice stays unresolved at the call site: `unresolved-signature`,
    #    the name every scanner gives an algorithm chosen at runtime.
    dup_dir = tmp_path / "dup"
    dup_dir.mkdir()
    (dup_dir / "constants.py").write_text('ALG = "RS256"\nALG = "HS256"\n')
    (dup_dir / "svc.py").write_text(
        "import jwt\nfrom constants import ALG\njwt.encode(payload, key, algorithm=ALG)\n"
    )
    bom = scan_and_validate(dup_dir, version, schema)
    algos = algorithms_by_name(bom)
    assert "unresolved-signature" in algos
    assert algos["unresolved-signature"]["evidence"]["identity"][0]["confidence"] == pytest.approx(
        0.4
    )
    assert len(occurrences_in(algos["unresolved-signature"], "svc.py")) == 1
    for name, comp in algos.items():
        if name != "unresolved-signature":
            assert occurrences_in(comp, "svc.py") == [], f"Unexpected guessed algorithm {name}"

    # 2. Settings attribute without a default stays unresolved and emits no guessed algorithm.
    nodef_dir = tmp_path / "nodef"
    nodef_dir.mkdir()
    (nodef_dir / "config.py").write_text(
        "from pydantic_settings import BaseSettings\n"
        "class Settings(BaseSettings):\n"
        "    JWT_ALGORITHM: str\n"
        "settings = Settings()\n"
    )
    (nodef_dir / "svc.py").write_text(
        "import jwt\n"
        "from config import settings\n"
        "jwt.decode(token, key, algorithms=[settings.JWT_ALGORITHM])\n"
    )
    bom2 = scan_and_validate(nodef_dir, version, schema)
    algos2 = algorithms_by_name(bom2)
    assert set(algos2.keys()) == {"unresolved-signature"}
    assert algos2["unresolved-signature"]["evidence"]["identity"][0]["confidence"] == pytest.approx(
        0.4
    )

    # 3. Ambiguous module path across two subprojects leaves outside caller unresolved.
    ambig_dir = tmp_path / "ambig"
    for sub, alg in [("svc_a", "RS256"), ("svc_b", "ES256")]:
        (ambig_dir / sub / "core").mkdir(parents=True)
        (ambig_dir / sub / "pyproject.toml").write_text(f'[project]\nname = "{sub}"\n')
        (ambig_dir / sub / "core" / "constants.py").write_text(f'ALG = "{alg}"\n')
    (ambig_dir / "top.py").write_text(
        "import jwt\nfrom core.constants import ALG\njwt.encode(payload, key, algorithm=ALG)\n"
    )
    bom3 = scan_and_validate(ambig_dir, version, schema)
    algos3 = algorithms_by_name(bom3)
    assert "unresolved-signature" in algos3
    assert len(occurrences_in(algos3["unresolved-signature"], "top.py")) == 1


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_local_shadowing(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "constants.py").write_text('JWT_ALGORITHM = "RS256"\n')
    (tmp_path / "svc_shadow.py").write_text(
        "import jwt\n"
        "from core.constants import JWT_ALGORITHM\n"
        'JWT_ALGORITHM = "HS256"\n'
        "jwt.encode(payload, key, algorithm=JWT_ALGORITHM)\n"
    )
    (tmp_path / "svc_scoped.py").write_text(
        "import jwt\n"
        "from core.constants import JWT_ALGORITHM\n"
        "def local_fn(payload, key):\n"
        '    JWT_ALGORITHM = "HS256"\n'
        "    return jwt.encode(payload, key, algorithm=JWT_ALGORITHM)\n"
        "def imported_fn(payload, key):\n"
        "    return jwt.encode(payload, key, algorithm=JWT_ALGORITHM)\n"
    )
    (tmp_path / "svc_import_wins.py").write_text(
        "import jwt\n"
        'JWT_ALGORITHM = "HS256"\n'
        "from core.constants import JWT_ALGORITHM\n"
        "jwt.encode(payload, key, algorithm=JWT_ALGORITHM)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert "unresolved-signature" not in algos

    hs256 = algos["HMAC-SHA-256"]
    rs256 = algos["RSA-PKCS1-1.5-SHA-256"]

    # Local assignment after import wins in svc_shadow.py.
    assert [
        o["line"] for o in occurrences_in(hs256, "svc_shadow.py") if o.get("symbol") == "jwt.encode"
    ] == [4]
    assert occurrences_in(rs256, "svc_shadow.py") == []

    # Function-local shadowing applies only inside local_fn, not imported_fn.
    assert [
        o["line"] for o in occurrences_in(hs256, "svc_scoped.py") if o.get("symbol") == "jwt.encode"
    ] == [5]
    assert [
        o["line"] for o in occurrences_in(rs256, "svc_scoped.py") if o.get("symbol") == "jwt.encode"
    ] == [7]

    # Import after local assignment puts imported binding in scope.
    assert [
        o["line"]
        for o in occurrences_in(rs256, "svc_import_wins.py")
        if o.get("symbol") == "jwt.encode"
    ] == [4]
    assert [
        o["line"]
        for o in occurrences_in(hs256, "svc_import_wins.py")
        if o.get("symbol") == "jwt.encode"
    ] == []


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_class_attribute_defaults_and_lazy_wrapper(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "signer.py").write_text(
        "import hashlib\n"
        "import hmac\n"
        "from hashlib import sha256\n"
        "def _lazy_sha1(data=b''):\n"
        "    return hashlib.sha1(data)\n"
        "class Signer:\n"
        "    default_digest_method = staticmethod(_lazy_sha1)\n"
        "    def __init__(self, digest_method=None):\n"
        "        if digest_method is None:\n"
        "            digest_method = self.default_digest_method\n"
        "        self.digest_method = digest_method\n"
        "    def derive(self, key, salt):\n"
        "        h = self.digest_method(salt + key).digest()\n"
        "        m = hmac.new(key, msg=salt, digestmod=self.digest_method)\n"
        "        return h, m\n"
        "class Kex:\n"
        "    hash_algo = sha256\n"
        "    def compute(self, blob):\n"
        "        return self.hash_algo(blob).digest()\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert "SHA-1" in algos
    assert "HMAC-SHA-1" in algos
    assert "SHA-256" in algos
    assert "HMAC" not in algos

    sha1_lines = {o["line"] for o in algos["SHA-1"]["evidence"]["occurrences"]}
    assert {7, 13} <= sha1_lines

    hmac_sha1 = algos["HMAC-SHA-1"]
    assert hmac_sha1["evidence"]["identity"][0]["confidence"] == pytest.approx(0.6)
    assert {o["line"] for o in hmac_sha1["evidence"]["occurrences"]} == {14}

    sha256 = algos["SHA-256"]
    assert sha256["evidence"]["identity"][0]["confidence"] == pytest.approx(0.6)
    assert {17, 19} <= {o["line"] for o in sha256["evidence"]["occurrences"]}


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_other_python_handlers_resolve_constants_and_settings(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "constants.py").write_text(
        'HASH_NAME = "sha256"\n'
        'KDF_HASH = "sha256"\n'
        "KDF_ITERS = 600000\n"
        'HMAC_DIGEST = "sha512"\n'
        'CURVE_NAME = "P-384"\n'
        'PQC_KEM = "ML-KEM-768"\n'
        'OTP_DIGEST = "sha256"\n'
    )
    (tmp_path / "config.py").write_text(
        "from pydantic_settings import BaseSettings\n"
        "class Settings(BaseSettings):\n"
        "    RSA_BITS: int = 4096\n"
        "settings = Settings()\n"
    )
    (tmp_path / "crypto_ops.py").write_text(
        "import hashlib\n"
        "import hmac\n"
        "import pyotp\n"
        "import oqs\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from Crypto.PublicKey import ECC\n"
        "from constants import (\n"
        "    HASH_NAME, KDF_HASH, KDF_ITERS, HMAC_DIGEST, CURVE_NAME, PQC_KEM, OTP_DIGEST\n"
        ")\n"
        "from config import settings\n"
        "hashlib.new(HASH_NAME)\n"
        "hashlib.pbkdf2_hmac(KDF_HASH, b'pw', b'salt', KDF_ITERS)\n"
        "hmac.new(b'k', b'msg', HMAC_DIGEST)\n"
        "rsa.generate_private_key(65537, key_size=settings.RSA_BITS)\n"
        "ECC.generate(curve=CURVE_NAME)\n"
        "oqs.KeyEncapsulation(PQC_KEM)\n"
        "pyotp.TOTP('BASE32SECRET', digest=OTP_DIGEST)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)
    assert "SHA-256" in algos
    assert "PBKDF2-SHA-256-600000" in algos
    assert "HMAC-SHA-512" in algos
    assert "RSA-4096" in algos
    assert algos["RSA-4096"]["evidence"]["identity"][0]["confidence"] == pytest.approx(0.6)
    assert "EC-P-384" in algos
    ec_props = algos["EC-P-384"]["cryptoProperties"]["algorithmProperties"]
    curve_field = "ellipticCurve" if version == "1.7" else "curve"
    assert ec_props[curve_field] == "nist/P-384"
    assert "ML-KEM-768" in algos
    assert "HMAC-SHA-256" in algos
    assert "HMAC-SHA-1" not in algos


@pytest.mark.parametrize("version,schema", VERSIONS)
def test_django_password_hashers_and_passlib_settings(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "settings.py").write_text(
        "from pydantic_settings import BaseSettings\n"
        "import passlib.hash\n"
        "PASSWORD_HASHERS = [\n"
        '    "django.contrib.auth.hashers.PBKDF2PasswordHasher",\n'
        '    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",\n'
        '    "django.contrib.auth.hashers.Argon2PasswordHasher",\n'
        '    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",\n'
        '    "django.contrib.auth.hashers.ScryptPasswordHasher",\n'
        '    "django.contrib.auth.hashers.MD5PasswordHasher",\n'
        "]\n"
        "class AuthSettings(BaseSettings):\n"
        '    PASSWORD_SCHEMES: list[str] = ["argon2", "pbkdf2_sha256"]\n'
        "    PRIMARY_HASHER = passlib.hash.pbkdf2_sha512\n"
        "auth_settings = AuthSettings()\n"
    )
    (tmp_path / "pw_constants.py").write_text('LEGACY_SCHEME = "md5_crypt"\n')
    (tmp_path / "passwords.py").write_text(
        "import passlib.hash\n"
        "from passlib.context import CryptContext\n"
        "from settings import auth_settings\n"
        "from pw_constants import LEGACY_SCHEME\n"
        "ctx = CryptContext(schemes=auth_settings.PASSWORD_SCHEMES)\n"
        "def hash_pw(pw):\n"
        "    return auth_settings.PRIMARY_HASHER.hash(pw)\n"
        "legacy = getattr(passlib.hash, LEGACY_SCHEME)\n"
    )
    bom = scan_and_validate(tmp_path, version, schema)
    algos = algorithms_by_name(bom)

    # Django PASSWORD_HASHERS elements, each on its own line, confidence 0.6.
    expected_lines = {
        "PBKDF2-SHA-256": 4,
        "PBKDF2-SHA-1": 5,
        "Argon2id": 6,
        "bcrypt": 7,
        "SHA-256": 7,
        "scrypt": 8,
        "MD5": 9,
    }
    for name, line in expected_lines.items():
        assert name in algos, f"Missing {name} from PASSWORD_HASHERS"
        settings_occs = [o for o in occurrences_in(algos[name], "settings.py") if o["line"] == line]
        assert len(settings_occs) == 1, f"Expected occurrence of {name} at settings.py:{line}"
        assert settings_occs[0]["symbol"] == "PASSWORD_HASHERS"
    assert algos["PBKDF2-SHA-1"]["evidence"]["identity"][0]["confidence"] == pytest.approx(0.6)
    assert algos["scrypt"]["evidence"]["identity"][0]["confidence"] == pytest.approx(0.6)

    # passlib CryptContext(schemes=auth_settings.PASSWORD_SCHEMES) -> Argon2id, PBKDF2-SHA-256 (0.6)
    assert len(occurrences_in(algos["Argon2id"], "passwords.py")) == 1
    assert len(occurrences_in(algos["PBKDF2-SHA-256"], "passwords.py")) == 1

    # passlib.hash.pbkdf2_sha512 via settings -> PBKDF2-SHA-512 (digest, 0.6)
    assert "PBKDF2-SHA-512" in algos
    assert algos["PBKDF2-SHA-512"]["evidence"]["identity"][0]["confidence"] == pytest.approx(0.6)
    assert algos["PBKDF2-SHA-512"]["cryptoProperties"]["algorithmProperties"][
        "cryptoFunctions"
    ] == ["digest"]
    assert len(occurrences_in(algos["PBKDF2-SHA-512"], "passwords.py")) == 1

    # getattr(passlib.hash, LEGACY_SCHEME) -> MD5 at passwords.py:8
    assert [o["line"] for o in occurrences_in(algos["MD5"], "passwords.py")] == [8]
