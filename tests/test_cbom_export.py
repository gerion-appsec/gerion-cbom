# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from typer.testing import CliRunner


def validate_bom(document: str, schema: SchemaVersion = SchemaVersion.V1_7) -> dict:
    error = JsonStrictValidator(schema).validate_str(document)
    assert error is None, str(error)
    return json.loads(document)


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


def test_default_export(tmp_path: Path) -> None:
    (tmp_path / "Demo.java").write_text(
        "import javax.crypto.Mac;\n"
        "class Demo { void f() {\n"
        '    Cipher.getInstance("AES/GCM/NoPadding");\n'
        '    Cipher.getInstance("RSA");\n'
        '    Mac.getInstance("HmacSHA256");\n'
        "    Certificate cert;\n"
        "} }\n"
    )
    (tmp_path / "keys.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=3_072)\n"
        "other = rsa.generate_private_key(65537, 4096)\n"
        "dynamic = rsa.generate_private_key(public_exponent=65537, key_size=bits)\n"
        "token = random.choice(items)\n"
        "secrets.choice(items)\n"
        "os.choice(items)\n"
    )
    bom = validate_bom(gerion_cbom.scan_directory(str(tmp_path)))
    assert_all_refs_resolve(bom)
    components = bom["components"]
    by_name = {c["name"]: c for c in components}
    aes = by_name["AES-GCM"]
    algorithm = aes["cryptoProperties"]["algorithmProperties"]
    assert (algorithm["mode"], algorithm["padding"]) == ("gcm", "raw")
    assert aes["evidence"]["occurrences"][0]["additionalContext"] == '"AES/GCM/NoPadding"'
    assert "parameterSetIdentifier" not in by_name["RSA"]["cryptoProperties"]["algorithmProperties"]
    assert by_name["HMAC-SHA-256"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "mac"
    libraries = [c for c in components if c["type"] == "library"]
    assert {c["evidence"]["occurrences"][0]["additionalContext"] for c in libraries} == {
        "javax.crypto.Mac",
        "cryptography.hazmat.primitives.asymmetric",
    }
    sizes = {
        c["evidence"]["occurrences"][0]["line"]: material.get("size")
        for c in components
        if (material := c.get("cryptoProperties", {}).get("relatedCryptoMaterialProperties"))
    }
    assert sizes == {2: 3072, 3: 4096, 4: None}
    random_calls = [
        (c["name"], c["evidence"]["occurrences"][0]["additionalContext"])
        for c in components
        if c["name"] in {"random", "secrets"}
    ]
    # `token = random.choice(...)` is a security use, so it is reported.
    assert sorted(random_calls) == [
        ("random", "predictable generator feeds a token"),
        ("secrets", "secrets.choice"),
    ]


def test_dedup_algorithms_and_merge_libraries(tmp_path: Path) -> None:
    for idx, rel in enumerate(["c.py", "a.py", "sub/b.py", "d.py", "e.py"]):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        body = "import hashlib\n"
        if idx < 3:
            body += "hashlib.sha256(b'data')\n"
        target.write_text(body)

    bom = validate_bom(gerion_cbom.scan_directory(str(tmp_path)))
    assert_all_refs_resolve(bom)

    sha_components = [c for c in bom["components"] if c["name"] == "SHA-256"]
    assert len(sha_components) == 1
    assert sha_components[0]["bom-ref"] == "crypto/algorithm/sha-256@2.16.840.1.101.3.4.2.1"
    sha_locs = [occ["location"] for occ in sha_components[0]["evidence"]["occurrences"]]
    assert sha_locs == ["a.py", "c.py", "sub/b.py"]

    lib_components = [c for c in bom["components"] if c["type"] == "library"]
    assert len(lib_components) == 1
    assert lib_components[0]["bom-ref"] == "pkg:pypi/python"
    lib_locs = [occ["location"] for occ in lib_components[0]["evidence"]["occurrences"]]
    assert lib_locs == ["a.py", "c.py", "d.py", "e.py", "sub/b.py"]


def test_determinism_and_machine_independence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy_a = tmp_path / "machine_a" / "service"
    copy_b = tmp_path / "machine_b" / "nested" / "service"
    for root in (copy_a, copy_b):
        (root / "pkg").mkdir(parents=True)
        (root / "pkg" / "crypto.py").write_text(
            "import hashlib\n"
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "hashlib.sha256(b'a')\n"
            "rsa.generate_private_key(65537, 2048)\n"
        )
        (root / "app.py").write_text("import hashlib\nhashlib.sha256(b'b')\n")

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
    first = gerion_cbom.scan_directory(str(copy_a))
    second = gerion_cbom.scan_directory(str(copy_a))
    other_machine = gerion_cbom.scan_directory(str(copy_b))
    assert first == second == other_machine
    parsed = validate_bom(first)
    assert parsed["metadata"]["timestamp"] == "1970-01-01T00:00:00Z"

    monkeypatch.delenv("SOURCE_DATE_EPOCH")
    run1 = validate_bom(gerion_cbom.scan_directory(str(copy_a)))
    run2 = validate_bom(gerion_cbom.scan_directory(str(copy_a)))
    assert run1["serialNumber"] != run2["serialNumber"]
    for doc in (run1, run2):
        del doc["serialNumber"], doc["metadata"]["timestamp"]
    assert run1 == run2


def test_dependency_graph_and_metadata(tmp_path: Path) -> None:
    project = tmp_path / "demo-service"
    project.mkdir()
    (project / "pyproject.toml").write_text('[project]\nname = "demo-service"\nversion = "1.4.2"\n')
    (project / "main.py").write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "hashlib.sha256(b'x')\n"
        "rsa.generate_private_key(65537, 2048)\n"
    )

    for version, schema in (("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)):
        bom = validate_bom(gerion_cbom.scan_directory(str(project), spec_version=version), schema)
        assert_all_refs_resolve(bom)

        app_comp = bom["metadata"]["component"]
        assert app_comp == {
            "bom-ref": "app:demo-service",
            "type": "application",
            "name": "demo-service",
            "version": "1.4.2",
        }
        assert bom["metadata"]["tools"]["components"][0]["name"] == "gerion-cbom"

        deps = {edge["ref"]: edge for edge in bom["dependencies"]}
        app_deps = set(deps["app:demo-service"]["dependsOn"])
        assert "pkg:pypi/cryptography" in app_deps
        assert "pkg:pypi/python" in app_deps
        assert "crypto/algorithm/rsa-2048@1.2.840.113549.1.1.1" in app_deps
        assert "crypto/algorithm/sha-256@2.16.840.1.101.3.4.2.1" in app_deps
        assert "crypto/private-key/rsa-2048" in app_deps

        assert deps["pkg:pypi/cryptography"]["provides"] == [
            "crypto/algorithm/rsa-2048@1.2.840.113549.1.1.1"
        ]
        assert deps["pkg:pypi/python"]["provides"] == [
            "crypto/algorithm/sha-256@2.16.840.1.101.3.4.2.1"
        ]
        assert deps["crypto/private-key/rsa-2048"]["dependsOn"] == [
            "crypto/algorithm/rsa-2048@1.2.840.113549.1.1.1"
        ]

    overridden = validate_bom(gerion_cbom.scan_directory(str(project), name="custom-name"))
    assert overridden["metadata"]["component"]["name"] == "custom-name"
    assert overridden["metadata"]["component"]["bom-ref"] == "app:custom-name"

    maven_dir = tmp_path / "maven-service"
    maven_dir.mkdir()
    (maven_dir / "pom.xml").write_text(
        "<project><artifactId>maven-service</artifactId><version>2.5.0</version></project>"
    )
    (maven_dir / "App.java").write_text(
        'import javax.crypto.Cipher;\nclass App { void f() { Cipher.getInstance("AES"); } }\n'
    )
    maven_bom = validate_bom(gerion_cbom.scan_directory(str(maven_dir)))
    assert_all_refs_resolve(maven_bom)
    assert maven_bom["metadata"]["component"]["version"] == "2.5.0"
    maven_deps = {edge["ref"]: edge for edge in maven_bom["dependencies"]}
    assert maven_deps["pkg:maven/java/jce"]["provides"] == [
        "crypto/algorithm/aes@2.16.840.1.101.3.4.1"
    ]


def test_partial_scan_reports_failures_and_preserves_findings(tmp_path: Path) -> None:
    (tmp_path / "good.py").write_text("hashlib.sha256()\n")
    (tmp_path / "bad.py").write_bytes(b"\xff")
    (tmp_path / "partial.py").write_text("hashlib.md5()\nif :\n")
    (tmp_path / "notes.txt").write_text("ignored")
    output = tmp_path / "result.json"

    result = CliRunner().invoke(gerion_cbom.app, [str(tmp_path), "-o", str(output)])
    assert result.exit_code == 0, result.output
    assert "Files scanned: 1  Failed: 2  Traversal errors: 0" in result.output
    assert "bad.py" in result.output and "partial.py" in result.output
    bom = validate_bom(output.read_text())
    assert {c["name"] for c in bom["components"]} == {"SHA-256", "MD5"}
    errors = [
        p["value"] for p in bom["metadata"]["properties"] if p["name"] == "gerion:cbom:scan-error"
    ]
    assert any("partial.py" in e and "syntax" in e for e in errors)
    assert any("bad.py" in e and "UTF-8" in e.upper() for e in errors)


def test_traversal_error_reports_path(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    bom = validate_bom(gerion_cbom.scan_directory(str(missing)))
    properties = bom["metadata"]["properties"]
    assert {"name": "gerion:cbom:walk-errors", "value": "1"} in properties
    assert any(
        p["name"] == "gerion:cbom:scan-error" and str(missing) in p["value"] for p in properties
    )


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_registry_families_security_levels_and_evidence(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "sample.py").write_text(
        "import hashlib\nfrom argon2 import PasswordHasher\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\n"
        "hashlib.sha256()\nhashlib.sha3_256()\nhashlib.md5()\n"
        "PasswordHasher(time_cost=3, parallelism=2, memory_cost=4096)\n"
        "rsa.generate_private_key(65537, 2048)\nChaCha20Poly1305(key)\n"
    )
    (tmp_path / "Test.java").write_text(
        "class Test { void run() {\n"
        'Signature.getInstance("ES256"); Signature.getInstance("PS256"); Signature.getInstance("RS256");\n'
        'Mac.getInstance("HmacSHA256");\n'
        'String name = "ML-KEM-768"; KeyPairGenerator.getInstance(name);\n'
        'Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");\n'
        'SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");\n'
        'Cipher.getInstance("PBEWithSHA1AndDESede");\n'
        "} }"
    )
    bom = validate_bom(gerion_cbom.scan_directory(str(tmp_path), spec_version=version), schema)
    assets = {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    props = {n: c["cryptoProperties"]["algorithmProperties"] for n, c in assets.items()}
    families = {
        "SHA-256": "SHA-2",
        "SHA3-256": "SHA-3",
        "HMAC-SHA-256": "HMAC",
        "ECDSA-P-256-SHA-256": "ECDSA",
        "RSA-PSS-SHA-256": "RSASSA-PSS",
        "RSA-PKCS1-1.5-SHA-256": "RSASSA-PKCS1",
        "RSA-OAEP-SHA-256": "RSAES-OAEP",
        "Argon2id-4096-3-2": "Argon2",
        "ChaCha20-Poly1305": "ChaCha20",
        "PBKDF2-SHA-256": "PBKDF2",
    }
    for name, family in families.items():
        assert props[name].get("algorithmFamily") == (family if version == "1.7" else None)
    assert props["RSA-2048"]["classicalSecurityLevel"] == 112
    assert props["RSA-2048"]["nistQuantumSecurityLevel"] == 0
    assert props["ML-KEM-768"]["nistQuantumSecurityLevel"] == 3
    assert props["MD5"]["classicalSecurityLevel"] == 0
    assert props["SHA3-256"]["nistQuantumSecurityLevel"] == 2
    for name, confidence in [
        ("HMAC-SHA-256", 1.0),
        ("ML-KEM-768", 0.8),
        ("Argon2id-4096-3-2", 0.6),
        ("PBEWithSHA1AndDESede", 0.8),
    ]:
        assert assets[name]["evidence"]["identity"] == [
            {
                "field": "name",
                "confidence": confidence,
                "methods": [{"technique": "source-code-analysis", "confidence": confidence}],
            }
        ]
    [occurrence] = assets["HMAC-SHA-256"]["evidence"]["occurrences"]
    assert occurrence["symbol"] == "Mac.getInstance"
    assert occurrence["additionalContext"] == '"HmacSHA256"'


def test_proximity_key_confidence(tmp_path: Path) -> None:
    (tmp_path / "Test.java").write_text(
        'class Test { void run() { SecretKey key = null; Cipher.getInstance("AES"); } }'
    )
    bom = validate_bom(gerion_cbom.scan_directory(str(tmp_path)))
    [key] = [
        c
        for c in bom["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    ]
    [identity] = key["evidence"]["identity"]
    assert identity["confidence"] == identity["methods"][0]["confidence"] == 0.4


def test_only_cryptographic_random_sources_are_reported(tmp_path: Path) -> None:
    (tmp_path / "Randoms.java").write_text(
        "class Randoms { void run() { new Random(); new SecureRandom(); ThreadLocalRandom.current(); } }"
    )
    (tmp_path / "calls.py").write_text(
        "import random, secrets, os\ntoken = random.choice(items)\nsecrets.token_bytes(4)\nos.urandom(4)\n"
    )
    bom = validate_bom(
        gerion_cbom.scan_directory(str(tmp_path), spec_version="1.7"), SchemaVersion.V1_7
    )
    assets = {
        c["name"]: c["cryptoProperties"]["algorithmProperties"]
        for c in bom["components"]
        if c.get("cryptoProperties")
    }
    # Non-cryptographic generators are reported only at a security use (Phases 9 and 12).
    assert assets.keys() == {"os.urandom", "secrets", "SecureRandom", "random"}
    for name, props in assets.items():
        assert props["primitive"] == ("other" if name == "random" else "drbg")
        assert props.get("classicalSecurityLevel") == (0 if name == "random" else None)
        assert "algorithmFamily" not in props


def test_aes_mode_identity_merges_across_handlers(tmp_path: Path) -> None:
    (tmp_path / "Factory.java").write_text(
        'class Factory { void run() { Cipher.getInstance("AES/GCM"); } }'
    )
    (tmp_path / "example.py").write_text(
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "Cipher(algorithms.AES(key), modes.GCM(iv))\n"
    )
    bom = validate_bom(
        gerion_cbom.scan_directory(str(tmp_path), spec_version="1.7"), SchemaVersion.V1_7
    )
    by_name = {c["name"]: c for c in bom["components"]}
    [gcm] = [c for c in bom["components"] if c["name"] == "AES-GCM"]
    assert gcm["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] == "AES"
    assert gcm["cryptoProperties"]["oid"] == "2.16.840.1.101.3.4.1"
    assert {o["location"] for o in gcm["evidence"]["occurrences"]} == {"Factory.java", "example.py"}
    # The cipher that `Cipher(...)` takes is the same asset, not a second one without a mode.
    assert "AES" not in by_name
