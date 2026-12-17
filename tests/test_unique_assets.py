# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""One key, cipher or generator in the code is one asset in the CBOM, with one name."""

import json
from pathlib import Path

import gerion_cbom
import pytest

JAVA = """import java.security.*;
import java.security.spec.*;
import javax.crypto.*;

class Sample {{
    void run(byte[] data, SecretKey other) throws Exception {{
{body}
    }}
}}
"""

KOTLIN = """import java.security.*
import javax.crypto.*

fun run() {{
{body}
}}
"""


def assets(tmp_path: Path, source: str, name: str = "Sample.java") -> list[tuple[str, str]]:
    """The (type, name) of every cryptographic component, duplicates included."""
    (tmp_path / name).write_text(source)
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    found = []
    for component in bom["components"]:
        if component["type"] == "library":
            continue
        crypto = component["cryptoProperties"]
        material = crypto.get("relatedCryptoMaterialProperties", {})
        found.append((material.get("type", crypto["assetType"]), component["name"]))
    return sorted(found)


@pytest.mark.parametrize(
    ("algorithm", "bits", "name"),
    [
        ("RSA", 2048, "RSA-2048"),
        ("RSA", 3072, "RSA-3072"),
        ("DSA", 2048, "DSA-2048"),
        ("DH", 2048, "DH-2048"),
        ("DiffieHellman", 2048, "DH-2048"),
    ],
)
def test_generated_key_pair_is_one_algorithm_and_one_key(
    tmp_path: Path, algorithm: str, bits: int, name: str
) -> None:
    body = f"""KeyPairGenerator generator = KeyPairGenerator.getInstance("{algorithm}");
generator.initialize({bits});
KeyPair pair = generator.generateKeyPair();"""
    # A key names its type, so that it is not the algorithm's name again.
    assert assets(tmp_path, JAVA.format(body=body)) == [("algorithm", name), ("key", f"{name}-key")]


def test_kotlin_generated_key_pair_is_one_algorithm_and_one_key(tmp_path: Path) -> None:
    body = """val generator = KeyPairGenerator.getInstance("RSA")
generator.initialize(3072)
val pair: KeyPair = generator.generateKeyPair()"""
    found = assets(tmp_path, KOTLIN.format(body=body), "Sample.kt")
    assert found == [("algorithm", "RSA-3072"), ("key", "RSA-3072-key")]


def test_curve_belongs_to_every_use_of_the_generator(tmp_path: Path) -> None:
    body = """KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
generator.initialize(new ECGenParameterSpec("secp256r1"));
KeyPair pair = generator.generateKeyPair();"""
    found = assets(tmp_path, JAVA.format(body=body))
    assert found == [("algorithm", "EC-P-256"), ("key", "EC-P-256-key")]


@pytest.mark.parametrize("declared", ["SecretKey", "Key"])
def test_declared_key_is_the_generated_key(tmp_path: Path, declared: str) -> None:
    body = f"""KeyGenerator generator = KeyGenerator.getInstance("AES");
generator.init(256);
{declared} key = generator.generateKey();"""
    found = assets(tmp_path, JAVA.format(body=body))
    assert found == [("algorithm", "AES-256"), ("secret-key", "AES-256-secret-key")]


def test_private_half_of_a_pair_keeps_its_type_and_size(tmp_path: Path) -> None:
    body = """KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
generator.initialize(2048);
PrivateKey key = generator.generateKeyPair().getPrivate();"""
    found = assets(tmp_path, JAVA.format(body=body))
    assert found == [
        ("algorithm", "RSA-2048"),
        ("key", "RSA-2048-key"),
        ("private-key", "RSA-2048-private-key"),
    ]


def test_mac_key_does_not_repeat_the_digest_size(tmp_path: Path) -> None:
    body = """KeyGenerator generator = KeyGenerator.getInstance("HmacSHA256");
generator.init(256);
generator.generateKey();"""
    found = assets(tmp_path, JAVA.format(body=body))
    assert found == [("algorithm", "HMAC-SHA-256"), ("secret-key", "HMAC-SHA-256-secret-key")]


AES_KEYS = """KeyGenerator generator = KeyGenerator.getInstance("AES");
generator.init(256);
SecretKey key = generator.generateKey();
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, key);
"""


def test_cipher_takes_the_size_of_its_key(tmp_path: Path) -> None:
    names = [n for kind, n in assets(tmp_path, JAVA.format(body=AES_KEYS)) if kind == "algorithm"]
    assert names == ["AES-256", "AES-256-GCM"]


def test_cipher_with_different_keys_keeps_its_own_name(tmp_path: Path) -> None:
    body = AES_KEYS + "cipher.init(Cipher.DECRYPT_MODE, other);"
    names = [n for kind, n in assets(tmp_path, JAVA.format(body=body)) if kind == "algorithm"]
    assert names == ["AES-256", "AES-256-GCM", "AES-GCM"]


def test_derived_key_is_one_kdf_and_one_key(tmp_path: Path) -> None:
    body = """SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
SecretKey key = factory.generateSecret(null);"""
    found = assets(tmp_path, JAVA.format(body=body))
    assert found == [
        ("algorithm", "PBKDF2-SHA-256"),
        ("secret-key", "PBKDF2-SHA-256-secret-key"),
    ]


def test_each_curve_has_its_own_name(tmp_path: Path) -> None:
    source = """from cryptography.hazmat.primitives.asymmetric import ec

ec.generate_private_key(ec.SECP256R1())
ec.generate_private_key(ec.SECP384R1())
ec.generate_private_key(ec.SECP256K1())
"""
    names = [n for kind, n in assets(tmp_path, source, "sample.py") if kind == "algorithm"]
    assert names == ["EC-P-256", "EC-P-384", "EC-secp256k1"]


def test_gcm_without_padding_is_the_same_algorithm(tmp_path: Path) -> None:
    (tmp_path / "seal.py").write_text(
        "from Crypto.Cipher import AES\n\n\ndef seal(key):\n    return AES.new(key, AES.MODE_GCM)\n"
    )
    found = assets(tmp_path, JAVA.format(body='Cipher.getInstance("AES/GCM/NoPadding");'))
    assert found == [("algorithm", "AES-GCM")]


def test_oaep_spellings_are_one_algorithm(tmp_path: Path) -> None:
    (tmp_path / "Other.java").write_text(
        "import com.nimbusds.jose.JWEAlgorithm;\n"
        "class Other { JWEAlgorithm a = JWEAlgorithm.RSA_OAEP_256; }\n"
    )
    body = 'Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");'
    names = [n for kind, n in assets(tmp_path, JAVA.format(body=body)) if kind == "algorithm"]
    assert names == ["RSA-OAEP-SHA-256"]


@pytest.mark.parametrize("version", ["1.6", "1.7"])
def test_policy_judges_names_with_a_curve(version: str) -> None:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": version,
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "EC-P-256",
                "cryptoProperties": {"assetType": "algorithm"},
            }
        ],
    }
    verdicts = gerion_cbom.policy.evaluate_bom(bom).verdicts
    assert [v["result"] for v in verdicts] == ["quantum-vulnerable"]
