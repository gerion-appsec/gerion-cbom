# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

import json

import gerion_cbom


def test_python_crypto_detection():
    code = """
import hashlib
from cryptography.hazmat.primitives.ciphers import algorithms

h = hashlib.sha256()
# c = algorithms.AES(key) 
hashlib.new("md5")
    """
    results_json = gerion_cbom.scan_code_str(code, "python")
    results = json.loads(results_json)

    assert len(results) >= 2

    names = [c["name"] for c in results]
    assert any("SHA-256" in name for name in names), f"SHA-256 not found in {names}"
    assert any("MD5" in name for name in names), f"MD5 not found in {names}"

    # Verify strict schema compliance
    sha256 = next(c for c in results if "SHA-256" in c["name"])
    assert sha256["type"] == "cryptographic-asset"
    assert sha256["cryptoProperties"]["oid"] == "2.16.840.1.101.3.4.2.1"
    assert sha256["cryptoProperties"]["assetType"] == "algorithm"
    assert sha256["cryptoProperties"]["algorithmProperties"]["primitive"] == "hash"


def test_java_crypto_detection():
    code = """
    class Test {
        void clean() {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            Cipher.getInstance("RSA"); 
        }
    }
    """
    results_json = gerion_cbom.scan_code_str(code, "java")
    results = json.loads(results_json)

    assert len(results) >= 2

    names = [c["name"] for c in results]
    assert any("AES" in name for name in names), f"AES not found in {names}"
    assert any("RSA" in name for name in names), f"RSA not found in {names}"

    # Verify strict OID for RSA
    rsa = next(c for c in results if "RSA" in c["name"])
    assert rsa["cryptoProperties"]["oid"] == "1.2.840.113549.1.1.1"


def _base_algo_props(finding: dict) -> tuple[str | None, str | None, str | None, list[str]]:
    props = finding["cryptoProperties"]
    algo = props["algorithmProperties"]
    return (
        props.get("oid"),
        algo.get("primitive"),
        algo.get("parameterSetIdentifier"),
        algo.get("cryptoFunctions", []),
    )


def test_cross_language_base_property_parity() -> None:
    java_jca = json.loads(
        gerion_cbom.scan_code_str(
            'class A { void f() { MessageDigest.getInstance("SHA-256"); } }',
            "java",
        )
    )
    java_ctor = json.loads(
        gerion_cbom.scan_code_str(
            "class B { void f() { new SHA256Digest(); } }",
            "java",
        )
    )
    py_hashes = json.loads(
        gerion_cbom.scan_code_str(
            "from cryptography.hazmat.primitives import hashes\nhashes.SHA256()\n",
            "python",
        )
    )

    sha_jca = next(f for f in java_jca if f["name"] == "SHA-256")
    sha_ctor = next(f for f in java_ctor if f["name"] == "SHA-256")
    sha_py = next(f for f in py_hashes if f["name"] == "SHA-256")

    expected_sha = ("2.16.840.1.101.3.4.2.1", "hash", "256", ["digest"])
    assert _base_algo_props(sha_jca) == expected_sha
    assert _base_algo_props(sha_ctor) == expected_sha
    assert _base_algo_props(sha_py) == expected_sha

    java_aes256 = json.loads(
        gerion_cbom.scan_code_str(
            'class C { void f() { Cipher.getInstance("AES-256"); } }',
            "java",
        )
    )
    aes256 = next(f for f in java_aes256 if f["name"] == "AES-256")
    # The NIST arcs under AES name a mode too (.42 is AES-256-CBC): without one, the AES OID.
    assert _base_algo_props(aes256) == (
        "2.16.840.1.101.3.4.1",
        "block-cipher",
        "256",
        ["encrypt", "decrypt"],
    )

    java_mldsa = json.loads(
        gerion_cbom.scan_code_str(
            """
            import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;
            import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
            import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyParameters;
            class D {
                void f() {
                    Signature.getInstance("ML-DSA-44");
                    MLDSASigner s = new MLDSASigner();
                    s.init(true, new MLDSAKeyParameters(true, MLDSAParameters.ml_dsa_44));
                }
            }
            """,
            "java",
        )
    )
    mldsa_findings = [f for f in java_mldsa if f["name"] == "ML-DSA-44"]
    assert len(mldsa_findings) == 2
    expected_mldsa = ("2.16.840.1.101.3.4.3.17", "signature", "44", ["sign", "verify"])
    assert _base_algo_props(mldsa_findings[0]) == expected_mldsa
    assert _base_algo_props(mldsa_findings[1]) == expected_mldsa


def test_registry_names_keep_oids() -> None:
    fixtures = {
        "java": (
            'class Demo { void run() { Signature.getInstance("SHA256withRSA"); Mac.getInstance("HmacSHA256"); } }',
            {
                "RSA-PKCS1-1.5-SHA-256": "1.2.840.113549.1.1.11",
                "HMAC-SHA-256": "1.2.840.113549.2.9",
            },
        ),
        "python": ("import hashlib\nhashlib.sha3_256()", {"SHA3-256": "2.16.840.1.101.3.4.2.8"}),
    }
    for language, (source, expected) in fixtures.items():
        findings = json.loads(gerion_cbom.scan_code_str(source, language))
        assert {
            f["name"]: f["cryptoProperties"]["oid"]
            for f in findings
            if f["type"] == "cryptographic-asset"
        } == expected
