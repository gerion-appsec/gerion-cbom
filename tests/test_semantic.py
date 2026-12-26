# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from typer.testing import CliRunner


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_schema_and_evidence_links(tmp_path, version, schema):
    (tmp_path / "example.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec, rsa as r\n"
        "from cryptography.hazmat.primitives.keywrap import aes_key_wrap\n"
        "ec.generate_private_key(ec.SECP384R1())\n"
        "r.generate_private_key(key_size=bits, public_exponent=65537)\n"
        "r.generate_private_key(65537, 0x1000)\n"
        "aes_key_wrap(b'0123456789abcdef', key)\n"
    )
    output = tmp_path / "out.json"
    result = CliRunner().invoke(
        gerion_cbom.app, [str(tmp_path), "--spec-version", version, "-o", str(output)]
    )
    assert result.exit_code == 0, result.output
    raw = output.read_text()
    assert JsonStrictValidator(schema).validate_str(raw) is None
    assert "0123456789abcdef" not in raw
    bom = json.loads(raw)
    assert bom["specVersion"] == version
    components = {c["bom-ref"]: c for c in bom["components"]}
    depends = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
    keys = {}
    for ref, c in components.items():
        p = c.get("cryptoProperties", {})
        if material := p.get("relatedCryptoMaterialProperties"):
            keys[c["evidence"]["occurrences"][0]["line"]] = material.get("size")
            [parent] = depends[ref]
            assert material["algorithmRef"] == parent
            for occ in c["evidence"]["occurrences"]:
                assert occ in components[parent]["evidence"]["occurrences"]
            if version == "1.7":
                assert material["relatedCryptographicAssets"] == [
                    {"type": "algorithm", "ref": parent}
                ]
            else:
                assert "relatedCryptographicAssets" not in material
    assert keys == {3: None, 4: None, 5: 4096}
    algorithms = {
        c["name"]: c["cryptoProperties"]["algorithmProperties"]
        for c in components.values()
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    wrap = algorithms["AES-128-KeyWrap"]
    assert wrap["primitive"] == ("key-wrap" if version == "1.7" else "other")
    if version == "1.7":
        assert algorithms["EC-P-384"]["ellipticCurve"] == "nist/P-384"
        assert wrap["algorithmFamily"] == "AES"
    else:
        assert algorithms["EC-P-384"]["curve"] == "nist/P-384"
        assert "ellipticCurve" not in algorithms["EC-P-384"]
        assert "algorithmFamily" not in wrap


def test_rebound_modules_and_conditional_sizes(tmp_path):
    (tmp_path / "sample.py").write_text(
        "from unrelated import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "hashes.SHA256()\n"
        "def local(rsa):\n"
        "    rsa.generate_private_key(65537, 2048)\n"
        "bits = 2048\n"
        "if choice:\n"
        "    bits = 4096\n"
        "rsa.generate_private_key(65537, bits)\n"
    )
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    assets = [c for c in bom["components"] if c["type"] == "cryptographic-asset"]
    assert {c["evidence"]["occurrences"][0]["line"] for c in assets} == {9}
    [material] = [
        c["cryptoProperties"]["relatedCryptoMaterialProperties"]
        for c in assets
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    ]
    assert "size" not in material


def test_java_wrapper_requires_unambiguous_signature(tmp_path):
    prefix = "package demo; import javax.crypto.KeyGenerator; class Factory {"
    method = (
        "static Object make(String name, int bits) {"
        "KeyGenerator gen = KeyGenerator.getInstance(name); gen.init(bits); return gen.generateKey(); }"
    )
    factory = tmp_path / "Factory.java"
    factory.write_text(prefix + method + "}")
    caller = tmp_path / "Caller.java"
    caller.write_text('package demo; class Caller { void run() { Factory.make("AES", 256); } }')

    def generated():
        bom = json.loads(gerion_cbom.scan_directory(str(tmp_path), spec_version="1.7"))
        return [
            c["cryptoProperties"]["relatedCryptoMaterialProperties"]
            for c in bom["components"]
            if c["evidence"]["occurrences"][0]["location"] == "Caller.java"
            and c["cryptoProperties"]["assetType"] == "related-crypto-material"
        ]

    [key] = generated()
    assert key["size"] == 256 and key["relatedCryptographicAssets"]
    factory.write_text(
        prefix + method + "static Object make(Object name, int bits) {return null;} }"
    )
    assert generated() == []


def test_pqc_parameter_sets_and_unknowns(tmp_path):
    (tmp_path / "Algorithms.java").write_text(
        "class Algorithms { void test() {\n"
        'Signature.getInstance("SLH-DSA-SHAKE-256F");\n'
        'Signature.getInstance("ML-DSA-44-WITH-SHA512");\n'
        'Signature.getInstance("DILITHIUM2");\n'
        'Signature.getInstance("SLH-DSA-UNREGISTERED");\n'
        "} }"
    )
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path), spec_version="1.7"))
    props = {c["name"]: c["cryptoProperties"] for c in bom["components"]}
    assert props["SLH-DSA-SHAKE-256F"]["oid"] == "2.16.840.1.101.3.4.3.31"
    assert props["ML-DSA-44-with-SHA512"]["oid"] == "2.16.840.1.101.3.4.3.32"
    assert "oid" not in props["DILITHIUM2"]
    assert "algorithmFamily" not in props["SLH-DSA-UNREGISTERED"]["algorithmProperties"]


@pytest.mark.parametrize(
    ("name", "source", "expected"),
    [
        ("A.java", 'SecretKey key = null; Cipher.getInstance("AES/GCM/NoPadding");', "secret-key"),
        ("A.java", 'PrivateKey key = null; KeyAgreement.getInstance("X25519");', "private-key"),
        ("A.java", 'KeyPair pair = null; Cipher.getInstance("RSA");', "key"),
        ("A.java", "SecretKey key = null; new AESWrapEngine();", "secret-key"),
        (
            "a.py",
            (
                "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                "from cryptography.hazmat.primitives.serialization import load_pem_private_key\n"
                "key = load_pem_private_key(data, None)\n"
                "other = rsa.generate_private_key(65537, 2048)\n"
            ),
            "private-key",
        ),
    ],
)
def test_a_key_of_unknown_algorithm_takes_none_from_the_file(
    tmp_path: Path, name: str, source: str, expected: str
) -> None:
    if name.endswith(".java"):
        source = f"class A {{ void run() throws Exception {{ {source} }} }}"
    (tmp_path / name).write_text(source)
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    [key] = [c for c in bom["components"] if c["name"] == expected]
    assert key["evidence"]["identity"][0]["confidence"] == 1.0
    assert not any(d["ref"] == key["bom-ref"] and d.get("dependsOn") for d in bom["dependencies"])


@pytest.mark.parametrize(
    ("name", "source"),
    [
        (
            "A.java",
            (
                "class A { void run() throws Exception {\n"
                'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);\n'
                "KeyPair pair = g.generateKeyPair();\n"
                "PrivateKey key = pair.getPrivate();\n"
                'Cipher.getInstance("AES/GCM/NoPadding"); KeyAgreement.getInstance("X25519"); } }'
            ),
        ),
        (
            "A.kt",
            (
                "fun run() {\n"
                'val g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048)\n'
                "val pair: KeyPair = g.generateKeyPair()\n"
                "val key: PrivateKey = pair.private\n"
                'Cipher.getInstance("AES/GCM/NoPadding"); KeyAgreement.getInstance("X25519") }'
            ),
        ),
    ],
)
def test_a_key_taken_from_a_pair_has_the_algorithm_of_the_pair(
    tmp_path: Path, name: str, source: str
) -> None:
    (tmp_path / name).write_text(source)
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    [key] = [c for c in bom["components"] if c["name"] == "RSA-2048-private-key"]
    assert [o["line"] for o in key["evidence"]["occurrences"]] == [4]
    assert key["evidence"]["identity"][0]["confidence"] == 1.0
    [algorithm] = [c for c in bom["components"] if c["name"] == "RSA-2048"]
    [parent] = [d["dependsOn"] for d in bom["dependencies"] if d["ref"] == key["bom-ref"]]
    assert parent == [algorithm["bom-ref"]]


@pytest.mark.parametrize("version", ["1.6", "1.7"])
def test_a_key_finds_an_algorithm_whose_name_is_normalised(tmp_path: Path, version: str) -> None:
    (tmp_path / "a.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\n"
        "key = X25519PrivateKey.generate()\n"
    )
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path), spec_version=version))
    names = {c["name"] for c in bom["components"] if c["type"] == "cryptographic-asset"}
    assert names == {"x25519", "x25519-private-key"}


def test_java_wildcard_imports(tmp_path):
    (tmp_path / "WildcardBc.java").write_text(
        "import org.bouncycastle.crypto.modes.*;\n"
        "import org.bouncycastle.crypto.engines.*;\n"
        "class WildcardBc {\n"
        "  void run() {\n"
        "    new GCMBlockCipher(new AESEngine());\n"
        "  }\n"
        "}\n"
    )
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    algos = {
        c["name"]: c["cryptoProperties"]["algorithmProperties"]
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    assert "AES-GCM" in algos
    assert algos["AES-GCM"]["primitive"] == "ae"
    assert algos["AES-GCM"]["mode"] == "gcm"

    # Cross-file KeyGenerator wrapper with wildcard javax.crypto.* import
    wrapper_dir = tmp_path / "wrapper"
    wrapper_dir.mkdir()
    (wrapper_dir / "Factory.java").write_text(
        "package demo;\n"
        "import javax.crypto.*;\n"
        "class Factory {\n"
        "  static SecretKey make(String name, int bits) throws Exception {\n"
        "    KeyGenerator gen = KeyGenerator.getInstance(name);\n"
        "    gen.init(bits);\n"
        "    return gen.generateKey();\n"
        "  }\n"
        "}\n"
    )
    caller = wrapper_dir / "Caller.java"
    caller.write_text(
        'package demo; class Caller { void run() throws Exception { Factory.make("AES", 256); } }\n'
    )
    wrapper_bom = json.loads(gerion_cbom.scan_directory(str(wrapper_dir), spec_version="1.7"))
    caller_materials = [
        c["cryptoProperties"]["relatedCryptoMaterialProperties"]
        for c in wrapper_bom["components"]
        if c["evidence"]["occurrences"][0]["location"] == "Caller.java"
        and c.get("cryptoProperties", {}).get("assetType") == "related-crypto-material"
    ]
    assert len(caller_materials) == 1
    assert caller_materials[0]["size"] == 256
    assert caller_materials[0]["relatedCryptographicAssets"]


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_algorithm_ref_present_in_both_schemas(tmp_path, version, schema):
    (tmp_path / "rsa_key.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    )
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    assert JsonStrictValidator(schema).validate_str(raw) is None
    bom = json.loads(raw)

    [rsa_comp] = [
        c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm" and c["name"] == "RSA-2048"
    ]
    [key_comp] = [
        c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "related-crypto-material"
    ]
    material = key_comp["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert material["type"] == "private-key"
    assert material["size"] == 2048
    assert material["algorithmRef"] == rsa_comp["bom-ref"]
    assert key_comp["bom-ref"] == "crypto/private-key/rsa-2048"
    assert key_comp["name"] == "RSA-2048-private-key"


def test_fernet_provides_its_two_algorithms(tmp_path: Path) -> None:
    (tmp_path / "example.py").write_text("from cryptography.fernet import Fernet as F\nF(key)\n")
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path), spec_version="1.7"))
    algorithms = {c["name"]: c for c in bom["components"] if c.get("cryptoProperties")}
    assert algorithms.keys() == {"AES-128-CBC-PKCS7", "HMAC-SHA-256"}
    assert (
        algorithms["AES-128-CBC-PKCS7"]["cryptoProperties"]["algorithmProperties"]["padding"]
        == "pkcs7"
    )
    for component in algorithms.values():
        [occurrence] = component["evidence"]["occurrences"]
        assert (occurrence["symbol"], occurrence["additionalContext"]) == ("Fernet", "F")
    provides = next(
        d["provides"] for d in bom["dependencies"] if d["ref"] == "pkg:pypi/cryptography"
    )
    assert set(provides) == {c["bom-ref"] for c in algorithms.values()}


def test_keygen_and_observed_signatures(tmp_path: Path) -> None:
    (tmp_path / "example.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "import jwt as j\n"
        "key = rsa.generate_private_key(65537, 2048)\n"
        'j.encode(data, other, algorithm="RS256")\n'
        'j.decode(token, other, algorithms=["RS256"])\n'
        'j.encode(data, key, algorithm="RS512")\n'
    )
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    algorithms = {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    assert {
        name: c["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]
        for name, c in algorithms.items()
    } == {
        "RSA-2048": ["keygen"],
        "RSA-PKCS1-1.5-SHA-256": ["sign", "verify"],
        "RSA-PKCS1-1.5-SHA-512-2048": ["sign"],
    }
    assert [
        o["symbol"] for o in algorithms["RSA-PKCS1-1.5-SHA-256"]["evidence"]["occurrences"]
    ] == ["jwt.encode", "jwt.decode"]


def test_java_bound_operations_and_sized_modes(tmp_path: Path) -> None:
    source = (
        "class Example { void run() {\n"
        'var key = new SecretKeySpec(new byte[16], "AES");\n'
        'var cipher = Cipher.getInstance("AES/GCM/NoPadding");\n'
        "cipher.init(Cipher.ENCRYPT_MODE, key);\n"
        'var signature = Signature.getInstance("SHA256withRSA");\n'
        "signature.verify(data);\n"
        "} }"
    )
    (tmp_path / "Example.java").write_text(source)
    raw = json.loads(gerion_cbom.scan_code_str(source, "java"))
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    assert {c["name"] for c in raw} == {c["name"] for c in bom["components"]}
    algorithms = {
        c["name"]: c["cryptoProperties"]["algorithmProperties"]
        for c in bom["components"]
        if c["cryptoProperties"]["assetType"] == "algorithm"
    }
    assert algorithms["AES-128-GCM"]["cryptoFunctions"] == ["encrypt"]
    assert algorithms["AES-128-GCM"]["nistQuantumSecurityLevel"] == 1
    assert algorithms["RSA-PKCS1-1.5-SHA-256"]["cryptoFunctions"] == ["verify"]


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_java_library_catalog_access_control_and_self_imports(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "App.java").write_text(
        "package com.example.app;\n"
        "import java.security.Principal;\n"
        "import java.security.PrivilegedAction;\n"
        "import java.security.AccessController;\n"
        "import java.security.Permission;\n"
        "import java.security.ProtectionDomain;\n"
        "import javax.security.auth.Subject;\n"
        "import io.jsonwebtoken.Jwts;\n"
        "import org.jose4j.jws.JsonWebSignature;\n"
        "import com.nimbusds.jose.JWSAlgorithm;\n"
        "import com.auth0.jwt.JWT;\n"
        "import com.auth0.jwk.JwkProvider;\n"
        "import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;\n"
        "import org.apache.shiro.crypto.cipher.AesCipherService;\n"
        "import org.openquantumsafe.KeyEncapsulation;\n"
        "import javax.xml.crypto.dsig.XMLSignature;\n"
        "class App {}\n"
    )
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    assert JsonStrictValidator(schema).validate_str(raw) is None
    bom = json.loads(raw)
    libs = {c["purl"]: c["name"] for c in bom["components"] if c["type"] == "library"}
    assert "pkg:maven/java/jce" not in libs
    assert libs == {
        "pkg:maven/io.jsonwebtoken/jjwt-api": "JJWT",
        "pkg:maven/org.bitbucket.b_c/jose4j": "jose4j",
        "pkg:maven/com.nimbusds/nimbus-jose-jwt": "Nimbus JOSE+JWT",
        "pkg:maven/com.auth0/java-jwt": "Auth0 Java JWT",
        "pkg:maven/com.auth0/jwks-rsa": "Auth0 jwks-rsa",
        "pkg:maven/org.springframework.security/spring-security-crypto": "Spring Security Crypto",
        "pkg:maven/org.apache.shiro/shiro-crypto-core": "Apache Shiro Crypto",
        "pkg:maven/org.openquantumsafe/liboqs-java": "LibOQS-Java",
        "pkg:maven/java/xml-dsig": "Java XML Digital Signature API",
    }

    # Self-imports of packages declared inside the scanned project are suppressed.
    self_dir = tmp_path / "selfproj"
    self_dir.mkdir()
    (self_dir / "OwnCipher.java").write_text(
        "package org.apache.shiro.crypto.cipher;\npublic class OwnCipher {}\n"
    )
    (self_dir / "Consumer.java").write_text(
        "package org.apache.shiro.authc;\n"
        "import org.apache.shiro.crypto.cipher.OwnCipher;\n"
        "public class Consumer {}\n"
    )
    self_bom = json.loads(gerion_cbom.scan_directory(str(self_dir), spec_version=version))
    assert [c for c in self_bom["components"] if c["type"] == "library"] == []


def test_java_package_does_not_hide_python_imports(tmp_path: Path) -> None:
    """A Java `package jose;` hides Java imports of `jose`, never Python ones."""
    (tmp_path / "Own.java").write_text("package jose;\npublic class Own {}\n")
    (tmp_path / "Use.java").write_text(
        "package app;\nimport jose.Own;\nimport io.jsonwebtoken.Jwts;\nclass Use {}\n"
    )
    (tmp_path / "tokens.py").write_text("import jose.jwt\nimport nacl.secret\n")
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    libs = {c["purl"] for c in bom["components"] if c["type"] == "library"}
    assert libs == {
        "pkg:maven/io.jsonwebtoken/jjwt-api",
        "pkg:pypi/python-jose",
        "pkg:pypi/pynacl",
    }


def test_library_rules_follow_the_importing_language(tmp_path: Path) -> None:
    """Imports match the rules of their own ecosystem only."""
    (tmp_path / "App.java").write_text(
        "package app;\nimport tink.Aead;\nimport nacl.Box;\n"
        "import com.nimbusds.jose.JWSAlgorithm;\nclass App {}\n"
    )
    (tmp_path / "app.py").write_text("import com.nimbusds.jose\nimport tink\n")
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    libs = {c["purl"] for c in bom["components"] if c["type"] == "library"}
    assert libs == {"pkg:maven/com.nimbusds/nimbus-jose-jwt", "pkg:pypi/tink"}


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_java_shiro_and_spring_crypto_services(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "ShiroDemo.java").write_text(
        "package com.example;\n"
        "import org.apache.shiro.crypto.cipher.AesCipherService;\n"
        "import org.apache.shiro.crypto.cipher.BlowfishCipherService;\n"
        "import org.apache.shiro.crypto.cipher.OperationMode;\n"
        "import org.apache.shiro.crypto.cipher.PaddingScheme;\n"
        "import org.apache.shiro.crypto.hash.DefaultHashService;\n"
        "import org.apache.shiro.crypto.hash.Sha256Hash;\n"
        "import org.apache.shiro.crypto.hash.SimpleHash;\n"
        "import org.apache.shiro.authc.credential.DefaultPasswordService;\n"
        "class ShiroDemo {\n"
        "    void run(byte[] data, Object req) {\n"
        "        AesCipherService aes = new AesCipherService();\n"
        "        aes.setMode(OperationMode.CBC);\n"
        "        aes.setPaddingScheme(PaddingScheme.PKCS5);\n"
        "        aes.setKeySize(256);\n"
        "        aes.generateNewKey();\n"
        "        new BlowfishCipherService();\n"
        "        new SimpleHash(Sha256Hash.ALGORITHM_NAME, data);\n"
        "        new Sha256Hash();\n"
        "        DefaultHashService hs = new DefaultHashService();\n"
        '        hs.setDefaultAlgorithmName("argon2id");\n'
        "        hs.computeHash(req);\n"
        "        new DefaultPasswordService();\n"
        "    }\n"
        "}\n"
    )
    (tmp_path / "SpringDemo.java").write_text(
        "package com.example;\n"
        "import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;\n"
        "import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;\n"
        "import org.springframework.security.crypto.encrypt.Encryptors;\n"
        "import org.springframework.security.crypto.keygen.KeyGenerators;\n"
        "import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;\n"
        "import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder;\n"
        "class SpringDemo {\n"
        "    void run() {\n"
        "        new BCryptPasswordEncoder();\n"
        "        new Argon2PasswordEncoder(16, 32, 1, 1 << 12, 3);\n"
        "        Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();\n"
        "        SCryptPasswordEncoder.defaultsForSpringSecurity_v5_8();\n"
        "        Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8();\n"
        '        Encryptors.stronger("pw", "deadbeef");\n'
        '        Encryptors.standard("pw", "deadbeef");\n'
        "        KeyGenerators.secureRandom(16);\n"
        "    }\n"
        "}\n"
    )
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    assert JsonStrictValidator(schema).validate_str(raw) is None
    bom = json.loads(raw)
    algo_components = [
        c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    ]
    algos = {c["name"]: c["cryptoProperties"]["algorithmProperties"] for c in algo_components}
    assert any(
        c["name"] == "AES-256-CBC-PKCS5"
        and c["cryptoProperties"]["algorithmProperties"].get("mode") == "cbc"
        and c["cryptoProperties"]["algorithmProperties"].get("padding") == "pkcs5"
        for c in algo_components
    )
    assert "AES-256-GCM" in algos
    assert algos["AES-256-GCM"]["primitive"] == "ae"
    assert "Blowfish" in algos
    assert "SHA-256" in algos
    assert "Argon2id" in algos
    assert "Argon2id-4096-3-1" in algos
    assert "Argon2id-16384-2-1" in algos
    assert "bcrypt" in algos
    assert "scrypt" in algos
    assert "PBKDF2-SHA-256" in algos
    assert "SecureRandom" in algos


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_java_liboqs_pqc_bindings(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "PqcDemo.java").write_text(
        "package com.example;\n"
        "import org.openquantumsafe.KEMs;\n"
        "import org.openquantumsafe.KeyEncapsulation;\n"
        "import org.openquantumsafe.Rand;\n"
        "import org.openquantumsafe.Signature;\n"
        "import org.openquantumsafe.Sigs;\n"
        "class PqcDemo {\n"
        "    void run(String runtimeAlg, byte[] msg, byte[] pk, byte[] ct) {\n"
        '        KeyEncapsulation kem = new KeyEncapsulation("ML-KEM-768");\n'
        "        kem.generate_keypair();\n"
        "        kem.encap_secret(pk);\n"
        "        kem.decap_secret(ct);\n"
        '        String sigName = "ML-DSA-65";\n'
        "        Signature sig = new Signature(sigName);\n"
        "        sig.sign(msg);\n"
        "        new KeyEncapsulation(runtimeAlg);\n"
        '        KEMs.is_KEM_enabled("ML-KEM-512");\n'
        '        Sigs.is_sig_enabled("SLH_DSA_PURE_SHA2_128S");\n'
        '        Rand.randombytes_switch_algorithm("OpenSSL");\n'
        "        Rand.randombytes(32);\n"
        "    }\n"
        "}\n"
    )
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    assert JsonStrictValidator(schema).validate_str(raw) is None
    bom = json.loads(raw)
    algos = {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    assert set(algos) == {"ML-KEM-768", "ML-KEM-512", "ML-DSA-65", "SLH-DSA-SHA2-128S", "OpenSSL"}
    kem768 = algos["ML-KEM-768"]["cryptoProperties"]
    assert kem768["oid"] == "2.16.840.1.101.3.4.4.2"
    assert kem768["algorithmProperties"]["primitive"] == "kem"
    assert kem768["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    assert set(kem768["algorithmProperties"]["cryptoFunctions"]) == {
        "keygen",
        "encapsulate",
        "decapsulate",
    }
    mldsa65 = algos["ML-DSA-65"]["cryptoProperties"]
    assert mldsa65["oid"] == "2.16.840.1.101.3.4.3.18"
    assert mldsa65["algorithmProperties"]["cryptoFunctions"] == ["sign"]
    assert algos["ML-DSA-65"]["evidence"]["identity"][0]["confidence"] == pytest.approx(0.8)


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_java_cross_file_constants_and_jca_rules(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "CryptoAlgorithms.java").write_text(
        "package com.example;\n"
        "public interface CryptoAlgorithms {\n"
        '    String RS256 = "RS256";\n'
        '    String SHA256_RSA = "SHA256withRSA";\n'
        '    String HMAC_256 = "HmacSHA256";\n'
        "}\n"
    )
    (tmp_path / "HashHelper.java").write_text(
        "package com.example;\n"
        "import java.security.MessageDigest;\n"
        "class HashHelper {\n"
        "    static byte[] digest(String alg, byte[] data) {\n"
        "        try {\n"
        "            MessageDigest md = MessageDigest.getInstance(alg);\n"
        "            return md.digest(data);\n"
        "        } catch (Exception e) { throw new RuntimeException(e); }\n"
        "    }\n"
        "}\n"
    )
    (tmp_path / "Usage.java").write_text(
        "package com.example;\n"
        "import java.security.KeyPairGenerator;\n"
        "import java.security.SecureRandom;\n"
        "import java.security.Signature;\n"
        "import java.security.cert.CertificateFactory;\n"
        "import java.security.spec.ECGenParameterSpec;\n"
        "import java.security.spec.RSAKeyGenParameterSpec;\n"
        "import javax.crypto.Cipher;\n"
        "import javax.crypto.KeyAgreement;\n"
        "import javax.crypto.Mac;\n"
        "import javax.crypto.spec.OAEPParameterSpec;\n"
        "import org.bouncycastle.crypto.generators.Argon2BytesGenerator;\n"
        "import org.bouncycastle.crypto.generators.OpenBSDBCrypt;\n"
        "import org.bouncycastle.crypto.params.Argon2Parameters;\n"
        "class Usage {\n"
        "    void run(byte[] data, java.security.Key key) throws Exception {\n"
        "        Signature.getInstance(CryptoAlgorithms.SHA256_RSA);\n"
        "        Mac mac = Mac.getInstance(CryptoAlgorithms.HMAC_256);\n"
        "        mac.doFinal(data);\n"
        '        KeyAgreement ka = KeyAgreement.getInstance("ECDH");\n'
        "        ka.doPhase(key, true);\n"
        '        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");\n'
        "        rsa.initialize(new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4));\n"
        '        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");\n'
        '        ec.initialize(new ECGenParameterSpec("secp384r1"));\n'
        "        SecureRandom.getInstanceStrong();\n"
        '        CertificateFactory.getInstance("X.509");\n'
        '        Cipher.getInstance("AESWrap_128");\n'
        '        new OAEPParameterSpec("SHA-256", "MGF1", null, null);\n'
        '        HashHelper.digest("SHA-512", data);\n'
        "        select(CryptoAlgorithms.RS256);\n"
        "        assertEquals(CryptoAlgorithms.HMAC_256, null);\n"
        "        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)\n"
        "            .withMemoryAsKB(19456).withIterations(2).withParallelism(1).build();\n"
        "        new Argon2BytesGenerator().init(params);\n"
        '        OpenBSDBCrypt.generate("pw".toCharArray(), data, 12);\n'
        "    }\n"
        "    void select(String a) {}\n"
        "    void assertEquals(Object a, Object b) {}\n"
        "}\n"
    )
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    assert JsonStrictValidator(schema).validate_str(raw) is None
    bom = json.loads(raw)
    algos = {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    certs = [
        c["name"]
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "certificate"
    ]
    assert certs == ["X.509"]
    assert "RSA-PKCS1-1.5-SHA-256" in algos
    assert algos["RSA-PKCS1-1.5-SHA-256"]["evidence"]["identity"][0]["confidence"] == pytest.approx(
        0.8
    )
    assert "HMAC-SHA-256" in algos
    assert (
        "tag" in algos["HMAC-SHA-256"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]
    )
    assert "ECDH" in algos
    assert "RSA-3072" in algos
    assert (
        algos["RSA-3072"]["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"]
        == 128
    )
    ec_props = algos["EC-P-384"]["cryptoProperties"]["algorithmProperties"]
    if version == "1.7":
        assert ec_props["ellipticCurve"] == "nist/P-384"
    else:
        assert ec_props["curve"] == "nist/P-384"
    assert "SecureRandom" in algos
    assert "AES-128-KeyWrap" in algos
    assert "RSA-OAEP-SHA-256" in algos
    assert "SHA-512" in algos
    assert "Argon2id-19456-2-1" in algos
    assert "bcrypt" in algos


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_java_jose_jjwt(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "JjwtDemo.java").write_text(
        "package com.example;\n"
        "import io.jsonwebtoken.Jwts;\n"
        "import io.jsonwebtoken.JwtParser;\n"
        "import io.jsonwebtoken.SignatureAlgorithm;\n"
        "import java.security.Key;\n"
        "import java.security.KeyPair;\n"
        "import java.security.PublicKey;\n"
        "import javax.crypto.SecretKey;\n"
        "class JjwtDemo {\n"
        "    void run(Key k, PublicKey pub, String token) {\n"
        "        SecretKey hsKey = Jwts.SIG.HS256.key().build();\n"
        '        String t1 = Jwts.builder().subject("alice").signWith(hsKey, Jwts.SIG.HS256).compact();\n'
        "        Jwts.parser().verifyWith(hsKey).build().parseSignedClaims(t1);\n"
        "        KeyPair kp = Jwts.SIG.RS256.keyPair().build();\n"
        "        Jwts.builder().signWith(kp.getPrivate(), Jwts.SIG.RS256).compact();\n"
        "        JwtParser parser = Jwts.parser().verifyWith(kp.getPublic()).build();\n"
        "        parser.parseSignedClaims(token);\n"
        "        Jwts.builder().signWith(k, Jwts.SIG.ES256).compact();\n"
        "        Jwts.builder().signWith(k, Jwts.SIG.EdDSA).compact();\n"
        "        Jwts.builder().signWith(SignatureAlgorithm.HS512, k).compact();\n"
        "        Jwts.builder().signWith(io.jsonwebtoken.SignatureAlgorithm.PS256, k).compact();\n"
        "        Jwts.builder().encryptWith(pub, Jwts.KEY.RSA_OAEP_256, Jwts.ENC.A256GCM).compact();\n"
        "        Object kw = Jwts.KEY.A256KW;\n"
        "        Object ecdh = Jwts.KEY.ECDH_ES_A256KW;\n"
        "        Object pbes = Jwts.KEY.PBES2_HS512_A256KW;\n"
        "        Object cbc = Jwts.ENC.A128CBC_HS256;\n"
        "        int minBits = Jwts.SIG.HS384.getKeyBitLength();\n"
        "    }\n"
        "}\n"
    )
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    assert JsonStrictValidator(schema).validate_str(raw) is None
    bom = json.loads(raw)
    algos = {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    assert "HMAC-SHA-384" not in algos  # getKeyBitLength() metadata read only
    for expected in (
        "HMAC-SHA-256",
        "HMAC-SHA-512",
        "RSA-PKCS1-1.5-SHA-256",
        "RSA-PSS-SHA-256",
        "ECDSA-P-256-SHA-256",
        "Ed25519",
        "RSA-OAEP-SHA-256",
        "AES-256-GCM",
        "AES-256-KeyWrap",
        "ECDH",
        "PBKDF2-SHA-512",
        "AES-128-CBC",
    ):
        assert expected in algos, f"{expected} missing from {sorted(algos)}"
    assert set(
        algos["HMAC-SHA-256"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]
    ) == {"keygen", "sign", "verify"}
    assert set(
        algos["RSA-PKCS1-1.5-SHA-256"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]
    ) == {"keygen", "sign", "verify"}
    assert algos["ECDSA-P-256-SHA-256"]["cryptoProperties"]["algorithmProperties"][
        "cryptoFunctions"
    ] == ["sign"]
    curve_field = "ellipticCurve" if version == "1.7" else "curve"
    assert (
        algos["ECDSA-P-256-SHA-256"]["cryptoProperties"]["algorithmProperties"][curve_field]
        == "nist/P-256"
    )
    kw_prim = "key-wrap" if version == "1.7" else "other"
    assert (
        algos["AES-256-KeyWrap"]["cryptoProperties"]["algorithmProperties"]["primitive"] == kw_prim
    )
    deps = {d["ref"]: d for d in bom["dependencies"]}
    jjwt_provides = set(deps["pkg:maven/io.jsonwebtoken/jjwt-api"]["provides"])
    assert algos["RSA-PKCS1-1.5-SHA-256"]["bom-ref"] in jjwt_provides
    assert algos["AES-256-GCM"]["bom-ref"] in jjwt_provides


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_java_jose_jose4j(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "Jose4jDemo.java").write_text(
        "package com.example;\n"
        "import org.jose4j.jwe.ContentEncryptionAlgorithmIdentifiers;\n"
        "import org.jose4j.jwe.JsonWebEncryption;\n"
        "import org.jose4j.jwe.KeyManagementAlgorithmIdentifiers;\n"
        "import org.jose4j.jws.AlgorithmIdentifiers;\n"
        "import org.jose4j.jws.JsonWebSignature;\n"
        "class Jose4jDemo {\n"
        "    void run() throws Exception {\n"
        "        JsonWebSignature signer = new JsonWebSignature();\n"
        "        signer.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);\n"
        "        signer.getCompactSerialization();\n"
        "        JsonWebSignature verifier = new JsonWebSignature();\n"
        "        verifier.setAlgorithmHeaderValue(AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256);\n"
        "        verifier.verifySignature();\n"
        "        JsonWebSignature literalJws = new JsonWebSignature();\n"
        '        literalJws.setAlgorithmHeaderValue("PS384");\n'
        "        literalJws.getCompactSerialization();\n"
        "        JsonWebEncryption jwe = new JsonWebEncryption();\n"
        "        jwe.setAlgorithmHeaderValue(KeyManagementAlgorithmIdentifiers.A128KW);\n"
        "        jwe.setEncryptionMethodHeaderParameter(ContentEncryptionAlgorithmIdentifiers.AES_256_GCM);\n"
        "        jwe.getCompactSerialization();\n"
        "    }\n"
        "}\n"
    )
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    assert JsonStrictValidator(schema).validate_str(raw) is None
    bom = json.loads(raw)
    algos = {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    assert set(algos) == {
        "RSA-PKCS1-1.5-SHA-256",
        "ECDSA-P-256-SHA-256",
        "RSA-PSS-SHA-384",
        "AES-128-KeyWrap",
        "AES-256-GCM",
    }
    assert algos["RSA-PKCS1-1.5-SHA-256"]["cryptoProperties"]["algorithmProperties"][
        "cryptoFunctions"
    ] == ["sign"]
    assert algos["ECDSA-P-256-SHA-256"]["cryptoProperties"]["algorithmProperties"][
        "cryptoFunctions"
    ] == ["verify"]
    assert algos["RSA-PSS-SHA-384"]["cryptoProperties"]["algorithmProperties"][
        "cryptoFunctions"
    ] == ["sign"]
    deps = {d["ref"]: d for d in bom["dependencies"]}
    jose4j_provides = set(deps["pkg:maven/org.bitbucket.b_c/jose4j"]["provides"])
    assert algos["RSA-PKCS1-1.5-SHA-256"]["bom-ref"] in jose4j_provides
    assert algos["AES-128-KeyWrap"]["bom-ref"] in jose4j_provides


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_java_jose_nimbus(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "NimbusDemo.java").write_text(
        "package com.example;\n"
        "import com.nimbusds.jose.EncryptionMethod;\n"
        "import com.nimbusds.jose.JWEAlgorithm;\n"
        "import com.nimbusds.jose.JWEHeader;\n"
        "import com.nimbusds.jose.JWSAlgorithm;\n"
        "import com.nimbusds.jose.JWSHeader;\n"
        "import com.nimbusds.jose.JWSObject;\n"
        "import com.nimbusds.jose.Payload;\n"
        "import com.nimbusds.jose.crypto.ECDSASigner;\n"
        "import com.nimbusds.jose.crypto.ECDSAVerifier;\n"
        "import com.nimbusds.jose.crypto.Ed25519Signer;\n"
        "import com.nimbusds.jose.crypto.Ed25519Verifier;\n"
        "import com.nimbusds.jose.crypto.MACSigner;\n"
        "import com.nimbusds.jose.crypto.MACVerifier;\n"
        "import com.nimbusds.jose.crypto.RSASSASigner;\n"
        "import com.nimbusds.jose.crypto.RSASSAVerifier;\n"
        "class NimbusDemo {\n"
        "    void run(Object key, byte[] secret, Payload payload) throws Exception {\n"
        "        JWSObject jws = new JWSObject(new JWSHeader(JWSAlgorithm.RS256), payload);\n"
        "        jws.sign(new RSASSASigner(key));\n"
        "        jws.verify(new RSASSAVerifier(key));\n"
        "        new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);\n"
        '        JWSAlgorithm parsed = JWSAlgorithm.parse("ES384");\n'
        "        new JWSHeader(parsed);\n"
        "        new ECDSASigner(key);\n"
        "        new ECDSAVerifier(key);\n"
        "        new MACSigner(secret);\n"
        "        new MACVerifier(secret);\n"
        "        new Ed25519Signer(key);\n"
        "        new Ed25519Verifier(key);\n"
        "    }\n"
        "}\n"
    )
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    assert JsonStrictValidator(schema).validate_str(raw) is None
    bom = json.loads(raw)
    algos = {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    for expected in (
        "RSA-PKCS1-1.5-SHA-256",
        "RSA-OAEP-SHA-256",
        "AES-256-GCM",
        "ECDSA-P-384-SHA-384",
        "ECDSA",
        "HMAC",
        "Ed25519",
    ):
        assert expected in algos, f"{expected} missing from {sorted(algos)}"
    assert set(
        algos["RSA-PKCS1-1.5-SHA-256"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]
    ) == {"sign", "verify"}
    assert set(algos["ECDSA"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]) == {
        "sign",
        "verify",
    }
    assert set(algos["HMAC"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]) == {
        "sign",
        "verify",
    }
    assert set(algos["Ed25519"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]) == {
        "sign",
        "verify",
    }
    deps = {d["ref"]: d for d in bom["dependencies"]}
    nimbus_provides = set(deps["pkg:maven/com.nimbusds/nimbus-jose-jwt"]["provides"])
    assert algos["RSA-PKCS1-1.5-SHA-256"]["bom-ref"] in nimbus_provides
    assert algos["Ed25519"]["bom-ref"] in nimbus_provides


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_java_jose_auth0(tmp_path: Path, version: str, schema: SchemaVersion) -> None:
    (tmp_path / "Auth0Demo.java").write_text(
        "package com.example;\n"
        "import com.auth0.jwt.JWT;\n"
        "import com.auth0.jwt.JWTVerifier;\n"
        "import com.auth0.jwt.algorithms.Algorithm;\n"
        "class Auth0Demo {\n"
        "    void run(Object pub, Object priv, String token) {\n"
        "        Algorithm rsa = Algorithm.RSA256(pub, priv);\n"
        '        JWT.create().withIssuer("svc").sign(rsa);\n'
        '        JWTVerifier verifier = JWT.require(rsa).withIssuer("svc").build();\n'
        "        verifier.verify(token);\n"
        '        JWT.create().sign(Algorithm.HMAC384("secret"));\n'
        "        JWT.require(Algorithm.ECDSA512(pub, null)).build().verify(token);\n"
        "    }\n"
        "}\n"
    )
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    assert JsonStrictValidator(schema).validate_str(raw) is None
    bom = json.loads(raw)
    algos = {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    assert set(algos) == {
        "RSA-PKCS1-1.5-SHA-256",
        "HMAC-SHA-384",
        "ECDSA-P-521-SHA-512",
    }
    assert set(
        algos["RSA-PKCS1-1.5-SHA-256"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]
    ) == {"sign", "verify"}
    assert algos["HMAC-SHA-384"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == [
        "sign"
    ]
    assert algos["ECDSA-P-521-SHA-512"]["cryptoProperties"]["algorithmProperties"][
        "cryptoFunctions"
    ] == ["verify"]
    deps = {d["ref"]: d for d in bom["dependencies"]}
    auth0_provides = set(deps["pkg:maven/com.auth0/java-jwt"]["provides"])
    assert algos["RSA-PKCS1-1.5-SHA-256"]["bom-ref"] in auth0_provides


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_java_jose_strings_constants_and_none(
    tmp_path: Path, version: str, schema: SchemaVersion
) -> None:
    (tmp_path / "JoseAlgorithms.java").write_text(
        "package com.example;\n"
        "public final class JoseAlgorithms {\n"
        '    public static final String SIGN_ALG = "PS512";\n'
        '    public static final String ENC_ALG = "A192GCM";\n'
        '    public static final String NONE_ALG = "none";\n'
        "}\n"
    )
    (tmp_path / "UnsignedDemo.java").write_text(
        "package com.example;\n"
        "import com.auth0.jwt.JWT;\n"
        "import com.auth0.jwt.algorithms.Algorithm;\n"
        "import com.nimbusds.jose.JWSAlgorithm;\n"
        "import io.jsonwebtoken.Jwts;\n"
        "import io.jsonwebtoken.SignatureAlgorithm;\n"
        "import org.jose4j.jws.AlgorithmIdentifiers;\n"
        "import org.jose4j.jws.JsonWebSignature;\n"
        "class UnsignedDemo {\n"
        "    void run(Object key) {\n"
        "        JsonWebSignature jws = new JsonWebSignature();\n"
        "        jws.setAlgorithmHeaderValue(JoseAlgorithms.SIGN_ALG);\n"
        "        JWSAlgorithm.parse(JoseAlgorithms.NONE_ALG);\n"
        "        Object encRef = JoseAlgorithms.ENC_ALG;\n"
        "        Jwts.builder().signWith(key, Jwts.SIG.NONE).compact();\n"
        "        Jwts.builder().signWith(SignatureAlgorithm.NONE, key).compact();\n"
        "        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.NONE);\n"
        '        jws.setAlgorithmHeaderValue("none");\n'
        "        JWT.create().sign(Algorithm.none());\n"
        "        assertThat(encRef).isEqualTo(SignatureAlgorithm.HS256);\n"
        "    }\n"
        "    Assertion assertThat(Object o) { return null; }\n"
        "    interface Assertion { void isEqualTo(Object o); }\n"
        "}\n"
    )
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    assert JsonStrictValidator(schema).validate_str(raw) is None
    bom = json.loads(raw)
    algos = {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    assert set(algos) == {"RSA-PSS-SHA-512", "AES-192-GCM"}
    assert algos["RSA-PSS-SHA-512"]["evidence"]["identity"][0]["confidence"] == pytest.approx(0.8)
    jws_none_props = [
        p["value"] for p in bom["metadata"]["properties"] if p["name"] == "gerion:cbom:jws-none"
    ]
    assert len(jws_none_props) == 6
    assert all(v.startswith("UnsignedDemo.java:") for v in jws_none_props)


# Java precision. Each rule has a negative case (no asset) and a positive case.


def _asset_lines(tmp_path: Path) -> dict[int, set[str]]:
    """Scan tmp_path and map each source line to the asset names reported on it."""
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    lines: dict[int, set[str]] = {}
    for c in bom["components"]:
        if c["type"] == "library":
            continue
        for occurrence in c["evidence"]["occurrences"]:
            lines.setdefault(occurrence["line"], set()).add(c["name"])
    return lines


def test_java_bare_type_is_not_an_asset(tmp_path: Path) -> None:
    (tmp_path / "A.java").write_text(
        "import javax.crypto.*;\n"
        "import java.security.*;\n"
        "class A {\n"
        "  private Cipher cipher;\n"  # 4: field without initializer
        "  private SecretKey secret;\n"  # 5: field without initializer
        "  KeyStore store(SecretKey key) { return null; }\n"  # 6: parameter and return type
        "  void run(Object o) throws Exception {\n"
        "    PrivateKey pk;\n"  # 8: local without initializer
        "    if (o instanceof SecretKey) {}\n"  # 9: instanceof
        '    KeyPair pair = KeyPairGenerator.getInstance("RSA").generateKeyPair();\n'  # 10
        '    SecretKey k = KeyGenerator.getInstance("AES").generateKey();\n'  # 11
        "  }\n"
        '  Cipher make() throws Exception { return Cipher.getInstance("AES/GCM/NoPadding"); }\n'
        "}\n"
    )
    lines = _asset_lines(tmp_path)
    for bare in (4, 5, 6, 8, 9):
        assert bare not in lines, (bare, lines.get(bare))
    assert "RSA" in lines[10]
    assert any(name.endswith("-key") for name in lines[10])
    assert "AES" in lines[11] and "AES-secret-key" in lines[11]
    assert "AES-GCM" in lines[13]


def test_java_mocks_are_not_assets(tmp_path: Path) -> None:
    (tmp_path / "ATest.java").write_text(
        "import javax.crypto.*;\n"
        "import java.security.*;\n"
        "import org.mockito.Mock;\n"
        "import org.mockito.Mockito;\n"
        "import static org.mockito.Mockito.*;\n"
        "class ATest {\n"
        "  @Mock private PrivateKey mockedKey;\n"  # 7
        "  void t() throws Exception {\n"
        "    Cipher c = mock(Cipher.class);\n"  # 9
        "    KeyPair pair = Mockito.mock(KeyPair.class);\n"  # 10
        "    SecretKey k = spy(SecretKey.class);\n"  # 11
        '    Cipher real = Mockito.spy(Cipher.getInstance("DES"));\n'  # 12: real instance
        '    SecretKey key = new javax.crypto.spec.SecretKeySpec(raw, "AES");\n'  # 13
        "  }\n"
        "}\n"
    )
    lines = _asset_lines(tmp_path)
    for mocked in (7, 9, 10, 11):
        assert mocked not in lines, (mocked, lines.get(mocked))
    assert "DES" in lines[12]
    assert lines.get(13)


def test_java_dispatch_literals_are_not_assets(tmp_path: Path) -> None:
    (tmp_path / "Dispatch.java").write_text(
        "import com.nimbusds.jose.JWSAlgorithm;\n"
        "import java.security.MessageDigest;\n"
        "class Dispatch {\n"
        '  boolean isRs(String alg) { return "RS256".equals(alg); }\n'  # 4
        '  boolean isHs(String alg) { return alg.equalsIgnoreCase("HS512"); }\n'  # 5
        "  String sw(String alg) {\n"
        "    switch (alg) {\n"
        '      case "HS256": return "h";\n'  # 8
        "      default: return null;\n"
        "    }\n"
        "  }\n"
        '  JWSAlgorithm parse() { return JWSAlgorithm.parse("RS384"); }\n'  # 12: consumer API
        '  static final String DIGEST = "SHA-256";\n'
        "  byte[] h(byte[] d) throws Exception {\n"
        "    return MessageDigest.getInstance(DIGEST).digest(d);\n"  # 15: constant flows
        "  }\n"
        "  boolean isEs(JWSAlgorithm a) { return JWSAlgorithm.ES256.equals(a); }\n"  # 17
        "}\n"
    )
    lines = _asset_lines(tmp_path)
    for dispatch in (4, 5, 8):
        assert dispatch not in lines, (dispatch, lines.get(dispatch))
    assert "RSA-PKCS1-1.5-SHA-384" in lines[12]
    assert "SHA-256" in lines[15]
    # Identifier constants are kept: the corpus labels selection by identifier as a use.
    assert "ECDSA-P-256-SHA-256" in lines[17]


def test_non_cryptographic_random_without_security_use_is_not_reported(tmp_path: Path) -> None:
    (tmp_path / "Rng.java").write_text(
        "import java.util.Random;\n"
        "import java.util.SplittableRandom;\n"
        "import java.util.concurrent.ThreadLocalRandom;\n"
        "import java.security.SecureRandom;\n"
        "import org.apache.commons.lang3.RandomStringUtils;\n"
        "class Rng {\n"
        "  Random r = new Random();\n"  # 7
        "  SplittableRandom s = new SplittableRandom();\n"  # 8
        "  int a() { return ThreadLocalRandom.current().nextInt(); }\n"  # 9
        "  double b() { return Math.random(); }\n"  # 10
        "  String c() { return RandomStringUtils.randomAlphanumeric(8); }\n"  # 11
        "  SecureRandom strong = new SecureRandom();\n"  # 12
        "}\n"
    )
    (tmp_path / "rng.py").write_text(
        "import random\n"
        "import secrets\n"
        "token = random.choice('abc')\n"  # 3: a security use
        "jitter = random.random()\n"  # 4
        "real = secrets.token_hex(16)\n"  # 5
        "sr = random.SystemRandom()\n"  # 6
    )
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    by_file: dict[tuple[str, int], set[str]] = {}
    for c in bom["components"]:
        if c["type"] == "library":
            continue
        for o in c["evidence"]["occurrences"]:
            by_file.setdefault((o["location"], o["line"]), set()).add(c["name"])
    for line in (7, 8, 9, 10, 11):
        assert ("Rng.java", line) not in by_file, (line, by_file.get(("Rng.java", line)))
    assert ("rng.py", 4) not in by_file
    assert by_file[("rng.py", 3)] == {"random"}
    assert by_file[("Rng.java", 12)] == {"SecureRandom"}
    assert by_file[("rng.py", 5)] == {"secrets"}
    assert by_file[("rng.py", 6)] == {"random.SystemRandom"}
    names = {c["name"] for c in bom["components"]}
    assert not names & {"java.util.Random", "ThreadLocalRandom"}


UNRESOLVED_JAVA = """\
import java.io.FileInputStream;
import java.security.*;
import java.util.Properties;
import javax.crypto.*;
import javax.net.ssl.SSLContext;

class Probe {
    MessageDigest ternary(boolean f) throws Exception {
        return MessageDigest.getInstance(f ? "SHA-256" : "MD5");
    }
    Cipher param(String t) throws Exception { return Cipher.getInstance(t); }
    byte[] config(Properties props, byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance(props.getProperty("digest"));
        return md.digest(data);
    }
    void factories(String a) throws Exception {
        Mac.getInstance(a);
        Signature.getInstance(a);
        KeyGenerator.getInstance(a);
        KeyPairGenerator.getInstance(a);
        KeyFactory.getInstance(a);
        SecretKeyFactory.getInstance(a);
        KeyAgreement.getInstance(a);
        SecureRandom.getInstance(a);
        AlgorithmParameters.getInstance(a);
        KeyStore.getInstance(a);
        SSLContext.getInstance(a);
        Cipher.getInstance(a);
    }
    void literal() throws Exception {
        Cipher.getInstance("AES/GCM/NoPadding");
    }
}
"""

UNRESOLVED_PYTHON = """\
import hashlib

from cryptography.hazmat.primitives import hashes


def ternary(f):
    return hashlib.new("sha256" if f else "md5")


def config(settings):
    return hashlib.new(settings.HASH)


def pyca_config(name):
    return hashes.Hash(getattr(hashes, name)())


def pyca_literal_and_ternary(f):
    hashes.Hash(hashes.SHA256())
    return hashes.Hash(hashes.SHA384() if f else hashes.SHA512())
"""


def _algorithms(bom: dict) -> dict[str, dict]:
    return {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }


def _lines(component: dict) -> list[int]:
    return sorted(o["line"] for o in component["evidence"]["occurrences"])


@pytest.mark.parametrize("version", ["1.6", "1.7"])
def test_java_ternaries_and_unresolved_factories(tmp_path: Path, version: str) -> None:
    (tmp_path / "Probe.java").write_text(UNRESOLVED_JAVA)
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    schema = SchemaVersion.V1_6 if version == "1.6" else SchemaVersion.V1_7
    assert JsonStrictValidator(schema).validate_str(raw) is None
    algos = _algorithms(json.loads(raw))
    for name in ("SHA-256", "MD5"):
        assert _lines(algos[name]) == [9]
        assert algos[name]["evidence"]["identity"][0]["confidence"] == 0.4
    expected = {
        "unresolved-cipher": ([11, 28], "unknown"),
        "unresolved-hash": ([13, 14], "hash"),
        "unresolved-mac": ([17], "mac"),
        "unresolved-signature": ([18], "signature"),
        "unresolved-key-generator": ([19], "unknown"),
        "unresolved-key-pair-generator": ([20], "unknown"),
        "unresolved-key-factory": ([21], "unknown"),
        "unresolved-secret-key-factory": ([22], "unknown"),
        "unresolved-key-agreement": ([23], "key-agree"),
        "unresolved-random": ([24], "drbg"),
        "unresolved-algorithm-parameters": ([25], "unknown"),
        "unresolved-protocol": ([27], "unknown"),
    }
    unresolved = {n: c for n, c in algos.items() if n.startswith("unresolved-")}
    assert set(unresolved) == set(expected)
    for name, (lines, primitive) in expected.items():
        component = unresolved[name]
        assert _lines(component) == lines, name
        assert component["cryptoProperties"]["algorithmProperties"]["primitive"] == primitive
        assert component["properties"] == [{"name": "gerion:cbom:unresolved", "value": "true"}]
        assert component["evidence"]["identity"][0]["confidence"] == 0.4
    snippets = {
        o.get("additionalContext") for o in unresolved["unresolved-hash"]["evidence"]["occurrences"]
    }
    assert 'props.getProperty("digest")' in snippets
    assert unresolved["unresolved-hash"]["cryptoProperties"]["algorithmProperties"][
        "cryptoFunctions"
    ] == ["digest"]
    assert _lines(algos["AES-GCM"]) == [31]
    assert "properties" not in algos["AES-GCM"]


def test_python_ternaries_and_unresolved_hashes(tmp_path: Path) -> None:
    (tmp_path / "probe.py").write_text(UNRESOLVED_PYTHON)
    algos = _algorithms(json.loads(gerion_cbom.scan_directory(str(tmp_path))))
    for name in ("SHA-256", "MD5"):
        assert 7 in _lines(algos[name])
    assert algos["MD5"]["evidence"]["identity"][0]["confidence"] == 0.4
    hashes = algos["unresolved-hash"]
    assert _lines(hashes) == [11, 15]
    assert {o["additionalContext"] for o in hashes["evidence"]["occurrences"]} == {
        "settings.HASH",
        "getattr(hashes, name)()",
    }
    # pyca literals and object ternaries keep resolving and never add an unresolved asset.
    assert _lines(algos["SHA-384"]) == [20]
    assert _lines(algos["SHA-512"]) == [20]
    assert 19 in _lines(algos["SHA-256"])


def test_no_unresolved_option_suppresses_only_unresolved(tmp_path: Path) -> None:
    (tmp_path / "Probe.java").write_text(UNRESOLVED_JAVA)
    (tmp_path / "probe.py").write_text(UNRESOLVED_PYTHON)
    full = _algorithms(json.loads(gerion_cbom.scan_directory(str(tmp_path))))
    filtered = _algorithms(
        json.loads(gerion_cbom.scan_directory(str(tmp_path), emit_unresolved=False))
    )
    assert set(filtered) == {n for n in full if not n.startswith("unresolved-")}
    assert any(n.startswith("unresolved-") for n in full)
