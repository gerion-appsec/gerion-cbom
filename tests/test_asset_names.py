# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""One asset, one component, one name: algorithm names state what tells two uses apart
(mode, padding, digest, scheme), follow the CycloneDX registry, and guess nothing."""

import json
from collections import Counter
from pathlib import Path

import gerion_cbom
import pytest

JCA = """\
import javax.crypto.*;
import java.security.*;
class Jca {
  void f() throws Exception {
    Cipher.getInstance("DESede/CBC/NoPadding");
    Cipher.getInstance("DESede/CBC/PKCS5Padding");
    Cipher.getInstance("DESede/CTR/NoPadding");
    Cipher.getInstance("AES/CBC/NoPadding");
    Cipher.getInstance("AES/CBC/PKCS5Padding");
    Cipher.getInstance("AES/CBC");
    Cipher.getInstance("AES/CTR/NoPadding");
    Cipher.getInstance("Blowfish/CBC/NoPadding");
    Cipher.getInstance("RSA/ECB/PKCS1Padding");
    Cipher.getInstance("RSA/NONE/NoPadding");
    KeyAgreement.getInstance("XDH");
    KeyAgreement.getInstance("ECMQV");
    KeyAgreement.getInstance("ECDH");
    Signature.getInstance("SHA256withECDSA");
    Signature.getInstance("SHA384withECDSAinP1363Format");
    Signature.getInstance("SHA3-256withECDSA");
    Signature.getInstance("SHA512/256withRSA");
    Signature.getInstance("SHA256withRSA/PSS");
    Signature.getInstance("HSS/LMS");
    Mac.getInstance("HmacSHA512/256");
    Mac.getInstance("AESCMAC");
    Mac.getInstance("HmacRIPEMD160");
    Mac.getInstance("HmacPBESHA256");
    Cipher.getInstance("PBEWithMD5AndDES");
    Cipher.getInstance("ChaCha20");
  }
}
"""

# Line of each `getInstance` above and the name it gets.
JCA_NAMES = {
    5: "3DES-CBC",
    6: "3DES-CBC",
    7: "3DES-CTR",
    8: "AES-CBC-NoPadding",
    9: "AES-CBC-PKCS5",
    10: "AES-CBC",
    11: "AES-CTR",
    12: "Blowfish-CBC-NoPadding",
    13: "RSA-PKCS1-1.5",
    14: "RSA",
    15: "XDH",
    16: "ECMQV",
    17: "ECDH",
    18: "ECDSA-SHA-256",
    19: "ECDSA-SHA-384",
    20: "ECDSA-SHA3-256",
    21: "RSA-PKCS1-1.5-SHA-512/256",
    22: "RSA-PSS-SHA-256",
    23: "HSS/LMS",
    24: "HMAC-SHA-512/256",
    25: "CMAC-AES",
    26: "HMAC-RIPEMD-160",
    27: "HMAC-SHA-256",
    28: "PBEWithMD5AndDES",
    29: "ChaCha20",
}

BC = """\
import org.bouncycastle.crypto.engines.TwofishEngine;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.modes.SICBlockCipher;
import org.bouncycastle.crypto.DefaultBufferedBlockCipher;
class Bc {
  void f() {
    new DefaultBufferedBlockCipher(new CBCBlockCipher(new TwofishEngine()));
    new DefaultBufferedBlockCipher(new SICBlockCipher(new AESEngine()));
  }
}
"""

PYCA = """\
import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
Cipher(algorithms.TripleDES(key), modes.CBC(iv))
Cipher(algorithms.AES(key), modes.CBC(iv))
private = ec.generate_private_key(ec.SECP384R1())
private.sign(data, ec.ECDSA(hashes.SHA256()))
hashes.SHA512_256()
hashlib.new("sha512_256")
"""


def scan(tmp_path: Path, files: dict[str, str], version: str = "1.7") -> list[dict]:
    for name, source in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path), spec_version=version))
    return [c for c in bom["components"] if c.get("cryptoProperties", {}).get("assetType")]


def algorithms(components: list[dict]) -> list[dict]:
    return [c for c in components if c["cryptoProperties"]["assetType"] == "algorithm"]


def by_line(components: list[dict]) -> dict[int, set[str]]:
    lines: dict[int, set[str]] = {}
    for c in algorithms(components):
        for occurrence in c["evidence"]["occurrences"]:
            lines.setdefault(occurrence["line"], set()).add(c["name"])
    return lines


def properties(components: list[dict], name: str) -> dict:
    [component] = [c for c in algorithms(components) if c["name"] == name]
    return component["cryptoProperties"]


@pytest.mark.parametrize("version", ["1.6", "1.7"])
def test_no_two_algorithms_share_a_name(tmp_path: Path, version: str) -> None:
    components = scan(tmp_path, {"Jca.java": JCA, "Bc.java": BC, "pyca.py": PYCA}, version=version)
    names = Counter(c["name"] for c in algorithms(components))
    assert [name for name, count in names.items() if count > 1] == []


def test_jca_names_follow_the_registry(tmp_path: Path) -> None:
    lines = by_line(scan(tmp_path, {"Jca.java": JCA}))
    assert {line: lines.get(line) for line in JCA_NAMES} == {
        line: {name} for line, name in JCA_NAMES.items()
    }


def test_paddings_that_differ_leave_the_component_without_one(tmp_path: Path) -> None:
    # `3DES[-{keyLength}][-{mode}]` has no room for a padding: NoPadding and PKCS5Padding are
    # one component, and it states neither.
    triple_des = properties(scan(tmp_path, {"Jca.java": JCA}), "3DES-CBC")
    assert triple_des["algorithmProperties"]["mode"] == "cbc"
    assert "padding" not in triple_des["algorithmProperties"]


def test_classical_and_post_quantum_families(tmp_path: Path) -> None:
    components = scan(tmp_path, {"Jca.java": JCA})
    xdh = properties(components, "XDH")["algorithmProperties"]
    assert xdh["primitive"] == "key-agree"
    assert xdh["algorithmFamily"] == "ECDH"
    assert xdh["nistQuantumSecurityLevel"] == 0
    assert "ellipticCurve" not in xdh
    # ECDH without a curve has no size.
    assert "parameterSetIdentifier" not in properties(components, "ECDH")["algorithmProperties"]
    assert properties(components, "HSS/LMS")["algorithmProperties"]["algorithmFamily"] == "LMS"
    # The ChaCha20-Poly1305 OID belongs to the AEAD, not to ChaCha20 alone.
    assert "oid" not in properties(components, "ChaCha20")


def test_aes_oid_names_a_mode_only_when_it_has_one(tmp_path: Path) -> None:
    source = (
        "import javax.crypto.*;\n"
        "class K {\n"
        "  void f() throws Exception {\n"
        '    KeyGenerator g = KeyGenerator.getInstance("AES"); g.init(256);\n'
        '    Cipher.getInstance("AES_256/CBC/NoPadding");\n'
        '    Cipher.getInstance("AES_256/CTR/NoPadding");\n'
        "  }\n"
        "}\n"
    )
    components = scan(tmp_path, {"K.java": source})
    assert properties(components, "AES-256")["oid"] == "2.16.840.1.101.3.4.1"
    assert properties(components, "AES-256-CBC-NoPadding")["oid"] == "2.16.840.1.101.3.4.1.42"
    assert properties(components, "AES-256-CTR")["oid"] == "2.16.840.1.101.3.4.1"


def test_jca_ecdsa_names_state_no_curve(tmp_path: Path) -> None:
    ecdsa = properties(scan(tmp_path, {"Jca.java": JCA}), "ECDSA-SHA-256")
    assert ecdsa["oid"] == "1.2.840.10045.4.3.2"
    assert "ellipticCurve" not in ecdsa["algorithmProperties"]
    assert "parameterSetIdentifier" not in ecdsa["algorithmProperties"]


def test_bouncy_castle_wrappers_are_one_asset(tmp_path: Path) -> None:
    assert by_line(scan(tmp_path, {"Bc.java": BC})) == {8: {"Twofish-CBC"}, 9: {"AES-CTR"}}


def test_pyca_reports_a_consumed_object_once(tmp_path: Path) -> None:
    lines = by_line(scan(tmp_path, {"pyca.py": PYCA}))
    assert lines[5] == {"3DES-CBC"}
    assert lines[6] == {"AES-CBC"}
    # The scheme object and the call that takes it are one signature, with the key's curve.
    assert lines[8] == {"ECDSA-P-384-SHA-256", "SHA-256"}
    assert lines[9] == {"SHA-512/256"}
    assert lines[10] == {"SHA-512/256"}


ENUMS = {
    "com/example/KeyAlgorithm.java": (
        "package com.example;\n"
        "public class KeyAlgorithm {\n"
        '    public static final String WIDGET = "WIDGET";\n'
        "}\n"
    ),
    "com/example/Use.java": (
        "package com.example;\n"
        "class Use {\n"
        "    void f() {\n"
        "        Object w = KeyAlgorithm.WIDGET;\n"  # 4: the project's own class
        "        Object m = MacAlgorithm.HS256;\n"  # 5: no import of a JOSE library
        "    }\n"
        "}\n"
    ),
    "app/Jwt.java": (
        "package app;\n"
        "import io.jsonwebtoken.SignatureAlgorithm;\n"
        "class Jwt {\n"
        "    Object a = SignatureAlgorithm.HS256;\n"  # 4: jjwt's enum
        "}\n"
    ),
    "app/Own.kt": (
        "package app\nfun g() { val y = KeyAlgorithm.WIDGET }\n"  # 2: no import of a JOSE library
    ),
}


def test_algorithm_enums_need_the_library(tmp_path: Path) -> None:
    sites = {
        (Path(o["location"]).name, o["line"], c["name"])
        for c in algorithms(scan(tmp_path, ENUMS))
        for o in c["evidence"]["occurrences"]
    }
    assert sites == {("Jwt.java", 4, "HMAC-SHA-256")}


def test_names_use_the_registry_spelling(tmp_path: Path) -> None:
    source = (
        "import java.security.*;\n"
        "class R {\n"
        "  void f() throws Exception {\n"
        '    Signature.getInstance("SHA1withDSA");\n'
        '    Signature.getInstance("RSASSA-PSS");\n'
        '    KeyAgreement.getInstance("X25519");\n'
        '    MessageDigest.getInstance("WHIRLPOOL");\n'
        "  }\n"
        "}\n"
    )
    names = by_line(scan(tmp_path, {"R.java": source}))
    assert names == {4: {"DSA-SHA-1"}, 5: {"RSA-PSS"}, 6: {"x25519"}, 7: {"Whirlpool"}}


def test_ssh_hybrid_key_exchanges_are_named_as_hybrids(tmp_path: Path) -> None:
    source = (
        "import asyncssh\n"
        "asyncssh.listen('', 22, kex_algs=['mlkem768x25519-sha256',\n"
        "    'mlkem768nistp256-sha256', 'mlkem1024nistp384-sha384', 'curve448-sha512'])\n"
    )
    names = {c["name"] for c in algorithms(scan(tmp_path, {"server.py": source}))}
    assert names == {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x448"}


def test_pyjwt_algorithm_chosen_at_runtime_is_unresolved(tmp_path: Path) -> None:
    source = "import jwt\nfrom config import ALG\njwt.encode(p, k, algorithm=ALG)\n"
    names = {c["name"] for c in algorithms(scan(tmp_path, {"t.py": source}))}
    assert names == {"unresolved-signature"}
