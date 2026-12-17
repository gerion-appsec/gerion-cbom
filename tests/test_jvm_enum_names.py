# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Enum entry names as string values.

A project enum entry's identifier is a string where the language makes it one: Kotlin
`E.X.name`, `"…${E.X}"` and `"…" + E.X`; Java `E.X.name()`, `E.X.toString()` and `"…" + E.X`.
The template, concatenation and `toString` forms read `toString()`, so they count only when
the enum does not override it. A JCA factory that receives such a string resolves as it would
with the literal, when the string names an algorithm, keystore type or protocol the scanner
knows. A reference to an entry alone still names nothing. Kotlin and Java give the same
lines, and either language reads the other's enums.
"""

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

SCHEMAS = [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]

ENUMS_KOTLIN = """\
package app.otp

enum class OtpAlgorithm { SHA1, SHA256 }
enum class DigestAlgorithm { MD5, SHA_256, DEFAULT }
enum class Labelled { SHA1; override fun toString() = "label" }
"""

USE_KOTLIN = """\
package app.use

import app.otp.DigestAlgorithm
import app.otp.Labelled
import app.otp.OtpAlgorithm
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Mac

class Use {
    enum class KeyStoreType { PKCS12, JKS }
    fun a(): Mac = Mac.getInstance("Hmac" + OtpAlgorithm.SHA1.name)
    fun b(): MessageDigest = MessageDigest.getInstance(DigestAlgorithm.MD5.name)
    fun c(): Mac = Mac.getInstance("Hmac${OtpAlgorithm.SHA256}")
    fun d(): Mac = Mac.getInstance("Hmac" + OtpAlgorithm.SHA1)
    fun e(): Mac = Mac.getInstance("Hmac${Labelled.SHA1}")
    fun f(): Mac = Mac.getInstance("Hmac" + Labelled.SHA1.name)
    fun g(): MessageDigest = MessageDigest.getInstance(DigestAlgorithm.DEFAULT.name)
    fun h(): MessageDigest = MessageDigest.getInstance(DigestAlgorithm.SHA_256.name)
    fun i(): KeyStore = KeyStore.getInstance(KeyStoreType.PKCS12.name)
    fun j() { val a = OtpAlgorithm.SHA1 }
    fun k(): Mac { val alg = "Hmac" + OtpAlgorithm.SHA256.name; return Mac.getInstance(alg) }
}
"""

ENUMS_JAVA = {
    "app/otp/OtpAlgorithm.java": "package app.otp;\n\npublic enum OtpAlgorithm { SHA1, SHA256 }\n",
    "app/otp/DigestAlgorithm.java": (
        "package app.otp;\n\npublic enum DigestAlgorithm { MD5, SHA_256, DEFAULT }\n"
    ),
    "app/otp/Labelled.java": (
        "package app.otp;\n\npublic enum Labelled {\n"
        '    SHA1; @Override public String toString() { return "label"; }\n}\n'
    ),
}

USE_JAVA = """\
package app.use;

import app.otp.DigestAlgorithm;
import app.otp.Labelled;
import app.otp.OtpAlgorithm;
import java.security.KeyStore;
import java.security.MessageDigest;
import javax.crypto.Mac;

class Use {
    enum KeyStoreType { PKCS12, JKS }
    Mac a() throws Exception { return Mac.getInstance("Hmac" + OtpAlgorithm.SHA1.name()); }
    MessageDigest b() throws Exception { return MessageDigest.getInstance(DigestAlgorithm.MD5.name()); }
    Mac c() throws Exception { return Mac.getInstance("Hmac" + OtpAlgorithm.SHA256.toString()); }
    Mac d() throws Exception { return Mac.getInstance("Hmac" + OtpAlgorithm.SHA1); }
    Mac e() throws Exception { return Mac.getInstance("Hmac" + Labelled.SHA1); }
    Mac f() throws Exception { return Mac.getInstance("Hmac" + Labelled.SHA1.name()); }
    MessageDigest g() throws Exception { return MessageDigest.getInstance(DigestAlgorithm.DEFAULT.name()); }
    MessageDigest h() throws Exception { return MessageDigest.getInstance(DigestAlgorithm.SHA_256.name()); }
    KeyStore i() throws Exception { return KeyStore.getInstance(KeyStoreType.PKCS12.name()); }
    void j() { OtpAlgorithm a = OtpAlgorithm.SHA1; }
    Mac k() throws Exception { String alg = "Hmac" + OtpAlgorithm.SHA256.name(); return Mac.getInstance(alg); }
}
"""

# By line of `Use` in either language. 12-15: `name`, template or `toString`, and
# concatenation; 16: a template on an enum that overrides `toString` stays unresolved, while
# 17 reads `name`; 18-19: `DEFAULT` and `SHA_256` name no algorithm the scanner knows;
# 20: mock-oauth2-server's keystore; 21: a bare reference names nothing; 22: through a local.
EXPECTED = {
    12: {"HMAC-SHA-1"},
    13: {"MD5"},
    14: {"HMAC-SHA-256"},
    15: {"HMAC-SHA-1"},
    16: {"unresolved-mac"},
    17: {"HMAC-SHA-1"},
    18: {"unresolved-hash"},
    19: {"unresolved-hash"},
    20: {"PKCS12"},
    22: {"HMAC-SHA-256"},
}


def _scan(tmp_path: Path, files: dict[str, str], version: str = "1.7") -> dict:
    for name, source in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    schema = SchemaVersion.V1_6 if version == "1.6" else SchemaVersion.V1_7
    assert JsonStrictValidator(schema).validate_str(raw) is None
    return json.loads(raw)


def _asset_lines(bom: dict, file: str) -> dict[int, set[str]]:
    """The asset names at each line of `file`."""
    lines: dict[int, set[str]] = {}
    for c in bom["components"]:
        if c["type"] != "cryptographic-asset":
            continue
        for o in c.get("evidence", {}).get("occurrences", []):
            if o["location"].endswith(file):
                lines.setdefault(o["line"], set()).add(c["name"])
    return lines


@pytest.mark.parametrize(("version", "_schema"), SCHEMAS)
def test_enum_names_resolve_at_factories_in_kotlin_and_java(
    tmp_path: Path, version: str, _schema: SchemaVersion
) -> None:
    kotlin = _scan(
        tmp_path / "kt",
        {"app/otp/Enums.kt": ENUMS_KOTLIN, "app/use/Use.kt": USE_KOTLIN},
        version,
    )
    java = _scan(tmp_path / "java", {**ENUMS_JAVA, "app/use/Use.java": USE_JAVA}, version)
    assert _asset_lines(kotlin, "Use.kt") == EXPECTED
    assert _asset_lines(java, "Use.java") == EXPECTED
    # The enum declarations themselves name nothing.
    assert _asset_lines(kotlin, "Enums.kt") == {}
    assert not any(_asset_lines(java, name.rsplit("/", 1)[1]) for name in ENUMS_JAVA)


def test_enum_names_resolve_with_the_literal_identity(tmp_path: Path) -> None:
    """The resolved asset has the literal's identity, and its occurrence keeps the call text.
    Like a cross-file constant, it is resolved in the project pass, so its crypto functions are
    those of the factory (`tag`), not every one the local walk adds."""
    bom = _scan(tmp_path, {"app/otp/Enums.kt": ENUMS_KOTLIN, "app/use/Use.kt": USE_KOTLIN})
    literal = _scan(
        tmp_path / "literal",
        {"L.kt": 'import javax.crypto.Mac\nfun m() = Mac.getInstance("HmacSHA1")\n'},
    )
    by_name = {c["name"]: c for c in bom["components"]}
    hmac = by_name["HMAC-SHA-1"]
    expected = next(c for c in literal["components"] if c["name"] == "HMAC-SHA-1")
    identity = ("oid", "assetType")
    assert {k: hmac["cryptoProperties"].get(k) for k in identity} == {
        k: expected["cryptoProperties"].get(k) for k in identity
    }
    algorithm = ("primitive", "parameterSetIdentifier")
    assert {k: hmac["cryptoProperties"]["algorithmProperties"].get(k) for k in algorithm} == {
        k: expected["cryptoProperties"]["algorithmProperties"].get(k) for k in algorithm
    }
    assert "tag" in hmac["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]
    occurrence = next(o for o in hmac["evidence"]["occurrences"] if o["line"] == 12)
    assert occurrence["additionalContext"] == '"Hmac" + OtpAlgorithm.SHA1.name'
    keystore = by_name["PKCS12"]
    assert keystore["cryptoProperties"]["relatedCryptoMaterialProperties"]["format"] == "PKCS12"


def test_each_language_reads_the_other_languages_enums(tmp_path: Path) -> None:
    files = {
        "app/Algo.java": "package app;\npublic enum Algo { SHA256 }\n",
        "app/KAlgo.kt": "package app\nenum class KAlgo { SHA512 }\n",
        "app/K.kt": (
            "package app\nimport javax.crypto.Mac\n"
            'fun k() = Mac.getInstance("Hmac${Algo.SHA256}")\n'
        ),
        "app/J.java": (
            "package app;\nimport javax.crypto.Mac;\n"
            'class J { Mac j() throws Exception { return Mac.getInstance("Hmac" + KAlgo.SHA512.name()); } }\n'
        ),
    }
    bom = _scan(tmp_path, files)
    assert _asset_lines(bom, "K.kt") == {3: {"HMAC-SHA-256"}}
    assert _asset_lines(bom, "J.java") == {3: {"HMAC-SHA-512"}}


def test_nested_enum_of_an_enclosing_class(tmp_path: Path) -> None:
    """mock-oauth2-server's shape: an enum nested in the class whose companion uses it."""
    source = """\
package app.http

import java.security.KeyStore

class SslKeystore {
    enum class KeyStoreType { PKCS12, JKS }
    companion object {
        fun generate(): KeyStore = KeyStore.getInstance(KeyStoreType.PKCS12.name)
    }
}
"""
    other = """\
package app.other

import app.http.SslKeystore
import java.security.KeyStore

fun load(): KeyStore = KeyStore.getInstance(SslKeystore.KeyStoreType.JKS.name)
"""
    bom = _scan(tmp_path, {"app/http/Ssl.kt": source, "app/other/Load.kt": other})
    assert _asset_lines(bom, "Ssl.kt") == {8: {"PKCS12"}}
    assert _asset_lines(bom, "Load.kt") == {6: {"JKS"}}


def test_names_of_classes_that_are_not_project_enums_stay_unresolved(tmp_path: Path) -> None:
    """A constant or a library enum is not resolved through its name: only project enums are."""
    source = """\
package app

import javax.crypto.Mac
import dev.samstevens.totp.code.HashingAlgorithm

object Names { val SHA1 = "x" }

class C {
    fun a() = Mac.getInstance("Hmac" + HashingAlgorithm.SHA1.name)
    fun b() = Mac.getInstance("Hmac${Names.SHA1}")
}
"""
    bom = _scan(tmp_path, {"app/C.kt": source})
    assert _asset_lines(bom, "C.kt") == {9: {"unresolved-mac"}, 10: {"unresolved-mac"}}


def test_every_jca_factory_reads_enum_names(tmp_path: Path) -> None:
    source = """\
package app

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.SecretKeyFactory
import javax.net.ssl.SSLContext

enum class A { AES, RSA, EC, ECDH, SHA1PRNG, TLSv1, PBKDF2WithHmacSHA256, SHA256withRSA, TLS_X }

class F {
    fun a() = Cipher.getInstance(A.AES.name + "/GCM/NoPadding")
    fun b() = KeyFactory.getInstance(A.RSA.name)
    fun c() = KeyPairGenerator.getInstance(A.EC.name)
    fun d() = KeyAgreement.getInstance(A.ECDH.name)
    fun e() = SecureRandom.getInstance(A.SHA1PRNG.name)
    fun f() = SSLContext.getInstance(A.TLSv1.name)
    fun g() = SecretKeyFactory.getInstance(A.PBKDF2WithHmacSHA256.name)
    fun h() = Signature.getInstance(A.SHA256withRSA.name)
    fun i() = KeyGenerator.getInstance(A.AES.name)
    fun j() = SSLContext.getInstance(A.TLS_X.name)
}
"""
    assert _asset_lines(_scan(tmp_path, {"app/F.kt": source}), "F.kt") == {
        16: {"AES-GCM"},
        17: {"RSA"},
        18: {"EC"},
        19: {"ECDH"},
        20: {"SHA1PRNG"},
        21: {"TLSv1.0"},
        22: {"PBKDF2-SHA-256"},
        23: {"RSA-PKCS1-1.5-SHA-256"},
        24: {"AES"},
        25: {"unresolved-protocol"},
    }


OVERRIDES_KOTLIN = """\
package app
import javax.crypto.Mac
enum class Algo { SHA1 { override fun toString() = "x" }, SHA256 }
enum class B { SHA1, SHA256; class Inner { override fun toString() = "i" } }
enum class C(val o: Any) { SHA1(object { override fun toString() = "l" }), SHA256(1) }
class U {
    fun a() = Mac.getInstance("Hmac" + Algo.SHA256)
    fun b() = Mac.getInstance("Hmac" + Algo.SHA1)
    fun c() = Mac.getInstance("Hmac${B.SHA256}")
    fun d() = Mac.getInstance("Hmac" + C.SHA1)
    fun e() = Mac.getInstance("Hmac" + Algo.SHA1.name)
}
"""

OVERRIDES_JAVA = """\
package app;
import javax.crypto.Mac;
enum Algo { SHA1 { @Override public String toString() { return "x"; } }, SHA256 }
enum B { SHA1, SHA256; static class Inner { @Override public String toString() { return "i"; } } }
enum C { SHA1(new Object() { @Override public String toString() { return "l"; } }), SHA256(1); C(Object o) {} }
class U {
    Mac a() throws Exception { return Mac.getInstance("Hmac" + Algo.SHA256); }
    Mac b() throws Exception { return Mac.getInstance("Hmac" + Algo.SHA1); }
    Mac c() throws Exception { return Mac.getInstance("Hmac" + B.SHA256); }
    Mac d() throws Exception { return Mac.getInstance("Hmac" + C.SHA1); }
    Mac e() throws Exception { return Mac.getInstance("Hmac" + Algo.SHA1.name()); }
}
"""


def test_only_the_overriding_entry_or_enum_counts(tmp_path: Path) -> None:
    """An entry's own `toString` rejects that entry only (7, 8); a nested type's (9) or an
    argument object's (10) is not the enum's. `name` still reads the overriding entry (11)."""
    expected = {
        7: {"HMAC-SHA-256"},
        8: {"unresolved-mac"},
        9: {"HMAC-SHA-256"},
        10: {"HMAC-SHA-1"},
        11: {"HMAC-SHA-1"},
    }
    kotlin = _scan(tmp_path / "kt", {"app/O.kt": OVERRIDES_KOTLIN})
    java = _scan(tmp_path / "java", {"app/O.java": OVERRIDES_JAVA})
    assert _asset_lines(kotlin, "O.kt") == expected
    assert _asset_lines(java, "O.java") == expected
