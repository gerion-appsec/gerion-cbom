# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""JVM precision rules.

A call written inside a Mockito, mockito-kotlin or MockK stubbing or verification block names
the call to stub or check; it is not made there. An entry without arguments of an application
enum (`enum class OtpAlgorithm { SHA1, SHA256 }`) is only the application's name for a choice,
so a reference to it is not a use. Each rule keeps the real uses next to it: a factory call in
the same test body, the value of a stub, an `answers` body, a library constant and an enum
entry that holds a JCA string used at a factory. Kotlin and Java give the same lines.
"""

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

SCHEMAS = [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]

MOCKK_KOTLIN = """\
import io.mockk.every
import io.mockk.coEvery
import io.mockk.verify
import io.mockk.mockk
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac

class DigestTest {
    fun stubs(md: MessageDigest) {
        every { MessageDigest.getInstance(any()) } returns md
        every { Mac.getInstance("HmacSHA1") } returns mockk()
        coEvery { Cipher.getInstance("AES/CBC/PKCS5Padding") } answers { Cipher.getInstance("AES/GCM/NoPadding") }
        verify(exactly = 1) { MessageDigest.getInstance("MD5") }
        verify { Mac.getInstance("HmacSHA256") }
        every { md.digest() } returns MessageDigest.getInstance("SHA-512").digest()
        val real = MessageDigest.getInstance("SHA-256")
    }
}
"""

MOCKITO_KOTLIN = """\
import org.mockito.kotlin.whenever
import org.mockito.kotlin.given
import org.mockito.kotlin.verify
import org.mockito.Mockito.`when`
import java.security.MessageDigest
import javax.crypto.Cipher

class CipherTest {
    fun stubs(md: MessageDigest, cipher: Cipher) {
        whenever(MessageDigest.getInstance(any())).thenReturn(md)
        given(Cipher.getInstance("DES")).willReturn(cipher)
        `when`(MessageDigest.getInstance("MD5")).thenReturn(MessageDigest.getInstance("SHA-1"))
        verify(cipher).doFinal(any())
        val spy = Cipher.getInstance("AES/GCM/NoPadding")
    }
}
"""

MOCKITO_JAVA = """\
import static org.mockito.Mockito.*;
import java.security.MessageDigest;
import javax.crypto.Cipher;

class CipherTest {
    void stubs(MessageDigest md, Cipher cipher) throws Exception {
        when(MessageDigest.getInstance(anyString())).thenReturn(md);
        given(Cipher.getInstance("DES")).willReturn(cipher);
        when(MessageDigest.getInstance("MD5")).thenReturn(MessageDigest.getInstance("SHA-1"));
        verify(cipher).doFinal(any());
        var spy = Cipher.getInstance("AES/GCM/NoPadding");
    }
}
"""

STATIC_MOCK_JAVA = """\
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import javax.crypto.SecretKeyFactory;

class FactoryTest {
    void t(SecretKeyFactory skf) throws Exception {
        try (MockedStatic<SecretKeyFactory> ms = Mockito.mockStatic(SecretKeyFactory.class)) {
            ms.when(() -> SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")).thenReturn(skf);
            Mockito.when(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")).thenReturn(skf);
        }
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    }
}
"""

NO_MOCK_LIBRARY_KOTLIN = """\
import java.security.MessageDigest
import java.security.Signature

class Plain {
    fun every(block: () -> Unit) = block()
    fun a(key: java.security.PublicKey, data: ByteArray, sig: ByteArray): Boolean {
        every { MessageDigest.getInstance("SHA-256") }
        return Signature.getInstance("SHA256withECDSA").run { initVerify(key); update(data); verify(sig) }
    }
}
"""

ENUM_KOTLIN = """\
package app.otp

import javax.crypto.Mac
import javax.crypto.Cipher
import android.security.keystore.KeyProperties
import com.nimbusds.jose.JWSAlgorithm

enum class OtpAlgorithm { SHA1, SHA256, SHA512 }
enum class HashAlgorithm { SHA_1, SHA_256 }
enum class CipherAlgorithm(val transformation: String) {
    AesGcm("AES/GCM/NoPadding"),
}

class Otp(val algorithm: OtpAlgorithm = OtpAlgorithm.SHA1) {
    fun convert(a: OtpAlgorithm): HashAlgorithm = when (a) {
        OtpAlgorithm.SHA1 -> HashAlgorithm.SHA_1
        OtpAlgorithm.SHA256, OtpAlgorithm.SHA512 -> HashAlgorithm.SHA_256
    }
    fun mac(): Mac = Mac.getInstance("Hmac" + "SHA1")
    fun cipher(): Cipher = Cipher.getInstance(CipherAlgorithm.AesGcm.transformation)
    fun digest() = KeyProperties.DIGEST_SHA256
    fun jws() = JWSAlgorithm.RS256
}
"""

ENUM_JAVA = """\
package app.otp;

import javax.crypto.Mac;
import javax.crypto.Cipher;
import android.security.keystore.KeyProperties;
import com.nimbusds.jose.JWSAlgorithm;

enum OtpAlgorithm { SHA1, SHA256, SHA512 }
enum HashAlgorithm { SHA_1, SHA_256 }
enum CipherAlgorithm { AesGcm("AES/GCM/NoPadding"); final String transformation; CipherAlgorithm(String t) { transformation = t; } }



class Otp { OtpAlgorithm algorithm = OtpAlgorithm.SHA1;
    HashAlgorithm convert(OtpAlgorithm a) { return switch (a) {
        case SHA1 -> HashAlgorithm.SHA_1;
        case SHA256, SHA512 -> HashAlgorithm.SHA_256;
    }; }
    Mac mac() throws Exception { return Mac.getInstance("Hmac" + "SHA1"); }
    Cipher cipher() throws Exception { return Cipher.getInstance(CipherAlgorithm.AesGcm.transformation); }
    String digest() { return KeyProperties.DIGEST_SHA256; }
    Object jws() { return JWSAlgorithm.RS256; }
}
"""

ENUM_WITH_ARGUMENTS_KOTLIN = """\
package app.jose

enum class Algorithm(val type: String?, val size: Int) {
    RS256("rsa-type", 256),
    ES256(null, 64),
}

class Use {
    fun alg() = Algorithm.ES256
}
"""


def _scan(tmp_path: Path, files: dict[str, str], version: str = "1.7") -> dict:
    for name, source in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    schema = SchemaVersion.V1_6 if version == "1.6" else SchemaVersion.V1_7
    assert JsonStrictValidator(schema).validate_str(raw) is None
    return json.loads(raw)


def _asset_lines(bom: dict) -> dict[int, set[str]]:
    """The asset names at each line."""
    lines: dict[int, set[str]] = {}
    for c in bom["components"]:
        if c["type"] != "cryptographic-asset":
            continue
        for o in c.get("evidence", {}).get("occurrences", []):
            lines.setdefault(o["line"], set()).add(c["name"])
    return lines


@pytest.mark.parametrize(("version", "_schema"), SCHEMAS)
def test_mockk_blocks_are_not_uses(tmp_path: Path, version: str, _schema: SchemaVersion) -> None:
    lines = _asset_lines(_scan(tmp_path, {"DigestTest.kt": MOCKK_KOTLIN}, version))
    # 11-15: stubbed and verified calls, also `getInstance(any())` (no unresolved-hash).
    # 13: the `answers` body runs when the stub is called; 16: the stub's value is a real call.
    assert lines == {
        13: {"AES-GCM"},
        16: {"SHA-512"},
        17: {"SHA-256"},
    }, lines


@pytest.mark.parametrize(("version", "_schema"), SCHEMAS)
def test_mockito_stubs_are_not_uses_in_kotlin_and_java(
    tmp_path: Path, version: str, _schema: SchemaVersion
) -> None:
    kotlin = _asset_lines(_scan(tmp_path / "kt", {"CipherTest.kt": MOCKITO_KOTLIN}, version))
    java = _asset_lines(_scan(tmp_path / "java", {"CipherTest.java": MOCKITO_JAVA}, version))
    # 10-12: stubbed calls; 12: the value of `thenReturn` is real; 13: a call on `verify(mock)`.
    expected = {12: {"SHA-1"}, 14: {"AES-GCM"}}
    assert kotlin == expected, kotlin
    assert java == {line - 3: names for line, names in expected.items()}, java


def test_java_static_mock_stubs_are_not_uses(tmp_path: Path) -> None:
    lines = _asset_lines(_scan(tmp_path, {"FactoryTest.java": STATIC_MOCK_JAVA}))
    assert lines == {11: {"PBKDF2-SHA-256"}}, lines


def test_mock_block_names_need_the_mock_library(tmp_path: Path) -> None:
    """Without a Mockito or MockK import, `every { … }` is the project's own function, and
    `verify(sig)` on a `Signature` receiver is the signature check."""
    lines = _asset_lines(_scan(tmp_path, {"Plain.kt": NO_MOCK_LIBRARY_KOTLIN}))
    assert lines[7] == {"SHA-256"}, lines
    # `SHA256withECDSA` names the digest; the key's curve is unknown here.
    assert lines[8] == {"ECDSA-SHA-256"}, lines


def test_scan_code_str_drops_stubbed_unresolved_factories() -> None:
    results = json.loads(gerion_cbom.scan_code_str(MOCKK_KOTLIN, "kotlin"))
    names = {(r["location"]["line"], r["name"]) for r in results if r["type"] != "library"}
    assert not any(line in {11, 12, 14, 15} for line, _ in names), names
    assert (13, "AES-GCM") in names, "the answers body runs"
    assert (17, "SHA-256") in names


@pytest.mark.parametrize(("version", "_schema"), SCHEMAS)
def test_enum_entries_without_arguments_are_not_uses(
    tmp_path: Path, version: str, _schema: SchemaVersion
) -> None:
    kotlin = _asset_lines(_scan(tmp_path / "kt", {"Otp.kt": ENUM_KOTLIN}, version))
    java = _asset_lines(_scan(tmp_path / "java", {"Otp.java": ENUM_JAVA}, version))
    # 14-18: a default and an enum-to-enum conversion name no hash. Kept: the resolved HMAC
    # (19), the enum entry that holds a JCA string used at a factory (20), the Android
    # keystore digest constant (21, emitted where used: nothing alone) and a Nimbus constant.
    # Both languages also keep an `unresolved-cipher` at 20: an enum-entry
    # property is resolved in the project pass only.
    expected = {19: {"HMAC-SHA-1"}, 20: {"AES-GCM"}, 22: {"RSA-PKCS1-1.5-SHA-256"}}
    kotlin[20].discard("unresolved-cipher")
    java.get(20, set()).discard("unresolved-cipher")
    assert kotlin == expected, kotlin
    assert java == expected, java


def test_enum_entries_with_arguments_keep_their_names(tmp_path: Path) -> None:
    """An entry with arguments (`ES256(null, 64)`, as keycloak's JWS algorithms) still stands
    for the algorithm it is named after."""
    lines = _asset_lines(_scan(tmp_path, {"Use.kt": ENUM_WITH_ARGUMENTS_KOTLIN}))
    assert lines == {9: {"ECDSA-P-256-SHA-256"}}, lines


def test_enum_entries_without_arguments_name_any_primitive(tmp_path: Path) -> None:
    """The development case (Monica): an application's choice of database cipher and key
    derivation, shown in a list, mapped to labels and to another enum."""
    source = """\
package app.vault

enum class VaultCipherAlgorithm { AES, CHACHA20, TWOFISH }
enum class VaultKdfAlgorithm { AES_KDF, ARGON2D, ARGON2ID }

class Options(val cipher: VaultCipherAlgorithm = VaultCipherAlgorithm.AES) {
    val choices = listOf(VaultCipherAlgorithm.AES, VaultCipherAlgorithm.TWOFISH)
    fun label(k: VaultKdfAlgorithm) = when (k) {
        VaultKdfAlgorithm.ARGON2D -> "Argon2d"
        else -> "other"
    }
    fun fallback(c: VaultCipherAlgorithm) =
        if (c == VaultCipherAlgorithm.CHACHA20) VaultCipherAlgorithm.AES else c
}
"""
    assert _asset_lines(_scan(tmp_path, {"Options.kt": source})) == {}
