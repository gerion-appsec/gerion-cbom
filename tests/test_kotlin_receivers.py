# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Kotlin implicit receivers.

Inside `apply`, `run` and `with`, an unqualified call or property of a member of a receiver of
known value runs on that receiver; inside `also` and `let` the receiver is the lambda's
parameter. The parity cases translate each Kotlin file line for line into Java calls on a
variable or a chain, which must give the same components at the same lines. The other cases
cover a member of the enclosing class, receivers of unknown value and the builder lines.
"""

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

Row = tuple[str, str | None, tuple[str, ...], int | None, tuple[tuple[str, int], ...]]

SPEC_KOTLIN = """\
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import javax.crypto.KeyGenerator

class Spec {
    fun a(): KeyGenerator {
        val spec = KeyGenParameterSpec.Builder("k", 3).apply {
            setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            setKeySize(256)
        }.build()
        val kg = KeyGenerator.getInstance("AES", "AndroidKeyStore")
        kg.init(spec)
        return kg
    }
}
"""

SPEC_JAVA = """\
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import javax.crypto.KeyGenerator;

class Spec {
    KeyGenerator a() throws Exception {
        var spec = new KeyGenParameterSpec.Builder("k", 3)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        .build();
        var kg = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        kg.init(spec);
        return kg;
    }
}
"""

SPEC2_KOTLIN = """\
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import javax.crypto.KeyGenerator

class Spec2 {
    fun a() {
        val b = KeyGenParameterSpec.Builder("k", 3)
        with(b) {
            setBlockModes(KeyProperties.BLOCK_MODE_CBC)
            setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7)
        }
        val kg = KeyGenerator.getInstance("AES")
        kg.init(b.build())
        val spec = KeyGenParameterSpec.Builder("m", 3).also {
            it.setKeySize(128)
        }.build()
        KeyGenerator.getInstance("HmacSHA256").init(spec)
        KeyGenParameterSpec.Builder("n", 3).let { s ->
            s.setDigests(KeyProperties.DIGEST_SHA512)
        }
    }
}
"""

SPEC2_JAVA = """\
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import javax.crypto.KeyGenerator;

class Spec2 {
    void a() throws Exception {
        var b = new KeyGenParameterSpec.Builder("k", 3);

            b.setBlockModes(KeyProperties.BLOCK_MODE_CBC);
            b.setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7);

        var kg = KeyGenerator.getInstance("AES");
        kg.init(b.build());
        var spec = new KeyGenParameterSpec.Builder("m", 3)
            .setKeySize(128)
        .build();
        KeyGenerator.getInstance("HmacSHA256").init(spec);
        var s = new KeyGenParameterSpec.Builder("n", 3);
            s.setDigests(KeyProperties.DIGEST_SHA512);

    }
}
"""

TLS_KOTLIN = """\
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLEngine
class Tls {
    fun a(ctx: SSLContext) {
        val params = SSLParameters().apply {
            protocols = arrayOf("TLSv1.3")
        }
        val engine = ctx.createSSLEngine()
        with(engine) {
            enabledProtocols = arrayOf("TLSv1.2")
            setEnabledCipherSuites(arrayOf("TLS_AES_128_GCM_SHA256"))
        }
        ctx.createSSLEngine().run {
            this.enabledProtocols = arrayOf("TLSv1.1")
        }
    }
}
"""

TLS_JAVA = """\
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLEngine;
class Tls {
    void a(SSLContext ctx) {
        SSLParameters params = new SSLParameters();
            params.setProtocols(new String[]{"TLSv1.3"});

        SSLEngine engine = ctx.createSSLEngine();

            engine.setEnabledProtocols(new String[]{"TLSv1.2"});
            engine.setEnabledCipherSuites(new String[]{"TLS_AES_128_GCM_SHA256"});

        SSLEngine e2 = ctx.createSSLEngine();
            e2.setEnabledProtocols(new String[]{"TLSv1.1"});
    }
}
"""

OPS_KOTLIN = """\
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKey

class Ops {
    fun a(key: SecretKey, data: ByteArray, priv: PrivateKey) {
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, key)
            doFinal(data)
        }
        Mac.getInstance("HmacSHA256").run {
            init(key)
            doFinal(data)
        }
        Signature.getInstance("SHA256withRSA").apply {
            initSign(priv)
            update(data)
            sign()
        }
        val kpg = KeyPairGenerator.getInstance("EC").apply {
            this.initialize(256)
        }
        kpg.generateKeyPair()
        KeyPairGenerator.getInstance("RSA").also { it.initialize(3072) }.generateKeyPair()
        KeyPairGenerator.getInstance("DSA").let { g ->
            g.initialize(2048)
            g.generateKeyPair()
        }
    }
}
"""

OPS_JAVA = """\
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

class Ops {
    void a(SecretKey key, byte[] data, PrivateKey priv) throws Exception {
        var c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key);
            c.doFinal(data);

        var m = Mac.getInstance("HmacSHA256");
            m.init(key);
            m.doFinal(data);

        var s = Signature.getInstance("SHA256withRSA");
            s.initSign(priv);
            s.update(data);
            s.sign();

        var kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256);

        kpg.generateKeyPair();
        var r = KeyPairGenerator.getInstance("RSA"); r.initialize(3072); r.generateKeyPair();
        var g = KeyPairGenerator.getInstance("DSA");
            g.initialize(2048);
            g.generateKeyPair();

    }
}
"""

NET_KOTLIN = """\
import okhttp3.CertificatePinner
import okhttp3.ConnectionSpec

class Net {
    fun a() {
        val pinner = CertificatePinner.Builder().apply {
            add("example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            add("example.com", "sha1/BBBBBBBBBBBBBBBBBBBBBBBBBBB=")
        }.build()
        val spec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).apply {
            tlsVersions("TLSv1.3")
            cipherSuites("TLS_AES_128_GCM_SHA256")
        }.build()
    }
}
"""

NET_JAVA = """\
import okhttp3.CertificatePinner;
import okhttp3.ConnectionSpec;

class Net {
    void a() {
        var pinner = new CertificatePinner.Builder()
            .add("example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .add("example.com", "sha1/BBBBBBBBBBBBBBBBBBBBBBBBBBB=")
        .build();
        var spec = new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions("TLSv1.3")
            .cipherSuites("TLS_AES_128_GCM_SHA256")
        .build();
    }
}
"""

NEST_KOTLIN = """\
import java.security.KeyPairGenerator
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.net.ssl.SSLParameters

class Nest {
    private fun wrap(t: String) = Cipher.getInstance(t)
    fun a(key: SecretKey) {
        val kpg = KeyPairGenerator.getInstance("RSA").apply {
            SSLParameters().apply {
                protocols = arrayOf("TLSv1.2")
                initialize(4096)
            }
            wrap("DES/ECB/PKCS5Padding")
        }
        kpg.generateKeyPair()
        Cipher.getInstance("AES/CBC/PKCS5Padding").apply {
            Mac.getInstance("HmacSHA512").apply {
                init(key)
            }
            init(Cipher.DECRYPT_MODE, key)
        }
    }
}
"""

NEST_JAVA = """\
import java.security.KeyPairGenerator;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.net.ssl.SSLParameters;

class Nest {
    private Cipher wrap(String t) throws Exception { return Cipher.getInstance(t); }
    void a(SecretKey key) throws Exception {
        var kpg = KeyPairGenerator.getInstance("RSA"); {
            var p = new SSLParameters(); {
                p.setProtocols(new String[]{"TLSv1.2"});
                kpg.initialize(4096);
            }
            wrap("DES/ECB/PKCS5Padding");
        }
        kpg.generateKeyPair();
        var c = Cipher.getInstance("AES/CBC/PKCS5Padding"); {
            var m = Mac.getInstance("HmacSHA512"); {
                m.init(key);
            }
            c.init(Cipher.DECRYPT_MODE, key);
        }
    }
}
"""

JWS_KOTLIN = """\
import org.jose4j.jws.AlgorithmIdentifiers
import org.jose4j.jws.JsonWebSignature
import java.security.Key

class Jws {
    fun a(k: Key): String {
        val jws = JsonWebSignature().apply {
            payload = "x"
            algorithmHeaderValue = AlgorithmIdentifiers.RSA_USING_SHA256
            key = k
        }
        return jws.run {
            compactSerialization
        }
    }
}
"""

JWS_JAVA = """\
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;
import java.security.Key;

class Jws {
    String a(Key k) throws Exception {
        var jws = new JsonWebSignature();
            jws.setPayload("x");
            jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);
            jws.setKey(k);

        return
            jws.getCompactSerialization();

    }
}
"""

SHADOW_KOTLIN = """\
import java.security.MessageDigest
import javax.crypto.KeyGenerator

class Shadow {
    private fun init(n: Int) = n
    private fun digest(alg: String) = MessageDigest.getInstance(alg)
    fun a() {
        KeyGenerator.getInstance("AES").apply {
            init(128)
            digest("SHA-1")
        }
    }
}
"""

UNKNOWN_KOTLIN = """\
import javax.crypto.KeyGenerator

class Unknown {
    fun a(builder: Any, other: Thing) {
        builder.apply { init(256) }
        with(other) { setKeySize(128); generateKey() }
        KeyGenerator.getInstance("AES").apply {
            other.run { init(128) }
            buildString { init(192) }
        }
    }
}
"""

PARITY = [
    pytest.param("Spec", SPEC_KOTLIN, SPEC_JAVA, id="apply-keystore-spec"),
    pytest.param("Spec2", SPEC2_KOTLIN, SPEC2_JAVA, id="with-also-let-keystore-spec"),
    pytest.param("Tls", TLS_KOTLIN, TLS_JAVA, id="tls-setters"),
    pytest.param("Ops", OPS_KOTLIN, OPS_JAVA, id="jca-operations"),
    pytest.param("Net", NET_KOTLIN, NET_JAVA, id="okhttp-builders"),
    pytest.param("Nest", NEST_KOTLIN, NEST_JAVA, id="nested-blocks"),
    pytest.param("Jws", JWS_KOTLIN, JWS_JAVA, id="jose-properties"),
]


def _scan(tmp_path: Path, name: str, source: str, version: str = "1.7") -> dict:
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(source)
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    schema = SchemaVersion.V1_6 if version == "1.6" else SchemaVersion.V1_7
    assert JsonStrictValidator(schema).validate_str(raw) is None
    return json.loads(raw)


def _rows(bom: dict) -> list[Row]:
    """Each component's name, asset type, functions, size and (file stem, line) occurrences."""
    rows: list[Row] = []
    for c in bom["components"]:
        props = c.get("cryptoProperties") or {}
        algo = props.get("algorithmProperties") or {}
        material = props.get("relatedCryptoMaterialProperties") or {}
        occurrences = tuple(
            sorted(
                (Path(o["location"]).stem, o["line"])
                for o in c.get("evidence", {}).get("occurrences", [])
            )
        )
        rows.append(
            (
                c["name"],
                props.get("assetType"),
                tuple(algo.get("cryptoFunctions", [])),
                material.get("size"),
                occurrences,
            )
        )
    return sorted(rows, key=repr)


def _lines(bom: dict) -> dict[str, list[int]]:
    """Crypto component name -> sorted occurrence lines."""
    out: dict[str, list[int]] = {}
    for c in bom["components"]:
        if c["type"] == "cryptographic-asset":
            out[c["name"]] = sorted(o["line"] for o in c["evidence"]["occurrences"])
    return out


@pytest.mark.parametrize("version", ["1.6", "1.7"])
@pytest.mark.parametrize("stem,kotlin,java", PARITY)
def test_implicit_receivers_match_java(
    tmp_path: Path, stem: str, kotlin: str, java: str, version: str
) -> None:
    kotlin_bom = _scan(tmp_path / "kotlin", f"{stem}.kt", kotlin, version)
    java_bom = _scan(tmp_path / "java", f"{stem}.java", java, version)
    assert _rows(kotlin_bom) == _rows(java_bom)


def test_builders_anchor_their_line_before_apply(tmp_path: Path) -> None:
    spec = _lines(_scan(tmp_path / "spec", "Spec.kt", SPEC_KOTLIN))
    assert spec["AES-256-GCM"] == [7, 8, 9], "KeyGenParameterSpec.Builder(…).apply {"
    net = _lines(_scan(tmp_path / "net", "Net.kt", NET_KOTLIN))
    assert net["SHA-256"] == [6, 7], "CertificatePinner.Builder().apply {"
    assert net["SHA-1"] == [6, 8]


def test_a_receiver_member_wins_and_other_names_reach_the_class(tmp_path: Path) -> None:
    found = _lines(_scan(tmp_path, "Shadow.kt", SHADOW_KOTLIN))
    # `init(128)` is KeyGenerator.init although the class declares an `init`; `digest` is no
    # KeyGenerator member, so it is the class's wrapper.
    assert found["AES-128"] == [8, 9]
    assert found["SHA-1"] == [6, 10]


def test_receivers_of_unknown_value_report_nothing(tmp_path: Path) -> None:
    bom = _scan(tmp_path, "Unknown.kt", UNKNOWN_KOTLIN)
    # Only the generator itself: an unknown receiver, an unknown inner receiver and the
    # lambda of another call (`buildString`) hide it from the calls inside them.
    assert _rows(bom) == [
        ("AES", "algorithm", ("keygen",), None, (("Unknown", 7),)),
        ("Java Cryptography Extension (JCE)", None, (), None, (("Unknown", 1),)),
    ]
