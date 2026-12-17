# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Kotlin detection.

Most cases are parity cases: a Kotlin file and its Java translation, line for line, must give
the same components at the same lines. Others cover the project pass shared with Java, getter
and setter properties, top-level functions, single-segment packages and the Kotlin random
rules. The implicit-receiver cases are in test_kotlin_receivers.py.
"""

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

SCHEMAS = [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]

Row = tuple[str, str | None, tuple[str, ...], int | None, tuple[tuple[str, int], ...]]

DIRECT_KOTLIN = """\
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import javax.net.ssl.SSLContext

class Demo {
    fun run(data: ByteArray) {
        val key = SecretKeySpec(ByteArray(16), "AES")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val md = MessageDigest.getInstance("SHA-256")
        md.digest(data)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(key)
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.verify(data)
        val kg = KeyGenerator.getInstance("AES")
        kg.init(256)
        val sk = kg.generateKey()
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048)
        val kp = kpg.generateKeyPair()
        val rnd = SecureRandom()
        val ctx = SSLContext.getInstance("TLSv1.3")
    }
}
"""

DIRECT_JAVA = """\
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import javax.net.ssl.SSLContext;

class Demo {
    void run(byte[] data) throws Exception {
        var key = new SecretKeySpec(new byte[16], "AES");
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        var md = MessageDigest.getInstance("SHA-256");
        md.digest(data);
        var mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        var sig = Signature.getInstance("SHA256withECDSA");
        sig.verify(data);
        var kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        var sk = kg.generateKey();
        var kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        var kp = kpg.generateKeyPair();
        var rnd = new SecureRandom();
        var ctx = SSLContext.getInstance("TLSv1.3");
    }
}
"""

MATERIAL_KOTLIN = """\
import io.jsonwebtoken.SignatureAlgorithm
import org.bouncycastle.crypto.digests.SHA256Digest
import java.io.FileInputStream
import java.security.KeyStore
import java.security.PrivateKey
import javax.crypto.SecretKey
import javax.net.ssl.SSLEngine

class C {
    lateinit var bare: SecretKey
    private val pk: PrivateKey = load()
    fun f(ctx: javax.net.ssl.SSLContext, x: Any, pw: CharArray) {
        val engine: SSLEngine = ctx.createSSLEngine()
        engine.setEnabledProtocols(arrayOf("TLSv1.2", "TLSv1.3"))
        val alg = SignatureAlgorithm.HS256
        val d = SHA256Digest()
        val ks = KeyStore.getInstance("JKS")
        ks.load(FileInputStream("keys/server.jks"), pw)
        val mac = (x as javax.crypto.Mac).doFinal()
        val c = javax.crypto.Cipher.getInstance(transformation = "DES/ECB/PKCS5Padding")
    }
}
"""

MATERIAL_JAVA = """\
import io.jsonwebtoken.SignatureAlgorithm;
import org.bouncycastle.crypto.digests.SHA256Digest;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import javax.crypto.SecretKey;
import javax.net.ssl.SSLEngine;

class C {
    SecretKey bare;
    private final PrivateKey pk = load();
    void f(javax.net.ssl.SSLContext ctx, Object x, char[] pw) throws Exception {
        SSLEngine engine = ctx.createSSLEngine();
        engine.setEnabledProtocols(new String[]{"TLSv1.2", "TLSv1.3"});
        var alg = SignatureAlgorithm.HS256;
        var d = new SHA256Digest();
        var ks = KeyStore.getInstance("JKS");
        ks.load(new FileInputStream("keys/server.jks"), pw);
        var mac = ((javax.crypto.Mac) x).doFinal();
        var c = javax.crypto.Cipher.getInstance("DES/ECB/PKCS5Padding");
    }
}
"""

CONSTANTS_KOTLIN = """\
import java.security.MessageDigest
import javax.crypto.Cipher

class Holder {
    fun digest(): MessageDigest = MessageDigest.getInstance(ALG)
    fun cipher(): Cipher = Cipher.getInstance(MODE)
    companion object {
        const val ALG = "SHA3-256"
        private const val MODE = "AES/CBC/PKCS5Padding"
    }
}
"""

CONSTANTS_JAVA = """\
import java.security.MessageDigest;
import javax.crypto.Cipher;

class Holder {
    MessageDigest digest() throws Exception { return MessageDigest.getInstance(ALG); }
    Cipher cipher() throws Exception { return Cipher.getInstance(MODE); }
    static final class Companion {
        static final String ALG = "SHA3-256";
        private static final String MODE = "AES/CBC/PKCS5Padding";
    }
}
"""

PARITY = [
    pytest.param("Demo", DIRECT_KOTLIN, DIRECT_JAVA, id="direct-jca"),
    pytest.param("C", MATERIAL_KOTLIN, MATERIAL_JAVA, id="material-and-libraries"),
]


def _scan(tmp_path: Path, files: dict[str, str], version: str = "1.7") -> dict:
    for name, source in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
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


def _algorithms(bom: dict) -> dict[str, dict]:
    return {
        c["name"]: c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }


def _lines(component: dict) -> list[int]:
    return sorted(o["line"] for o in component["evidence"]["occurrences"])


def _parity(tmp_path: Path, stem: str, kotlin: str, java: str, version: str = "1.7") -> None:
    kotlin_bom = _scan(tmp_path / "kotlin", {f"{stem}.kt": kotlin}, version)
    java_bom = _scan(tmp_path / "java", {f"{stem}.java": java}, version)
    assert _rows(kotlin_bom) == _rows(java_bom)


def test_kotlin_crypto_detection() -> None:
    code = """
    class Test {
        fun clean() {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            Cipher.getInstance("RSA")
        }
    }
    """
    results = json.loads(gerion_cbom.scan_code_str(code, "kotlin"))
    names = [c["name"] for c in results]
    assert "AES-GCM" in names, names
    rsa = next(c for c in results if c["name"] == "RSA")
    assert rsa["cryptoProperties"]["oid"] == "1.2.840.113549.1.1.1"
    assert rsa["location"]["symbol"] == "Cipher.getInstance"
    assert rsa["location"]["line"] == 5


@pytest.mark.parametrize("version,schema", SCHEMAS)
@pytest.mark.parametrize("stem,kotlin,java", PARITY)
def test_kotlin_matches_java_translation(
    tmp_path: Path, stem: str, kotlin: str, java: str, version: str, schema: SchemaVersion
) -> None:
    _parity(tmp_path, stem, kotlin, java, version)


def test_kotlin_companion_constants_match_java_static_fields(tmp_path: Path) -> None:
    kotlin = _algorithms(_scan(tmp_path / "kotlin", {"Holder.kt": CONSTANTS_KOTLIN}))
    assert _lines(kotlin["SHA3-256"]) == [5]
    assert _lines(kotlin["AES-CBC-PKCS5"]) == [6]
    java = _algorithms(_scan(tmp_path / "java", {"Holder.java": CONSTANTS_JAVA}))
    assert {n for n in kotlin if not n.startswith("unresolved-")} <= set(java) | {
        "SHA3-256",
        "AES-CBC-PKCS5",
    }


def test_kotlin_idioms(tmp_path: Path) -> None:
    source = (
        "package com.example\n"  # 1
        "import javax.crypto.Cipher\n"
        "import javax.crypto.Mac as M\n"
        "import java.security.*\n"
        'private const val TOP = "SHA-512"; private const val KIND = "ECDSA"\n'  # 5
        "class Box(private val strong: Boolean) {\n"
        "    fun run(level: Int) {\n"
        "        MessageDigest.getInstance(TOP)\n"  # 8: top-level constant
        '        M.getInstance("HmacSHA384")\n'  # 9: import alias
        '        val mode = if (strong) "AES/GCM/NoPadding" else "AES/CBC/PKCS5Padding"\n'
        "        Cipher.getInstance(mode)\n"  # 11: `if` as a value
        '        val alg = when (level) { 1 -> "SHA-1"; else -> "SHA-384" }\n'
        "        MessageDigest.getInstance(alg)\n"  # 13: `when` as a value
        '        Signature.getInstance("SHA256with$KIND")\n'  # 14: template
        '        for (h in listOf("MD5", "SHA-224")) { MessageDigest.getInstance(h) }\n'
        "        val bits = 1 shl 11\n"
        '        val g = KeyPairGenerator.getInstance("RSA")\n'  # 17
        "        g.initialize(bits)\n"
        '        SecureRandom.getInstance("SHA1PRNG")\n'  # 19
        '        Cipher.getInstance("$PREFIX/ECB/NoPadding")\n'  # 20: unknown template part
        "    }\n"
        "    companion object {\n"
        "        const val UNUSED = 0\n"
        '        val PREFIX = System.getenv("P")\n'
        "    }\n"
        "}\n"
    )
    algos = _algorithms(_scan(tmp_path, {"Box.kt": source}))
    assert _lines(algos["SHA-512"]) == [8]
    assert _lines(algos["HMAC-SHA-384"]) == [9]
    for name in ("AES-GCM", "AES-CBC-PKCS5"):
        assert _lines(algos[name]) == [11]
        # As Java's `var mode = c ? "A" : "B"`: the bound set keeps the call's confidence.
        assert algos[name]["evidence"]["identity"][0]["confidence"] == pytest.approx(0.8)
    for name in ("SHA-1", "SHA-384"):
        assert _lines(algos[name]) == [13]
    assert _lines(algos["ECDSA-SHA-256"]) == [14]
    assert _lines(algos["MD5"]) == [15]
    assert _lines(algos["SHA-224"]) == [15]
    assert 17 in _lines(algos["RSA-2048"])
    assert _lines(algos["SHA1PRNG"]) == [19]
    assert _lines(algos["unresolved-cipher"]) == [20]


def test_kotlin_bare_type_is_not_an_asset(tmp_path: Path) -> None:
    source = (
        "import javax.crypto.*\n"
        "import java.security.*\n"
        "class A {\n"
        "  private lateinit var cipher: Cipher\n"  # 4: property without initializer
        "  private var secret: SecretKey? = null\n"  # 5: initialised with null, kept as in Java
        "  fun store(key: SecretKey): KeyStore? = null\n"  # 6: parameter and return type
        "  fun run(o: Any) {\n"
        "    val pk: PrivateKey\n"  # 8: local without initializer
        "    if (o is SecretKey) {}\n"  # 9: type check
        '    val pair = KeyPairGenerator.getInstance("RSA").generateKeyPair()\n'  # 10
        '    val k: SecretKey = KeyGenerator.getInstance("AES").generateKey()\n'  # 11
        "  }\n"
        '  fun make(): Cipher = Cipher.getInstance("AES/GCM/NoPadding")\n'  # 13
        "}\n"
    )
    bom = _scan(tmp_path, {"A.kt": source})
    lines: dict[int, set[str]] = {}
    for c in bom["components"]:
        if c["type"] != "cryptographic-asset":
            continue
        for line in _lines(c):
            lines.setdefault(line, set()).add(c["name"])
    for bare in (4, 6, 8, 9):
        assert bare not in lines, (bare, lines.get(bare))
    assert "RSA" in lines[10]
    assert "AES" in lines[11] and "AES-secret-key" in lines[11]
    assert "AES-GCM" in lines[13]


def test_kotlin_project_constants_tests_and_libraries(tmp_path: Path) -> None:
    files = {
        "src/main/kotlin/com/example/Algorithms.kt": (
            "package com.example\n"
            "object Algorithms {\n"
            '    const val SHA256_RSA = "SHA256withRSA"\n'
            '    const val HMAC = "HmacSHA256"\n'
            "}\n"
        ),
        "src/main/kotlin/com/example/Usage.kt": (
            "package com.example\n"
            "import java.security.Signature\n"
            "import javax.crypto.Mac\n"
            "import com.example.Algorithms\n"
            "import org.bouncycastle.crypto.digests.SHA256Digest\n"
            "class Usage {\n"
            "    fun run(data: ByteArray) {\n"
            "        Signature.getInstance(Algorithms.SHA256_RSA)\n"  # 8
            "        val mac = Mac.getInstance(Algorithms.HMAC)\n"  # 9
            "        mac.doFinal(data)\n"
            "        SHA256Digest()\n"  # 11
            "    }\n"
            "}\n"
        ),
        "src/test/kotlin/com/example/UsageSpec.kt": (
            "package com.example\n"
            "import java.security.MessageDigest\n"
            'class UsageSpec { fun t() { MessageDigest.getInstance("MD5") } }\n'
        ),
        "build.gradle.kts": (
            'dependencies { implementation("org.bouncycastle:bcprov-jdk18on:1.78") }\n'
            'val digest = java.security.MessageDigest.getInstance("MD2")\n'
        ),
    }
    bom = _scan(tmp_path, files)
    algos = _algorithms(bom)
    assert _lines(algos["RSA-PKCS1-1.5-SHA-256"]) == [8]
    hmac = algos["HMAC-SHA-256"]
    assert _lines(hmac) == [9]
    assert hmac["evidence"]["identity"][0]["confidence"] == pytest.approx(0.8)
    assert "unresolved-signature" not in algos
    assert _lines(algos["SHA-256"]) == [11]
    assert "MD2" not in algos, "Kotlin scripts are not scanned"
    md5 = algos["MD5"]
    assert [Path(o["location"]).name for o in md5["evidence"]["occurrences"]] == ["UsageSpec.kt"]
    libraries = {c["name"]: c for c in bom["components"] if c["type"] == "library"}
    assert set(libraries) == {"Java Cryptography Extension (JCE)", "Bouncy Castle"}
    assert all("com.example" not in (c.get("purl") or "") for c in libraries.values())


def test_kotlin_predictable_random_outside_tests(tmp_path: Path) -> None:
    source = (
        "import java.util.Random\n"
        "import javax.crypto.spec.IvParameterSpec\n"
        "class {name} {{\n"
        "    fun iv(): IvParameterSpec {{\n"
        "        val iv = ByteArray(16)\n"
        "        Random().nextBytes(iv)\n"
        "        return IvParameterSpec(iv)\n"
        "    }}\n"
        "}}\n"
    )
    files = {
        f"{name}.kt": source.format(name=name) for name in ("Crypto", "CryptoSpec", "CryptoTest")
    }
    random = _algorithms(_scan(tmp_path, files))["java.util.Random"]
    assert [(Path(o["location"]).name, o["line"]) for o in random["evidence"]["occurrences"]] == [
        ("Crypto.kt", 6)
    ], "a *Spec.kt or *Test.kt file is a test source"


def test_kotlin_and_java_in_one_project(tmp_path: Path) -> None:
    files = {
        "A.java": 'class A { void f() throws Exception { java.security.MessageDigest.getInstance("SHA-256"); } }\n',
        "B.kt": 'class B { fun f() = java.security.MessageDigest.getInstance("SHA-384") }\n',
        "c.py": "import hashlib\nhashlib.sha512()\n",
    }
    algos = _algorithms(_scan(tmp_path, files))
    assert [Path(o["location"]).name for o in algos["SHA-256"]["evidence"]["occurrences"]] == [
        "A.java"
    ]
    assert [Path(o["location"]).name for o in algos["SHA-384"]["evidence"]["occurrences"]] == [
        "B.kt"
    ]
    assert "SHA-512" in algos


def test_kotlin_apply_implicit_receiver_matches_java(tmp_path: Path) -> None:
    kotlin = (
        "import java.security.KeyPairGenerator\n"
        "import android.security.keystore.KeyGenParameterSpec\n"
        "class G {\n"
        "    fun a() {\n"
        '        val spec = KeyGenParameterSpec.Builder("k", 4).apply { setKeySize(256) }.build()\n'
        '        val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }\n'
        "        rsa.generateKeyPair()\n"
        "    }\n"
        "}\n"
    )
    java = (
        "import java.security.KeyPairGenerator;\n"
        "import android.security.keystore.KeyGenParameterSpec;\n"
        "class G {\n"
        "    void a() throws Exception {\n"
        '        var spec = new KeyGenParameterSpec.Builder("k", 4).setKeySize(256).build();\n'
        '        var rsa = KeyPairGenerator.getInstance("RSA"); rsa.initialize(3072);\n'
        "        rsa.generateKeyPair();\n"
        "    }\n"
        "}\n"
    )
    _parity(tmp_path, "G", kotlin, java)


def test_kotlin_property_getter_matches_java(tmp_path: Path) -> None:
    kotlin = (
        "import io.jsonwebtoken.Jwts\n"
        "class J {\n"
        "    fun a(token: String) {\n"
        "        val kp = Jwts.SIG.RS256.keyPair().build()\n"
        "        Jwts.builder().signWith(kp.private, Jwts.SIG.RS256).compact()\n"
        "        Jwts.parser().verifyWith(kp.public).build().parseSignedClaims(token)\n"
        "    }\n"
        "}\n"
    )
    java = (
        "import io.jsonwebtoken.Jwts;\n"
        "class J {\n"
        "    void a(String token) {\n"
        "        var kp = Jwts.SIG.RS256.keyPair().build();\n"
        "        Jwts.builder().signWith(kp.getPrivate(), Jwts.SIG.RS256).compact();\n"
        "        Jwts.parser().verifyWith(kp.getPublic()).build().parseSignedClaims(token);\n"
        "    }\n"
        "}\n"
    )
    _parity(tmp_path, "J", kotlin, java)


def test_kotlin_constants_declared_after_use(tmp_path: Path) -> None:
    source = (
        "import java.security.MessageDigest\n"
        "import java.security.Signature\n"
        "class H {\n"
        "    fun a() = MessageDigest.getInstance(LATE)\n"  # 4: top-level, declared below
        '    fun b() = Signature.getInstance("SHA256with" + KIND)\n'  # 5: in an expression
        "    fun c(): MessageDigest {\n"
        '        val LATE = "MD5"\n'
        "        return MessageDigest.getInstance(LATE)\n"  # 8: the local shadows it
        "    }\n"
        '    companion object { private const val KIND = "RSA" }\n'
        "}\n"
        'private const val LATE = "SHA-512"\n'
    )
    algos = _algorithms(_scan(tmp_path, {"H.kt": source}))
    assert _lines(algos["SHA-512"]) == [4]
    assert _lines(algos["RSA-PKCS1-1.5-SHA-256"]) == [5]
    assert _lines(algos["MD5"]) == [8]
    assert not [n for n in algos if n.startswith("unresolved-")]


GETTERS_KOTLIN = """\
import java.security.KeyPairGenerator
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.IvParameterSpec
import org.jose4j.jws.AlgorithmIdentifiers
import org.jose4j.jws.JsonWebSignature

class G {
    fun a(data: ByteArray): String {
        val kp = KeyPairGenerator.getInstance("EC").generateKeyPair()
        val pub = kp.public
        val priv = kp.private
        val key = KeyGenerator.getInstance("AES").generateKey()
        val raw = key.encoded
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = IvParameterSpec(cipher.iv)
        val jws = JsonWebSignature()
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256)
        jws.setKey(priv)
        return jws.compactSerialization
    }
}
"""

GETTERS_JAVA = """\
import java.security.KeyPairGenerator;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.IvParameterSpec;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;

class G {
    String a(byte[] data) throws Exception {
        var kp = KeyPairGenerator.getInstance("EC").generateKeyPair();
        var pub = kp.getPublic();
        var priv = kp.getPrivate();
        var key = KeyGenerator.getInstance("AES").generateKey();
        var raw = key.getEncoded();
        var cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        var iv = new IvParameterSpec(cipher.getIV());
        var jws = new JsonWebSignature();
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256);
        jws.setKey(priv);
        return jws.getCompactSerialization();
    }
}
"""


def test_kotlin_jca_and_jose4j_getters_match_java(tmp_path: Path) -> None:
    _parity(tmp_path, "G", GETTERS_KOTLIN, GETTERS_JAVA)


def test_kotlin_getter_needs_a_known_receiver(tmp_path: Path) -> None:
    source = (
        "import io.jsonwebtoken.Jwts\n"
        "import io.jsonwebtoken.SignatureAlgorithm\n"
        "class N(private val holder: Holder) {\n"
        "    fun a() {\n"
        "        val alg = Jwts.SIG.HS256\n"
        "        val id = alg.id\n"  # 6: the JOSE algorithm's getId()
        "        val other = holder.private\n"  # 7: an unknown receiver
        "        val name = SignatureAlgorithm.HS512.name\n"  # 8: an enum's name, not a getter
        "    }\n"
        "}\n"
    )
    rows = {(row[0], row[4]) for row in _rows(_scan(tmp_path, {"N.kt": source}))}
    assert ("HMAC-SHA-256", (("N", 5),)) in rows
    lines = {line for _, occurrences in rows for _, line in occurrences}
    assert 6 not in lines and 7 not in lines
    assert ("HMAC-SHA-512", (("N", 8),)) in rows


JVM_PROJECT = {
    "src/com/acme/Algs.java": (
        "package com.acme;\n"
        "import javax.crypto.Cipher;\n"
        "public final class Algs {\n"
        '    public static final String SIG = "SHA256withECDSA";\n'
        "    public static Cipher cipher(String transformation) throws Exception {\n"
        "        return Cipher.getInstance(transformation);\n"
        "    }\n"
        "}\n"
    ),
    "src/com/acme/Consts.kt": (
        "package com.acme\n"
        "import java.security.MessageDigest\n"
        'const val DIGEST = "SHA-384"\n'
        "fun md(alg: String): MessageDigest = MessageDigest.getInstance(alg)\n"
        'object Keys { const val MAC = "HmacSHA512" }\n'
        'class Holder { companion object { const val KDF = "PBKDF2WithHmacSHA256" } }\n'
    ),
    "src/com/acme/Named.kt": (
        '@file:JvmName("CryptoNames")\npackage com.acme\nconst val WRAP = "AESWrap"\n'
    ),
    "src/com/acme/UseKt.kt": (
        "package com.acme\n"
        "import java.security.Signature\n"
        "import javax.crypto.SecretKeyFactory\n"
        "class UseKt {\n"
        "    fun run() {\n"
        "        Signature.getInstance(Algs.SIG)\n"  # 6: a Java constant
        '        Algs.cipher("AES/GCM/NoPadding")\n'  # 7: a Java wrapper
        "        SecretKeyFactory.getInstance(Holder.Companion.KDF)\n"  # 8: through the companion
        "    }\n"
        "}\n"
    ),
    "src/org/other/Imported.kt": (
        "package org.other\n"
        "import com.acme.DIGEST\n"
        "import java.security.MessageDigest\n"
        "fun digest() = MessageDigest.getInstance(DIGEST)\n"  # 4: an imported top-level constant
    ),
    "src/com/acme/UseJava.java": (
        "package com.acme;\n"
        "import java.security.MessageDigest;\n"
        "import javax.crypto.Cipher;\n"
        "import javax.crypto.Mac;\n"
        "import javax.crypto.SecretKeyFactory;\n"
        "class UseJava {\n"
        "    void run() throws Exception {\n"
        "        MessageDigest.getInstance(ConstsKt.DIGEST);\n"  # 8: the file facade
        "        Mac.getInstance(Keys.MAC);\n"  # 9: an object constant
        "        SecretKeyFactory.getInstance(Holder.KDF);\n"  # 10: a companion constant
        '        ConstsKt.md("SHA-1");\n'  # 11: a top-level wrapper function
        "        Cipher.getInstance(CryptoNames.WRAP);\n"  # 12: @file:JvmName
        "    }\n"
        "}\n"
    ),
}


def test_java_and_kotlin_resolve_each_other_in_one_project_pass(tmp_path: Path) -> None:
    algos = _algorithms(_scan(tmp_path, JVM_PROJECT))

    def sites(name: str) -> list[tuple[str, int]]:
        return sorted(
            (Path(o["location"]).name, o["line"]) for o in algos[name]["evidence"]["occurrences"]
        )

    assert sites("ECDSA-SHA-256") == [("UseKt.kt", 6)]
    assert sites("AES-GCM") == [("UseKt.kt", 7)]
    assert sites("PBKDF2-SHA-256") == [("UseJava.java", 10), ("UseKt.kt", 8)]
    assert sites("SHA-384") == [("Imported.kt", 4), ("UseJava.java", 8)]
    assert sites("HMAC-SHA-512") == [("UseJava.java", 9)]
    assert sites("SHA-1") == [("UseJava.java", 11)]
    assert sites("AES-KeyWrap") == [("UseJava.java", 12)]
    for name, component in algos.items():
        if name.startswith("unresolved-"):
            # Only the wrapper bodies, whose parameters public callers may still pass.
            assert {Path(o["location"]).name for o in component["evidence"]["occurrences"]} <= {
                "Algs.java",
                "Consts.kt",
            }, name


def test_kotlin_alone_keeps_cross_file_constants_unresolved_in_single_file_scans() -> None:
    code = (
        "import java.security.MessageDigest\n"
        "class U { fun f() = MessageDigest.getInstance(ConstsKt.DIGEST) }\n"
    )
    names = [c["name"] for c in json.loads(gerion_cbom.scan_code_str(code, "kotlin"))]
    assert "unresolved-hash" in names, names


def test_kotlin_random_rules(tmp_path: Path) -> None:
    source = (
        "import kotlin.random.Random\n"
        "import javax.crypto.spec.IvParameterSpec\n"
        "class Tok {\n"
        "    private val rnd = Random(42)\n"
        "    fun a() = IvParameterSpec(Random.nextBytes(16))\n"  # 5: nextBytes(size)
        "    fun b() {\n"
        "        val sessionToken = Random.nextLong().toString()\n"  # 7: the default object
        "        val salt = rnd.nextBytes(16)\n"  # 8: Random(seed) in a field
        "        val nonce = Random.Default.nextInt()\n"  # 9
        "        val iv = ByteArray(16)\n"
        "        Random.nextBytes(iv)\n"  # 11: fills a buffer named for its use
        '        val password = (1..12).map { "abcdef".random() }.joinToString("")\n'  # 12
        '        val otp = List(6) { Random.nextInt(10).toChar() }.joinToString("")\n'  # 13
        "        val count = Random.nextInt(10)\n"  # 14: not a security use
        "        val pick = listOf(1, 2).random()\n"  # 15: not a security use
        "        val x = Math.random()\n"  # 16: not a security use
        "    }\n"
        "    fun generateToken(): String = Random(7).nextInt().toString()\n"  # 18
        "}\n"
    )
    files = {"Tok.kt": source, "TokTest.kt": source.replace("class Tok", "class TokTest")}
    bom = _scan(tmp_path, files)
    random = _algorithms(bom)["kotlin.random.Random"]
    sites = sorted((Path(o["location"]).name, o["line"]) for o in random["evidence"]["occurrences"])
    assert sites == [("Tok.kt", line) for line in (5, 7, 8, 9, 11, 12, 13, 18)], sites
    assert "java.util.Random" not in _algorithms(bom)
    assert random["cryptoProperties"]["algorithmProperties"]["primitive"] == "other"


def test_kotlin_random_follows_the_import(tmp_path: Path) -> None:
    files = {
        "J.kt": (
            "import java.util.Random\n"
            "class J { fun f(): String { val token = Random(1).nextInt().toString(); return token } }\n"
        ),
        "K.kt": (
            "import kotlin.random.*\n"
            "class K { fun f(): String { val token = Random(1).nextInt().toString(); return token } }\n"
        ),
        "S.kt": (
            "import java.security.SecureRandom\n"
            "class S { fun f(): ByteArray { val iv = ByteArray(16); SecureRandom().nextBytes(iv); return iv } }\n"
        ),
    }
    algos = _algorithms(_scan(tmp_path, files))
    names = {
        name: [Path(o["location"]).name for o in c["evidence"]["occurrences"]]
        for name, c in algos.items()
        if "Random" in name
    }
    assert names["java.util.Random"] == ["J.kt"]
    assert names["kotlin.random.Random"] == ["K.kt"]


def test_kotlin_mocks_and_compared_literals_are_not_assets(tmp_path: Path) -> None:
    source = (
        "import javax.crypto.*\n"
        "import java.security.*\n"
        "import io.mockk.mockk\n"
        "import com.nimbusds.jose.JWSAlgorithm\n"
        "class ATest {\n"
        "  @MockK val a: SecretKey = mockk()\n"  # 6: annotated and made by MockK
        "  private val b: PrivateKey = io.mockk.mockk(relaxed = true)\n"  # 7
        "  private val c: SecretKey = mock<SecretKey>()\n"  # 8: mockito-kotlin
        "  @Mock(answer = RETURNS_DEEP_STUBS) private val d: KeyPair = make()\n"  # 9
        "  private val e: SecretKey = load()\n"  # 10: a real key
        '  fun isRs(alg: String) = "RS256" == alg\n'  # 11: compared, not used
        '  fun sw(alg: String) = when (alg) { "HS256" -> "h"; else -> null }\n'  # 12
        '  fun parse() = JWSAlgorithm.parse("RS384")\n'  # 13: consumer API
        "}\n"
    )
    bom = _scan(tmp_path, {"ATest.kt": source})
    lines: dict[int, set[str]] = {}
    for c in bom["components"]:
        if c["type"] == "cryptographic-asset":
            for line in _lines(c):
                lines.setdefault(line, set()).add(c["name"])
    assert sorted(lines) == [10, 13], lines
    assert lines[10] == {"secret-key"}
    assert lines[13] == {"RSA-PKCS1-1.5-SHA-384"}


SETTERS_KOTLIN = """\
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import org.apache.shiro.crypto.cipher.AesCipherService
import org.apache.shiro.crypto.cipher.OperationMode
import org.apache.shiro.crypto.hash.DefaultHashService
import org.jose4j.jwe.ContentEncryptionAlgorithmIdentifiers
import org.jose4j.jwe.JsonWebEncryption
import org.jose4j.jwe.KeyManagementAlgorithmIdentifiers
import org.jose4j.jws.AlgorithmIdentifiers
import org.jose4j.jws.JsonWebSignature

class P {
    fun a(ctx: SSLContext, socket: SSLSocket, req: Any): String {
        val engine: SSLEngine = ctx.createSSLEngine()
        engine.enabledProtocols = arrayOf("TLSv1.2", "TLSv1.3")
        socket.enabledCipherSuites = arrayOf("TLS_RSA_WITH_RC4_128_SHA")
        val params = SSLParameters()
        params.protocols = arrayOf("TLSv1.1")
        val aes = AesCipherService()
        aes.mode = OperationMode.CBC
        aes.keySize = 256
        aes.generateNewKey()
        val hs = DefaultHashService()
        hs.defaultAlgorithmName = "argon2id"
        hs.computeHash(req)
        val jwe = JsonWebEncryption()
        jwe.algorithmHeaderValue = KeyManagementAlgorithmIdentifiers.A128KW
        jwe.encryptionMethodHeaderParameter = ContentEncryptionAlgorithmIdentifiers.AES_256_GCM
        val jws = JsonWebSignature()
        jws.algorithmHeaderValue = AlgorithmIdentifiers.RSA_USING_SHA256
        jws.payload = "claims"
        return jws.compactSerialization
    }
}
"""

SETTERS_JAVA = """\
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.apache.shiro.crypto.cipher.AesCipherService;
import org.apache.shiro.crypto.cipher.OperationMode;
import org.apache.shiro.crypto.hash.DefaultHashService;
import org.jose4j.jwe.ContentEncryptionAlgorithmIdentifiers;
import org.jose4j.jwe.JsonWebEncryption;
import org.jose4j.jwe.KeyManagementAlgorithmIdentifiers;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;

class P {
    String a(SSLContext ctx, SSLSocket socket, Object req) throws Exception {
        SSLEngine engine = ctx.createSSLEngine();
        engine.setEnabledProtocols(new String[]{"TLSv1.2", "TLSv1.3"});
        socket.setEnabledCipherSuites(new String[]{"TLS_RSA_WITH_RC4_128_SHA"});
        var params = new SSLParameters();
        params.setProtocols(new String[]{"TLSv1.1"});
        var aes = new AesCipherService();
        aes.setMode(OperationMode.CBC);
        aes.setKeySize(256);
        aes.generateNewKey();
        var hs = new DefaultHashService();
        hs.setDefaultAlgorithmName("argon2id");
        hs.computeHash(req);
        var jwe = new JsonWebEncryption();
        jwe.setAlgorithmHeaderValue(KeyManagementAlgorithmIdentifiers.A128KW);
        jwe.setEncryptionMethodHeaderParameter(ContentEncryptionAlgorithmIdentifiers.AES_256_GCM);
        var jws = new JsonWebSignature();
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);
        jws.setPayload("claims");
        return jws.getCompactSerialization();
    }
}
"""


def test_kotlin_property_setters_match_java(tmp_path: Path) -> None:
    _parity(tmp_path, "P", SETTERS_KOTLIN, SETTERS_JAVA)
    names = {row[0] for row in _rows(_scan(tmp_path / "again", {"P.kt": SETTERS_KOTLIN}))}
    assert {"TLSv1.3", "TLSv1.1", "AES-128-KeyWrap", "RSA-PKCS1-1.5-SHA-256"} <= names


def test_kotlin_setter_needs_a_known_or_typed_receiver(tmp_path: Path) -> None:
    source = (
        "class Q(private val holder: Holder) {\n"
        "    fun a(config: Config) {\n"
        '        holder.enabledProtocols = arrayOf("SSLv3")\n'  # 3: an untyped receiver
        '        config.algorithmHeaderValue = "none"\n'  # 4: not jose4j
        '        var mode = "x"; mode += "y"\n'
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, {"Q.kt": source})["components"] == []


def test_kotlin_setter_in_apply_matches_java(tmp_path: Path) -> None:
    kotlin = (
        "import javax.net.ssl.SSLContext\n"
        "import javax.net.ssl.SSLEngine\n"
        "class A {\n"
        "    fun a(ctx: SSLContext): SSLEngine {\n"
        '        return ctx.createSSLEngine().apply { enabledProtocols = arrayOf("TLSv1") }\n'
        "    }\n"
        "}\n"
    )
    java = (
        "import javax.net.ssl.SSLContext;\n"
        "import javax.net.ssl.SSLEngine;\n"
        "class A {\n"
        "    SSLEngine a(SSLContext ctx) {\n"
        '        SSLEngine e = ctx.createSSLEngine(); e.setEnabledProtocols(new String[]{"TLSv1"}); return e;\n'
        "    }\n"
        "}\n"
    )
    _parity(tmp_path, "A", kotlin, java)


TOP_LEVEL_PROJECT = {
    "com/acme/Wrap.kt": (
        "package com.acme\n"
        "import javax.crypto.Cipher\n"
        "import java.security.MessageDigest\n"
        "fun makeCipher(t: String): Cipher = Cipher.getInstance(t)\n"  # 4
        "fun digest(alg: String, data: ByteArray): ByteArray {\n"
        "    val md = MessageDigest.getInstance(alg)\n"  # 6
        "    md.update(data)\n"
        "    return md.digest()\n"
        "}\n"
        "private fun hmac(alg: String) = javax.crypto.Mac.getInstance(alg)\n"  # 10
        'class Use { fun f() { makeCipher("AES/GCM/NoPadding"); hmac("HmacSHA256") } }\n'  # 11
    ),
    "com/acme/Other.kt": (
        "package com.acme\n"
        'fun g() = makeCipher("DES/ECB/PKCS5Padding")\n'  # 2: same package, no import
        "class Shadow {\n"
        "    fun makeCipher(t: String) = t\n"
        '    fun h() = makeCipher("Blowfish")\n'  # 5: the member, not the top-level function
        "}\n"
    ),
    "org/x/Imp.kt": (
        "package org.x\n"
        "import com.acme.makeCipher\n"
        "import com.acme.digest as dg\n"
        'fun h() { makeCipher("RC4"); dg("MD5", ByteArray(1)) }\n'  # 4: imported, aliased
    ),
    "com/acme/UseJava.java": (
        "package com.acme;\n"
        "class UseJava {\n"
        '    void f() { WrapKt.makeCipher("AES/CBC/PKCS5Padding"); }\n'  # 3: through the facade
        "}\n"
    ),
}


def test_kotlin_calls_of_top_level_functions_resolve(tmp_path: Path) -> None:
    bom = _scan(tmp_path, TOP_LEVEL_PROJECT)
    sites = {
        (row[0], occurrence) for row in _rows(bom) for occurrence in row[4] if row[1] == "algorithm"
    }
    assert ("AES-GCM", ("Wrap", 11)) in sites
    assert ("DES-ECB", ("Other", 2)) in sites
    assert ("RC4", ("Imp", 4)) in sites
    assert ("MD5", ("Imp", 4)) in sites
    assert ("AES-CBC-PKCS5", ("UseJava", 3)) in sites
    # A private top-level function has no caller outside its file: its sink resolves too.
    assert ("HMAC-SHA-256", ("Wrap", 10)) in sites
    assert ("unresolved-mac", ("Wrap", 10)) not in sites
    # A public one may have callers outside the project: its sink stays unresolved.
    assert ("unresolved-cipher", ("Wrap", 4)) in sites
    assert not [site for site in sites if site[0] == "BLOWFISH" or site[1] == ("Other", 5)]


def test_kotlin_single_segment_package(tmp_path: Path) -> None:
    files = {
        "app/App.kt": (
            "package app\n"
            'const val TOP = "SHA-512"\n'
            "fun sig(a: String) = java.security.Signature.getInstance(a)\n"
        ),
        "other/UseApp.kt": (
            "package other\n"
            "import app.TOP\n"
            "import app.sig\n"
            "import java.security.MessageDigest\n"
            'class UseApp { fun f() { MessageDigest.getInstance(TOP); sig("SHA256withRSA") } }\n'
        ),
        "app/Same.kt": (
            "package app\n"
            "import java.security.MessageDigest\n"
            "class Same { fun f() = MessageDigest.getInstance(app.TOP) }\n"
        ),
    }
    rows = {(row[0], row[4]) for row in _rows(_scan(tmp_path, files))}
    assert ("SHA-512", (("Same", 3), ("UseApp", 5))) in rows
    assert ("RSA-PKCS1-1.5-SHA-256", (("UseApp", 5),)) in rows
    assert not [name for name, _ in rows if name == "unresolved-hash"]


def test_kotlin_suppressed_predictable_random(tmp_path: Path) -> None:
    source = (
        "import java.util.Random\n"
        "class R {\n"
        '    @Suppress("kotlin:S2245")\n'
        "    fun token(): String = Random().nextLong().toString()\n"  # 4: suppressed (Sonar)
        '    @SuppressFBWarnings("PREDICTABLE_RANDOM")\n'
        "    fun sessionToken(): String = Random().nextLong().toString()\n"  # 6: SpotBugs
        '    @Suppress("UNUSED")\n'
        "    fun otherToken(): String = Random().nextLong().toString()\n"  # 8: another warning
        "    @Deprecated\n"
        "    fun lastToken(): String = Random().nextLong().toString()\n"  # 10: a marker annotation
        "}\n"
    )
    random = _algorithms(_scan(tmp_path, {"R.kt": source}))["java.util.Random"]
    assert _lines(random) == [8, 10]


BC_MLKEM_KOTLIN = """\
import java.security.SecureRandom
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters

class Kem {
    fun run() {
        val params = MLKEMKeyParameters(true, MLKEMParameters.ml_kem_1024)
        val generator = MLKEMGenerator(SecureRandom())
        generator.generateEncapsulated(params)
    }
}
"""

BC_MLKEM_JAVA = """\
import java.security.SecureRandom;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;

class Kem {
    void run() {
        MLKEMKeyParameters params = new MLKEMKeyParameters(true, MLKEMParameters.ml_kem_1024);
        MLKEMGenerator generator = new MLKEMGenerator(new SecureRandom());
        generator.generateEncapsulated(params);
    }
}
"""


def test_kotlin_bouncy_castle_parameter_set_matches_java(tmp_path: Path) -> None:
    # The JVM layer reads `MLKEMParameters.ml_kem_1024` as a parameter set for both languages.
    kotlin = _algorithms(_scan(tmp_path / "kotlin", {"Kem.kt": BC_MLKEM_KOTLIN}))
    assert {"ML-KEM", "ML-KEM-1024"} <= set(kotlin)
    _parity(tmp_path / "parity", "Kem", BC_MLKEM_KOTLIN, BC_MLKEM_JAVA)


PRIMARY_CTORS_KOTLIN = """\
package p
import java.security.MessageDigest
import javax.crypto.Cipher

private class ValProp(private val alg: String) {
    fun md(): MessageDigest = MessageDigest.getInstance(alg)
}

class PublicVal(val alg: String) {
    fun md(): MessageDigest = MessageDigest.getInstance(alg)
}

class PrivateCtor private constructor(private val alg: String) {
    fun md(): MessageDigest = MessageDigest.getInstance(alg)
    companion object {
        fun make(): PrivateCtor = PrivateCtor("SHA-384")
    }
}

private class PropInit(alg: String) {
    private val digest = alg
    private val direct = MessageDigest.getInstance(alg)
    fun md(): MessageDigest = MessageDigest.getInstance(digest)
}

private class MultiInit(alg: String) {
    private val first: String
    private val second: String
    init { first = alg }
    init { second = alg }
    fun a(): MessageDigest = MessageDigest.getInstance(first)
    fun b(): MessageDigest = MessageDigest.getInstance(second)
}

private class VarParam(private var alg: String) {
    private val fixed = alg
    fun mutable(): MessageDigest = MessageDigest.getInstance(alg)
    fun copied(): MessageDigest = MessageDigest.getInstance(fixed)
}

private class Delegating(private val alg: String) {
    constructor() : this("SHA-256")
    fun md(): MessageDigest = MessageDigest.getInstance(alg)
}

private open class Base(private val alg: String) {
    fun c(): Cipher = Cipher.getInstance(alg)
}

private class DirectChild : Base("AES/GCM/NoPadding")
private class ForwardingChild(a: String) : Base(a)

fun run() {
    ValProp("SHA-256").md()
    PublicVal("SHA-512").md()
    PropInit("SHA-256").md()
    MultiInit("SHA-512").a()
    VarParam("SHA-256").copied()
    Delegating("SHA-512").md()
    ForwardingChild("AES/CBC/PKCS5Padding").c()
}
"""


def test_kotlin_primary_constructor_value_tracking(tmp_path: Path) -> None:
    bom = _scan(tmp_path, {"p/Primary.kt": PRIMARY_CTORS_KOTLIN})
    by_line: dict[int, set[str]] = {}
    for comp in bom["components"]:
        for occ in comp.get("evidence", {}).get("occurrences", []):
            by_line.setdefault(occ["line"], set()).add(comp["name"])
    # Private class `val` property resolves cleanly and drops the unresolved asset.
    assert by_line[6] == {"SHA-256"}
    assert by_line[54] == {"SHA-256"}
    # Public primary constructor resolves the caller and keeps the unresolved asset at the sink.
    assert by_line[10] == {"SHA-512", "unresolved-hash"}
    assert by_line[55] == {"SHA-512"}
    # `private constructor` resolves cleanly via its companion factory.
    assert by_line[14] == {"SHA-384"}
    assert by_line[16] == {"SHA-384"}
    # Plain parameter in a property initialiser (`val digest = alg`) and direct sink.
    assert by_line[22] == {"SHA-256"}
    assert by_line[23] == {"SHA-256"}
    assert by_line[56] == {"SHA-256"}
    # Two `init {}` blocks share one primary constructor without colliding.
    assert by_line[31] == {"SHA-512"}
    assert by_line[32] == {"SHA-512"}
    assert by_line[57] == {"SHA-512"}
    # `var` parameter is non-final as a field (stays unresolved), but resolves when copied to `val`.
    assert by_line[37] == {"unresolved-hash"}
    assert by_line[38] == {"SHA-256"}
    assert by_line[58] == {"SHA-256"}
    # Secondary constructor delegating `: this("SHA-256")` merges with direct callers.
    assert by_line[43] == {"SHA-256", "SHA-512"}
    assert by_line[42] == {"SHA-256"}
    assert by_line[59] == {"SHA-512"}
    # Superclass delegation `: Base(...)` resolves both direct and forwarding subclasses.
    assert by_line[47] == {"AES-GCM", "AES-CBC-PKCS5"}
    assert by_line[50] == {"AES-GCM"}
    assert by_line[60] == {"AES-CBC-PKCS5"}


PRIMARY_PARITY_KOTLIN = """\
import java.security.MessageDigest

class Open(private val digest: String) {
    fun md(): MessageDigest = MessageDigest.getInstance(digest)
}

class Users {
    fun run() {
        Open("SHA-384").md()
    }
}
"""

PRIMARY_PARITY_JAVA = """\
import java.security.MessageDigest;

public class Open {
    private final String digest;
    public Open(String d) { this.digest = d; }
    MessageDigest md() throws Exception { return MessageDigest.getInstance(digest); }
}

class Users {
    void run() throws Exception {
        new Open("SHA-384").md();
    }
}
"""


def test_kotlin_primary_constructor_matches_java_translation(tmp_path: Path) -> None:
    kt_bom = _scan(tmp_path / "kt", {"Open.kt": PRIMARY_PARITY_KOTLIN})
    java_bom = _scan(tmp_path / "java", {"Open.java": PRIMARY_PARITY_JAVA})
    kt_algs = {c["name"] for c in kt_bom["components"] if c["type"] == "cryptographic-asset"}
    java_algs = {c["name"] for c in java_bom["components"] if c["type"] == "cryptographic-asset"}
    assert kt_algs == java_algs == {"SHA-384", "unresolved-hash"}


def _names_by_line(bom: dict) -> dict[int, set[str]]:
    by_line: dict[int, set[str]] = {}
    for comp in bom["components"]:
        if comp["type"] != "cryptographic-asset":
            continue
        for occ in comp.get("evidence", {}).get("occurrences", []):
            by_line.setdefault(occ["line"], set()).add(comp["name"])
    return by_line


KOTLIN_CALL_FORMS = """\
package p
import java.security.MessageDigest

private const val TOP = "SHA-224"

private class Defaulted(private val a: String = "MD5", private val b: String = TOP) {
    fun a(): MessageDigest = MessageDigest.getInstance(a)
    fun b(): MessageDigest = MessageDigest.getInstance(b)
}

private class Named(private val digest: String, private val other: String) {
    fun md(): MessageDigest = MessageDigest.getInstance(digest)
}

private data class Copied(val alg: String, val n: Int) {
    fun md(): MessageDigest = MessageDigest.getInstance(alg)
}

private data class Resized(val hash: String, val size: Int) {
    fun md(): MessageDigest = MessageDigest.getInstance(hash)
}

private class Referenced(private val alg: String) {
    fun md(): MessageDigest = MessageDigest.getInstance(alg)
}

private fun named(digest: String, other: String): MessageDigest = MessageDigest.getInstance(digest)

private fun defaulted(alg: String = "SHA-1", n: Int = 1, block: () -> Unit): MessageDigest {
    block()
    return MessageDigest.getInstance(alg)
}

private class Varargs(private val alg: String, vararg rest: Int) {
    fun md(): MessageDigest = MessageDigest.getInstance(alg)
}

fun run() {
    Defaulted("SHA-256").a()
    Defaulted().a()
    Named(other = "SHA-512", digest = "MD5").md()
    Copied("SHA-256", 1).copy(alg = "MD5").md()
    Resized("SHA-256", 1).copy(size = 2).md()
    Referenced("SHA-256").md()
    listOf("MD5").map(::Referenced)
    named(other = "SHA-512", digest = "MD5")
    defaulted { }
    defaulted(n = 3, alg = "SHA-384") { }
    Varargs("SHA-256").md()
    Varargs("MD5", 1, 2, 3).md()
}
"""


def test_kotlin_arguments_bind_to_their_parameters(tmp_path: Path) -> None:
    by_line = _names_by_line(_scan(tmp_path, {"p/Forms.kt": KOTLIN_CALL_FORMS}))
    # An omitted argument takes the parameter's default value, at the call that omits it.
    assert by_line[7] == {"SHA-256", "MD5"}
    assert by_line[8] == {"SHA-224"}
    assert by_line[39] == {"SHA-256", "SHA-224"}
    assert by_line[40] == {"MD5", "SHA-224"}
    # A named argument goes to its parameter, whatever its position.
    assert by_line[12] == by_line[41] == {"MD5"}
    assert by_line[27] == by_line[46] == {"MD5"}
    assert by_line[31] == {"SHA-1", "SHA-384"}
    assert by_line[47] == {"SHA-1"}
    assert by_line[48] == {"SHA-384"}
    # `copy` of a property on an unknown receiver and a constructor reference may pass any
    # value; a `copy` that keeps the property passes none.
    assert by_line[16] == {"SHA-256", "unresolved-hash"}
    assert by_line[20] == {"SHA-256"}
    assert by_line[24] == {"SHA-256", "unresolved-hash"}
    # More arguments than parameters belong to the `vararg`.
    assert by_line[35] == {"SHA-256", "MD5"}


KOTLIN_INITIALIZER_SCOPES = """\
package p
import java.security.MessageDigest

private class Scopes(alg: String, private var mutable: String, val fixed: String) {
    val shadowed = { alg: String -> MessageDigest.getInstance(alg) }
    val captured by lazy { MessageDigest.getInstance(alg) }
    val changing get() = MessageDigest.getInstance(mutable)
    val reading get() = MessageDigest.getInstance(fixed)
    fun change() { mutable = "MD5" }
}

fun run() {
    Scopes("SHA-256", "SHA-384", "SHA-512")
}
"""


def test_kotlin_names_in_property_initialisers_and_accessors(tmp_path: Path) -> None:
    by_line = _names_by_line(_scan(tmp_path, {"p/Scopes.kt": KOTLIN_INITIALIZER_SCOPES}))
    # A lambda parameter hides the constructor parameter of the same name.
    assert by_line[5] == {"unresolved-hash"}
    assert by_line[6] == {"SHA-256"}
    # An accessor reads the property, not the constructor parameter.
    assert by_line[7] == {"unresolved-hash"}
    assert by_line[8] == {"SHA-512"}
