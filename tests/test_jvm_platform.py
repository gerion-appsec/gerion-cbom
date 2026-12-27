# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""JVM library and platform rules.

The Android keystore, AndroidX Security, OkHttp TLS and pinning, Okio hashing, and the Nimbus,
Bouncy Castle and Tink additions are JVM rules: each case is a Kotlin file and its Java
translation, line for line, which must give the same components at the same lines. The
negative cases use same-named classes from other packages, files without the import, and
mocks.
"""

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

Row = tuple[str, str | None, tuple[str, ...], int | None, tuple[int, ...]]


def _scan(tmp_path: Path, name: str, source: str, version: str = "1.7") -> dict:
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(source)
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    schema = SchemaVersion.V1_6 if version == "1.6" else SchemaVersion.V1_7
    assert JsonStrictValidator(schema).validate_str(raw) is None
    return json.loads(raw)


def _rows(bom: dict) -> list[Row]:
    """Each crypto component's name, asset type, functions, size and occurrence lines."""
    rows: list[Row] = []
    for c in bom["components"]:
        if c["type"] != "cryptographic-asset":
            continue
        props = c.get("cryptoProperties") or {}
        algo = props.get("algorithmProperties") or {}
        material = props.get("relatedCryptoMaterialProperties") or {}
        lines = tuple(sorted(o["line"] for o in c["evidence"]["occurrences"]))
        rows.append(
            (
                c["name"],
                props.get("assetType"),
                tuple(algo.get("cryptoFunctions", [])),
                material.get("size"),
                lines,
            )
        )
    return sorted(rows, key=repr)


def _by_name(bom: dict) -> dict[str, list[int]]:
    """Crypto component name -> sorted occurrence lines (materials prefixed with `key:`)."""
    out: dict[str, list[int]] = {}
    for c in bom["components"]:
        if c["type"] != "cryptographic-asset":
            continue
        props = c.get("cryptoProperties") or {}
        prefix = "key:" if props.get("assetType") == "related-crypto-material" else ""
        out[prefix + c["name"]] = sorted(o["line"] for o in c["evidence"]["occurrences"])
    return out


def _libraries(bom: dict) -> set[str]:
    return {c["purl"] for c in bom["components"] if c["type"] == "library"}


ANDROID_KOTLIN = """\
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.security.crypto.EncryptedFile
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import javax.crypto.Cipher
import javax.crypto.KeyGenerator

class Keys {
    fun create(context: Context, file: File): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            "alias",
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        builder.setUserAuthenticationRequired(true)
        keyGenerator.init(builder.build())
        val c = Cipher.getInstance(KeyProperties.KEY_ALGORITHM_AES + "/" + KeyProperties.BLOCK_MODE_CBC + "/" + KeyProperties.ENCRYPTION_PADDING_PKCS7)
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        val prefs = EncryptedSharedPreferences.create(
            context,
            "secure_prefs",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
        val ef = EncryptedFile.Builder(context, file, masterKey,
            EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB).build()
        return keyGenerator.generateKey()
    }
}
"""

ANDROID_JAVA = """\
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import androidx.security.crypto.EncryptedFile;
import androidx.security.crypto.EncryptedSharedPreferences;
import androidx.security.crypto.MasterKey;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

class Keys {
    SecretKey create(Context context, File file) throws Exception {
        KeyGenerator keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
            "alias",
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256);
        builder.setUserAuthenticationRequired(true);
        keyGenerator.init(builder.build());
        Cipher c = Cipher.getInstance(KeyProperties.KEY_ALGORITHM_AES + "/" + KeyProperties.BLOCK_MODE_CBC + "/" + KeyProperties.ENCRYPTION_PADDING_PKCS7);
        MasterKey masterKey = new MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build();
        SharedPreferences prefs = EncryptedSharedPreferences.create(
            context,
            "secure_prefs",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        );
        EncryptedFile ef = new EncryptedFile.Builder(context, file, masterKey,
            EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB).build();
        return keyGenerator.generateKey();
    }
}
"""

KEYPAIR_KOTLIN = """\
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class Pairs {
    fun create() {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder("sig", KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_NONE)
            .build()
        kpg.initialize(spec)
        kpg.generateKeyPair()
        val imported = KeyProtection.Builder(KeyProperties.PURPOSE_ENCRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_CBC)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7)
            .build()
        val unknown = KeyGenParameterSpec.Builder("x", KeyProperties.PURPOSE_ENCRYPT)
            .setUserAuthenticationRequired(true)
            .build()
    }
}
"""

KEYPAIR_JAVA = """\
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.KeyProtection;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

class Pairs {
    void create() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder("sig", KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_NONE)
            .build();
        kpg.initialize(spec);
        kpg.generateKeyPair();
        KeyProtection imported = new KeyProtection.Builder(KeyProperties.PURPOSE_ENCRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_CBC)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7)
            .build();
        KeyGenParameterSpec unknown = new KeyGenParameterSpec.Builder("x", KeyProperties.PURPOSE_ENCRYPT)
            .setUserAuthenticationRequired(true)
            .build();
    }
}
"""

OKHTTP_KOTLIN = """\
import okhttp3.CertificatePinner
import okhttp3.CipherSuite
import okhttp3.ConnectionSpec
import okhttp3.TlsVersion

class Net {
    fun client(pin: String) {
        val pinner = CertificatePinner.Builder()
            .add("example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .add("example.com", "sha1/BBBBBBBBBBBBBBBBBBBBBBBBBBB=")
            .build()
        val empty = CertificatePinner.Builder().build()
        val spec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
            .cipherSuites(
                CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            )
            .build()
        val legacy = ConnectionSpec.Builder(ConnectionSpec.COMPATIBLE_TLS).build()
    }
}
"""

OKHTTP_JAVA = """\
import okhttp3.CertificatePinner;
import okhttp3.CipherSuite;
import okhttp3.ConnectionSpec;
import okhttp3.TlsVersion;

class Net {
    void client(String pin) {
        CertificatePinner pinner = new CertificatePinner.Builder()
            .add("example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .add("example.com", "sha1/BBBBBBBBBBBBBBBBBBBBBBBBBBB=")
            .build();
        CertificatePinner empty = new CertificatePinner.Builder().build();
        ConnectionSpec spec = new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
            .cipherSuites(
                CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            )
            .build();
        ConnectionSpec legacy = new ConnectionSpec.Builder(ConnectionSpec.COMPATIBLE_TLS).build();
    }
}
"""

OKIO_KOTLIN = """\
import okio.Buffer
import okio.ByteString
import okio.HashingSink

class Hashes {
    fun run(data: ByteString, key: ByteString, sink: Sink) {
        val d = data.sha256()
        val m = data.md5()
        val b = Buffer()
        val mac = b.hmacSha256(key)
        val h = HashingSink.sha512(sink)
        val hm = HashingSink.hmacSha1(sink, key)
        val hex = data.hex()
        val notOkio = Digest.sha256()
    }
}
"""

OKIO_JAVA = """\
import okio.Buffer;
import okio.ByteString;
import okio.HashingSink;

class Hashes {
    void run(ByteString data, ByteString key, Sink sink) {
        ByteString d = data.sha256();
        ByteString m = data.md5();
        Buffer b = new Buffer();
        ByteString mac = b.hmacSha256(key);
        HashingSink h = HashingSink.sha512(sink);
        HashingSink hm = HashingSink.hmacSha1(sink, key);
        String hex = data.hex();
        Object notOkio = Digest.sha256();
    }
}
"""

LIBRARIES_KOTLIN = """\
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.aead.AesGcmKeyManager
import com.google.crypto.tink.aead.AeadConfig
import com.nimbusds.jose.crypto.RSAEncrypter
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import org.bouncycastle.crypto.digests.KeccakDigest
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator

class Libs {
    fun run(pub: RSAPublicKey) {
        AeadConfig.register()
        val handle = KeysetHandle.generateNew(
            KeyTemplates.get("AES256_GCM")
        )
        val template = AesGcmKeyManager.aes128GcmTemplate()
        val enc = RSAEncrypter(pub)
        val ec = ECKeyGenerator(Curve.P_256).generate()
        val rsa = RSAKeyGenerator(2048).generate()
        val keccak = KeccakDigest(256)
        val ed = Ed25519KeyPairGenerator()
    }
}
"""

LIBRARIES_JAVA = """\
import com.google.crypto.tink.KeyTemplates;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.aead.AesGcmKeyManager;
import com.google.crypto.tink.aead.AeadConfig;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator;

class Libs {
    void run(RSAPublicKey pub) throws Exception {
        AeadConfig.register();
        KeysetHandle handle = KeysetHandle.generateNew(
            KeyTemplates.get("AES256_GCM")
        );
        KeyTemplate template = AesGcmKeyManager.aes128GcmTemplate();
        RSAEncrypter enc = new RSAEncrypter(pub);
        ECKey ec = new ECKeyGenerator(Curve.P_256).generate();
        RSAKey rsa = new RSAKeyGenerator(2048).generate();
        KeccakDigest keccak = new KeccakDigest(256);
        Ed25519KeyPairGenerator ed = new Ed25519KeyPairGenerator();
    }
}
"""

TOKENS_KOTLIN = """\
import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWSAlgorithm
import java.math.BigInteger
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECPublicKeySpec
import java.security.spec.RSAPrivateCrtKeySpec
import java.security.spec.RSAPublicKeySpec
import javax.crypto.spec.DHParameterSpec

class Tokens {
    fun jwt(pub: RSAPublicKey, secret: String) {
        val rsa = Algorithm.RSA256(pub, null)
        JWT.create().sign(rsa)
        JWT.require(Algorithm.HMAC512(secret)).build()
    }
    fun families(alg: JWSAlgorithm): Boolean {
        accept(JWSAlgorithm.Family.RSA)
        accept(JWSAlgorithm.Family.EC)
        accept(JWSAlgorithm.Family.HMAC_SHA)
        accept(JWSAlgorithm.Family.ED)
        accept(JWEAlgorithm.Family.ECDH_ES)
        return JWSAlgorithm.Family.SIGNATURE.contains(alg) || JWSAlgorithm.Family.RSA.contains(alg)
    }
    fun reference() = listOf<JWSAlgorithm>().filter(JWSAlgorithm.Family.EC::contains)
    fun nothing() {
    }
    fun keys(n: BigInteger, e: BigInteger) {
        val dh = DHParameterSpec(n, e)
        val rsa = RSAPublicKeySpec(n, e)
        KeyFactory.getInstance("RSA").generatePublic(rsa)
        val ec = ECPublicKeySpec(null, null)
    }
    fun typed(spec: Any): Boolean = spec is RSAPrivateCrtKeySpec
}
"""

TOKENS_JAVA = """\
import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPublicKeySpec;
import javax.crypto.spec.DHParameterSpec;

class Tokens {
    void jwt(RSAPublicKey pub, String secret) {
        Algorithm rsa = Algorithm.RSA256(pub, null);
        JWT.create().sign(rsa);
        JWT.require(Algorithm.HMAC512(secret)).build();
    }
    boolean families(JWSAlgorithm alg) {
        accept(JWSAlgorithm.Family.RSA);
        accept(JWSAlgorithm.Family.EC);
        accept(JWSAlgorithm.Family.HMAC_SHA);
        accept(JWSAlgorithm.Family.ED);
        accept(JWEAlgorithm.Family.ECDH_ES);
        return JWSAlgorithm.Family.SIGNATURE.contains(alg) || JWSAlgorithm.Family.RSA.contains(alg);
    }
    Object reference(java.util.stream.Stream<JWSAlgorithm> s) { return s.filter(JWSAlgorithm.Family.EC::contains); }
    void nothing() {
    }
    void keys(BigInteger n, BigInteger e) throws Exception {
        var dh = new DHParameterSpec(n, e);
        var rsa = new RSAPublicKeySpec(n, e);
        KeyFactory.getInstance("RSA").generatePublic(rsa);
        var ec = new ECPublicKeySpec(null, null);
    }
    boolean typed(Object spec) { return spec instanceof RSAPrivateCrtKeySpec; }
}
"""

PARITY = [
    pytest.param("Keys", ANDROID_KOTLIN, ANDROID_JAVA, id="android-keystore-and-androidx"),
    pytest.param("Pairs", KEYPAIR_KOTLIN, KEYPAIR_JAVA, id="android-key-pairs-and-protection"),
    pytest.param("Net", OKHTTP_KOTLIN, OKHTTP_JAVA, id="okhttp"),
    pytest.param("Hashes", OKIO_KOTLIN, OKIO_JAVA, id="okio"),
    pytest.param("Libs", LIBRARIES_KOTLIN, LIBRARIES_JAVA, id="tink-nimbus-bouncy-castle"),
    pytest.param("Tokens", TOKENS_KOTLIN, TOKENS_JAVA, id="auth0-nimbus-families-key-specs"),
]


@pytest.mark.parametrize(("stem", "kotlin", "java"), PARITY)
@pytest.mark.parametrize("version", ["1.6", "1.7"])
def test_kotlin_and_java_report_the_same_components(
    tmp_path: Path, stem: str, kotlin: str, java: str, version: str
) -> None:
    kotlin_bom = _scan(tmp_path / "kt", f"{stem}.kt", kotlin, version)
    java_bom = _scan(tmp_path / "java", f"{stem}.java", java, version)
    assert _rows(kotlin_bom) == _rows(java_bom)


def test_android_keystore_spec_and_androidx_security(tmp_path: Path) -> None:
    bom = _scan(tmp_path, "Keys.kt", ANDROID_KOTLIN)
    found = _by_name(bom)
    # The KeyGenerator's AES key specified as 256-bit GCM: the generator, its key, and the
    # specification at the builder, the mode and the padding.
    assert found["AES-256"] == [11, 20, 34]
    assert found["key:AES-256-secret-key"] == [34]
    assert {12, 16, 17}.issubset(found["AES-256-GCM"])
    # KeyProperties constants fold into a transformation.
    assert found["AES-CBC-PKCS7"] == [21]
    # The master key, its scheme, the preference schemes and the file scheme.
    assert {22, 23, 25, 30, 32, 33}.issubset(found["AES-256-GCM"])
    assert found["AES-256-SIV"] == [25, 29]
    assert found["key:AES-256-SIV-512-secret-key"] == [25]
    assert found["key:AES-256-GCM-secret-key"] == [22, 25, 32]
    assert found["HKDF"] == [33]
    assert "pkg:maven/androidx.security/security-crypto" in _libraries(bom)
    assert not any(name.startswith("unresolved") for name in found)


def test_android_key_pairs_take_the_generator_and_the_spec(tmp_path: Path) -> None:
    bom = _scan(tmp_path, "Pairs.kt", KEYPAIR_KOTLIN)
    found = _by_name(bom)
    # The generator, the specification's builder and the key pair: EC on the curve of the spec.
    ec = next(
        c
        for c in bom["components"]
        if c["name"] == "EC-P-256"
        and c["cryptoProperties"]["algorithmProperties"].get("ellipticCurve") == "nist/P-256"
    )
    assert sorted(o["line"] for o in ec["evidence"]["occurrences"]) == [9, 10, 14, 15]
    assert found["SHA-256"] == [12]
    # KeyProtection without a generator: CBC with PKCS7 alone does not tell AES from 3DES.
    assert 16 not in [line for lines in found.values() for line in lines]
    # A specification with neither mode, padding nor generator reports nothing.
    assert 20 not in [line for lines in found.values() for line in lines]


def test_okhttp_pins_versions_and_suites(tmp_path: Path) -> None:
    bom = _scan(tmp_path, "Net.kt", OKHTTP_KOTLIN)
    found = _by_name(bom)
    assert found["SHA-256"] == [8, 9]
    assert found["SHA-1"] == [8, 10]
    assert found["TLSv1.3"] == [13, 14, 20]
    assert found["TLSv1.2"] == [13, 14, 20]
    assert found["TLSv1.0"] == [20] or found.get("TLSv1") == [20]
    assert found["TLS"] == [16, 17]
    # An empty pinner names no hash.
    assert 12 not in [line for lines in found.values() for line in lines]
    assert "pkg:maven/com.squareup.okhttp3/okhttp" in _libraries(bom)


def test_okhttp_pins_through_an_implicit_receiver(tmp_path: Path) -> None:
    code = """\
import okhttp3.CertificatePinner

fun pinner(pins: List<String>) = CertificatePinner.Builder().apply {
    pins.forEach { hash ->
        add("example.com", "sha256/$hash")
    }
}.build()
"""
    found = _by_name(_scan(tmp_path, "Pins.kt", code))
    # The pin, and the builder the block adds it to (the call reaches the receiver).
    assert found["SHA-256"] == [3, 5]


def test_okio_hashes_and_hmacs(tmp_path: Path) -> None:
    bom = _scan(tmp_path, "Hashes.kt", OKIO_KOTLIN)
    found = _by_name(bom)
    assert found == {
        "SHA-256": [7],
        "MD5": [8],
        "HMAC-SHA-256": [10],
        "SHA-512": [11],
        "HMAC-SHA-1": [12],
    }


def test_tink_nimbus_and_bouncy_castle(tmp_path: Path) -> None:
    found = _by_name(_scan(tmp_path, "Libs.kt", LIBRARIES_KOTLIN))
    assert found["AES-256-GCM"] == [15, 16]
    assert found["key:AES-256-GCM-secret-key"] == [15]
    assert found["AES-128-GCM"] == [18]
    assert found["RSA"] == [19]
    assert found["EC-P-256"] == [20]
    assert found["RSA-2048"] == [21]
    assert found["Keccak-256"] == [22]
    assert found["Ed25519"] == [23]
    # AeadConfig.register() registers every AEAD and names none.
    assert 14 not in [line for lines in found.values() for line in lines]


def test_auth0_algorithms_nimbus_families_and_key_specs(tmp_path: Path) -> None:
    found = _by_name(_scan(tmp_path, "Tokens.kt", TOKENS_KOTLIN))
    assert found["RSA-PKCS1-1.5-SHA-256"] == [15, 16]
    assert found["HMAC-SHA-512"] == [17]
    # A family names the algorithm without a hash or a curve; asking whether it contains an
    # algorithm only compares.
    assert found["ECDSA"] == [21]
    assert found["HMAC"] == [22]
    assert found["EdDSA"] == [23]
    assert found["ECDH"] == [24]
    # A key or parameter specification names the algorithm it belongs to; a type test does not.
    assert found["DH"] == [31]
    assert found["EC"] == [34]
    assert found["RSA"] == [20, 32, 33, 33]


NEGATIVES = {
    # A project class named like the platform ones, without the import.
    "Own.kt": """\
package app

object KeyProperties { const val KEY_ALGORITHM_AES = "Blowfish" }
class CertificatePinner { class Builder { fun add(h: String, p: String) = this } }

class Own {
    fun run(data: ByteArray) {
        val p = CertificatePinner.Builder().add("example.com", "sha256/AAAA=")
        val alg = KeyProperties.KEY_ALGORITHM_AES
        val d = data.sha256()
        val s = MasterKey.Builder(this).build()
    }
}
""",
    # A project's own algorithm factory, families and specifications.
    "OwnTokens.kt": """\
package app

import com.example.Algorithm
import com.example.JWSAlgorithm
import com.example.DHParameterSpec

class OwnTokens {
    fun run() {
        val a = Algorithm.RSA256(null)
        val f = JWSAlgorithm.Family.RSA
        val s = DHParameterSpec(null)
        val k = RSAPublicKeySpec(null)
    }
}
""",
    # Okio imported, but the receiver is another library's class.
    "Other.kt": """\
import okio.ByteString
import fr.acinq.bitcoin.crypto.Digest

class Other {
    fun run(x: ByteArray) {
        val d = Digest.sha256()
        val e = Crypto.sha256(x)
    }
}
""",
    # A mocked master key builder in a test.
    "MockTest.kt": """\
import androidx.security.crypto.MasterKey
import io.mockk.mockk

class MockTest {
    private val builder: MasterKey.Builder = mockk()
    fun check() {
        val alias = MasterKey.DEFAULT_MASTER_KEY_ALIAS
    }
}
""",
}


# A constructor the library also has, by the way the file names the class; `{new}` is empty in
# Kotlin and `new ` in Java. Kotlin adds the import alias.
FOREIGN_CONSTRUCTORS = {
    "own-package": ("package app;", "SecureRandom", "AESEngine"),
    "other-import": (
        "import com.example.SecureRandom;\nimport com.example.AESEngine;",
        "SecureRandom",
        "AESEngine",
    ),
    "other-wildcard": ("import com.example.*;", "SecureRandom", "AESEngine"),
}
LIBRARY_CONSTRUCTORS = {
    "import": (
        "import java.security.SecureRandom;\nimport org.bouncycastle.crypto.engines.AESEngine;",
        "SecureRandom",
        "AESEngine",
    ),
    "wildcard": (
        "import java.security.*;\nimport org.bouncycastle.crypto.engines.*;",
        "SecureRandom",
        "AESEngine",
    ),
    "full-name": (
        "import org.bouncycastle.crypto.engines.AESEngine;",
        "java.security.SecureRandom",
        "AESEngine",
    ),
}
KOTLIN_FOREIGN_ALIAS = (
    "import com.example.Foo as SecureRandom\nimport com.example.Bar as AESEngine",
    "SecureRandom",
    "AESEngine",
)
KOTLIN_LIBRARY_ALIAS = (
    """\
import java.security.SecureRandom as Rng
import org.bouncycastle.crypto.engines.AESEngine as Block""",
    "Rng",
    "Block",
)


def _constructors(case: tuple[str, str, str], language: str) -> str:
    header, random, engine = case
    if language == "java":
        return f"{header}\nclass Use {{ Object r = new {random}(); Object e = new {engine}(); }}\n"
    return f"{header.replace(';', '')}\nclass Use {{ val r = {random}(); val e = {engine}() }}\n"


@pytest.mark.parametrize(
    "case,language",
    [(case, language) for case in FOREIGN_CONSTRUCTORS.values() for language in ("java", "kt")]
    + [(KOTLIN_FOREIGN_ALIAS, "kt")],
)
def test_a_constructor_of_another_class_with_a_library_name_reports_nothing(
    tmp_path: Path, case: tuple[str, str, str], language: str
) -> None:
    assert _by_name(_scan(tmp_path, f"Use.{language}", _constructors(case, language))) == {}


@pytest.mark.parametrize(
    "case,language",
    [(case, language) for case in LIBRARY_CONSTRUCTORS.values() for language in ("java", "kt")]
    + [(KOTLIN_LIBRARY_ALIAS, "kt")],
)
def test_a_library_constructor_is_reported_however_it_is_named(
    tmp_path: Path, case: tuple[str, str, str], language: str
) -> None:
    found = _by_name(_scan(tmp_path, f"Use.{language}", _constructors(case, language)))
    line = case[0].count("\n") + 2
    assert found == {"SecureRandom": [line], "AES": [line]}


@pytest.mark.parametrize("name", sorted(NEGATIVES))
def test_same_named_classes_and_mocks_report_nothing(tmp_path: Path, name: str) -> None:
    bom = _scan(tmp_path, name, NEGATIVES[name])
    assert _by_name(bom) == {}


@pytest.mark.parametrize(
    "test",
    [
        "alg in JWSAlgorithm.Family.EC",
        "alg !in JWSAlgorithm.Family.EC",
        "when (alg) { in JWSAlgorithm.Family.EC -> true; else -> false }",
        "JWSAlgorithm.Family.EC?.contains(alg)",
    ],
)
def test_kotlin_membership_of_a_nimbus_family_is_not_a_use(tmp_path: Path, test: str) -> None:
    source = f"import com.nimbusds.jose.JWSAlgorithm\nfun check(alg: JWSAlgorithm) = {test}\n"
    assert _by_name(_scan(tmp_path, "Check.kt", source)) == {}


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("A.java", "import com.ex.BCryptPasswordEncoder;\nclass A { Object o = new BCryptPasswordEncoder(); }"),
        ("A.kt", "import com.ex.SCryptPasswordEncoder\nval o = SCryptPasswordEncoder()\n"),
        ("A.java", 'package app;\nclass A { Object o = new SecretKeySpec(k, "AES"); }'),
        ("A.kt", "import java.security.*\nclass SecureRandom\nval r = SecureRandom()\n"),
        ("A.java", "import org.bouncycastle.crypto.engines.*;\nclass A { Object o = new AESEngine(); static class AESEngine {} }"),
        ("A.java", "import java.security.spec.*;\nclass A { Object o = new RSAPublicKeySpec(n, e); static class RSAPublicKeySpec {} }"),
    ],
)  # fmt: skip
def test_a_project_class_with_a_library_name_is_not_the_library(
    tmp_path: Path, name: str, source: str
) -> None:
    assert _by_name(_scan(tmp_path, name, source)) == {}


def test_a_class_declared_in_the_library_itself_is_the_library(tmp_path: Path) -> None:
    source = (
        "package org.springframework.security.crypto.scrypt;\n"
        "class SCryptPasswordEncoder {\n"
        "    static Object create() { return new SCryptPasswordEncoder(); }\n"
        "}\n"
    )
    assert _by_name(_scan(tmp_path, "SCryptPasswordEncoder.java", source)) == {"scrypt": [3]}


def test_spongy_castle_is_bouncy_castle(tmp_path: Path) -> None:
    source = (
        "import org.spongycastle.crypto.engines.AESEngine;\nclass A { Object o = new AESEngine(); }"
    )
    assert _by_name(_scan(tmp_path, "A.java", source))["AES"] == [2]
