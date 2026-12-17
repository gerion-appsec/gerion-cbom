# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""kotpass, the KeePass (KDBX) library.

kotpass ports Bouncy Castle engines under `app.keemobile.kotpass.cryptography.engines`. The
ported `ChaCha7539Engine`, `Salsa20Engine`, `TwofishEngine` and `Blake2bDigest` read as the
Bouncy Castle class of the same name; `Argon2Engine` and the public
`KdfParameters.Argon2(variant = …)` report the Argon2 variant, with memory (KiB), iterations and
parallelism when all three are integers, and nothing when the variant does not resolve.
Same-named classes of other packages, the `uuid` of a cipher and `CrsAlgorithm` entries name
an algorithm without using it, so they report nothing.
"""

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

SCHEMAS = [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
KOTPASS = "pkg:maven/app.keemobile/kotpass"

# A vendored kotpass module, as Monica has it: the ports call each other in their package.
ENGINES = """\
package app.keemobile.kotpass.cryptography.engines

internal class Argon2Engine(
    private val variant: Variant = Variant.Argon2d,
    private val memory: Int,
) {
    enum class Variant(val id: Int) { Argon2d(0x00), Argon2i(0x01), Argon2id(0x02) }
    fun hash(outLen: Int) = Blake2bDigest(outLen * 8)
}
internal open class Salsa20Engine(protected val rounds: Int = 20)
internal class ChaCha7539Engine : Salsa20Engine()
internal class ChaChaEngine(rounds: Int = 20) : Salsa20Engine(rounds)
"""

USE_KOTLIN = """\
package app.use

import app.keemobile.kotpass.cryptography.engines.Argon2Engine
import app.keemobile.kotpass.cryptography.engines.ChaCha7539Engine
import app.keemobile.kotpass.cryptography.engines.ChaChaEngine
import app.keemobile.kotpass.cryptography.engines.Salsa20Engine
import app.keemobile.kotpass.cryptography.engines.TwofishEngine
import app.keemobile.kotpass.database.header.KdfParameters

class Use {
    fun a() = ChaCha7539Engine().apply { init(key, iv) }.processBytes(data)
    fun b() = Salsa20Engine()
    fun c() = TwofishEngine()
    fun d() = ChaChaEngine()
    fun e() = Argon2Engine(variant = Argon2Engine.Variant.Argon2id, iterations = 2, parallelism = 1, memory = 1024)
    fun f() = Argon2Engine(salt = salt, memory = 1024)
    fun g(v: Argon2Engine.Variant) = Argon2Engine(variant = v, memory = 1024)
    fun h() = KdfParameters.Argon2(
        variant = KdfParameters.Argon2.Variant.Argon2d, salt = seed, parallelism = 2U,
        memory = 32uL * 1024uL * 1024uL, iterations = 8U, version = 0x13U,
        secretKey = null, associatedData = null)
    fun i() = KdfParameters.Argon2(KdfParameters.Argon2.Variant.Argon2id, seed, 4U, 65536UL * 1024UL, 3UL, 0x13U, null, null)
    fun j(m: ULong) = KdfParameters.Argon2(variant = KdfParameters.Argon2.Variant.Argon2id, salt = seed, parallelism = 2U, memory = m, iterations = 2U, version = 0x13U, secretKey = null, associatedData = null)
    fun k(v: KdfParameters.Argon2.Variant) = KdfParameters.Argon2(v, seed, 2U, 1024UL, 2UL, 0x13U, null, null)
    fun l(x: Boolean) = KdfParameters.Argon2(variant = if (x) KdfParameters.Argon2.Variant.Argon2id else KdfParameters.Argon2.Variant.Argon2d, salt = seed, parallelism = 2U, memory = 1024UL, iterations = 2UL, version = 0x13U, secretKey = null, associatedData = null)
    fun m() = KdfParameters.Aes(rounds = 100U, seed = seed)
}
"""

# By line of `Use.kt`. 11-13: the ported ciphers; 14: kotpass's `ChaChaEngine` is not one of
# the ports; 15: the engine's variant and parameters; 16: the declared default variant;
# 17: a parameter is not resolved; 18: memory in bytes becomes KiB; 22: positional and
# unsigned literals; 23: a variable memory leaves the bare variant; 24-25: a parameter or a
# branch is no variant; 26: the AES-KDF parameters are not reported.
EXPECTED = {
    11: {"CHACHA20"},
    12: {"Salsa20"},
    13: {"TWOFISH"},
    15: {"Argon2id-1024-2-1"},
    16: {"Argon2d"},
    18: {"Argon2d-32768-8-2"},
    22: {"Argon2id-65536-3-4"},
    23: {"Argon2id"},
}

# Same-named classes of other packages, and kotpass mentions that use nothing.
OTHERS_KOTLIN = {
    "com/other/TwofishEngine.kt": "package com.other\n\nclass TwofishEngine\nclass Blake2bDigest(val bits: Int)\n",
    "com/other/KdfParameters.kt": (
        "package com.other\n\nsealed class KdfParameters {\n"
        "    data class Argon2(val variant: Variant, val memory: Long) : KdfParameters() {\n"
        "        enum class Variant { Argon2d, Argon2id }\n    }\n}\n"
    ),
    "com/other/Use.kt": """\
package com.other

import app.keemobile.kotpass.constants.CrsAlgorithm
import app.keemobile.kotpass.cryptography.format.BaseCiphers

class Other {
    fun a() = TwofishEngine()
    fun b() = Blake2bDigest(512)
    fun c() = KdfParameters.Argon2(KdfParameters.Argon2.Variant.Argon2d, 1024L)
    fun d() = BaseCiphers.ChaCha20.uuid
    fun e() = CrsAlgorithm.ChaCha20
    fun f(id: CrsAlgorithm) = when (id) { CrsAlgorithm.Salsa20 -> 1; CrsAlgorithm.ChaCha20 -> 2; else -> 0 }
}
""",
}

# `KdfParameters.Argon2` from Java, line for line with `Use.kt` 18-25 (the rule is in the
# shared JVM layer; Java has no named arguments, so every argument is positional). Java
# `long` literals (`8L`, `32L * 1024L * 1024L`) are integers, matching Kotlin.
USE_JAVA = """\
package app.use;

import app.keemobile.kotpass.database.header.KdfParameters;

class Use {
    Object a(byte[] seed) {
        return null;
    }
    Object b() {
        return null;
    }
    Object c() { return null; }
    Object d() { return null; }
    Object e() { return null; }
    Object f() { return null; }
    Object g() { return null; }
    Object z() { return null; }
    Object h(Object seed) { return new KdfParameters.Argon2(
        KdfParameters.Argon2.Variant.Argon2d, seed, 2,
        32L * 1024L * 1024L, 8L, 0x13,
        null, null); }
    Object i(Object seed) { return new KdfParameters.Argon2(KdfParameters.Argon2.Variant.Argon2id, seed, 4, 65536L * 1024L, 3L, 0x13, null, null); }
    Object j(Object seed, long m) { return new KdfParameters.Argon2(KdfParameters.Argon2.Variant.Argon2id, seed, 2, m, 2L, 0x13, null, null); }
    Object k(Object seed, KdfParameters.Argon2.Variant v) { return new KdfParameters.Argon2(v, seed, 2, 1024L, 2L, 0x13, null, null); }
    Object l(Object seed, boolean x) { return new KdfParameters.Argon2(x ? KdfParameters.Argon2.Variant.Argon2id : KdfParameters.Argon2.Variant.Argon2d, seed, 2, 1024L, 2L, 0x13, null, null); }
}
"""

EXPECTED_JAVA = {k: v for k, v in EXPECTED.items() if k >= 18}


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


def _provided_by(bom: dict, purl: str) -> set[str]:
    """The names of the assets the library `purl` provides."""
    names = {c["bom-ref"]: c["name"] for c in bom["components"]}
    refs = next(
        (d.get("provides", []) for d in bom.get("dependencies", []) if d["ref"].startswith(purl)),
        [],
    )
    return {names[r] for r in refs}


def test_kotpass_engines_and_argon2_parameters(tmp_path: Path) -> None:
    bom = _scan(tmp_path, {"app/use/Use.kt": USE_KOTLIN})
    assert _asset_lines(bom, "Use.kt") == EXPECTED


def test_vendored_kotpass_ports_in_their_own_package(tmp_path: Path) -> None:
    """Monica's shape: inside kotpass, `Blake2bDigest` is called without an import, and a
    port's superclass (`: Salsa20Engine()`) is a declaration, not a use. The project declares
    kotpass's packages, so its imports are not a library and no component provides the
    assets."""
    bom = _scan(
        tmp_path,
        {"kotpass/engines/Engines.kt": ENGINES, "app/use/Use.kt": USE_KOTLIN},
    )
    assert _asset_lines(bom, "Engines.kt") == {8: {"BLAKE2B"}}
    assert _asset_lines(bom, "Use.kt") == EXPECTED
    libraries = {c["name"] for c in bom["components"] if c["type"] == "library"}
    # The engines are declared by the project; `KdfParameters` is not, so it stays a library.
    assert "kotpass" in libraries
    occurrences = next(c for c in bom["components"] if c["name"] == "kotpass")["evidence"][
        "occurrences"
    ]
    assert [o["line"] for o in occurrences] == [8]


def test_kotpass_as_a_dependency_provides_its_assets(tmp_path: Path) -> None:
    bom = _scan(tmp_path, {"app/use/Use.kt": USE_KOTLIN})
    library = next(c for c in bom["components"] if c["name"] == "kotpass")
    assert library["purl"] == KOTPASS
    provided = _provided_by(bom, KOTPASS)
    assert provided == set().union(*EXPECTED.values())


def test_same_named_classes_and_mentions_report_nothing(tmp_path: Path) -> None:
    bom = _scan(tmp_path, OTHERS_KOTLIN)
    assert _asset_lines(bom, "Use.kt") == {}
    assert _asset_lines(bom, "TwofishEngine.kt") == {}
    assert _asset_lines(bom, "KdfParameters.kt") == {}


@pytest.mark.parametrize(("version", "_schema"), SCHEMAS)
def test_kdf_parameters_argon2_reads_the_same_in_java(
    tmp_path: Path, version: str, _schema: SchemaVersion
) -> None:
    kotlin = _scan(tmp_path / "kt", {"app/use/Use.kt": USE_KOTLIN}, version)
    java = _scan(tmp_path / "java", {"app/use/Use.java": USE_JAVA}, version)
    kotlin_lines = {k: v for k, v in _asset_lines(kotlin, "Use.kt").items() if k >= 18}
    assert kotlin_lines == EXPECTED_JAVA
    assert _asset_lines(java, "Use.java") == EXPECTED_JAVA
