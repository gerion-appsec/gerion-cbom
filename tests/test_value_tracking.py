# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Java value tracking across methods and non-cryptographic random at security uses."""

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from gerion_cbom.policy import evaluate_bom


def _scan(tmp_path: Path, files: dict[str, str], version: str = "1.6") -> dict:
    for name, code in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(code)
    raw = gerion_cbom.scan_directory(str(tmp_path), spec_version=version)
    schema = SchemaVersion.V1_6 if version == "1.6" else SchemaVersion.V1_7
    assert JsonStrictValidator(schema).validate_str(raw) is None
    return json.loads(raw)


def _occurrences(bom: dict) -> dict[tuple[str, int], dict[str, dict]]:
    """(file, line) -> {component name: occurrence} for every crypto asset."""
    out: dict[tuple[str, int], dict[str, dict]] = {}
    for c in bom["components"]:
        if c["type"] != "cryptographic-asset":
            continue
        for o in c["evidence"]["occurrences"]:
            out.setdefault((o["location"], o["line"]), {})[c["name"]] = o
    return out


def _names(bom: dict) -> set[str]:
    return {c["name"] for c in bom["components"] if c["type"] == "cryptographic-asset"}


CRYPTO = """\
import javax.crypto.Cipher;

class Crypto {
    private final String alg;
    Crypto() { this.alg = "AES/CBC/PKCS5Padding"; }
    Cipher c() throws Exception { return Cipher.getInstance(alg); }
    static Cipher make(String t) throws Exception { return Cipher.getInstance(t); }
    static Cipher caller() throws Exception { return make("DES"); }
}
"""


@pytest.mark.parametrize("version", ["1.6", "1.7"])
def test_record_example_field_and_parameter(tmp_path: Path, version: str) -> None:
    occ = _occurrences(_scan(tmp_path, {"Crypto.java": CRYPTO}, version))
    assert set(occ[("Crypto.java", 6)]) == {"AES-CBC-PKCS5"}
    assert set(occ[("Crypto.java", 7)]) == {"DES"}
    des = occ[("Crypto.java", 7)]["DES"]
    assert des["additionalContext"] == "called from Crypto.java:8"
    assert des["symbol"] == "Cipher.getInstance"
    # The supplying call site gets an occurrence naming the sink it reaches.
    assert set(occ[("Crypto.java", 8)]) == {"DES"}
    assert occ[("Crypto.java", 8)]["DES"]["additionalContext"] == "reaches Crypto.java:7"


def test_parameter_merges_with_literal_use_and_keeps_proximity(tmp_path: Path) -> None:
    bom = _scan(
        tmp_path,
        {
            "a/Sink.java": (
                "package a;\n"
                "import java.security.MessageDigest;\n"
                "class Sink {\n"
                "  static MessageDigest md(String name) throws Exception {\n"
                "    return MessageDigest.getInstance(name);\n"  # 5
                "  }\n"
                "}\n"
            ),
            "a/Caller.java": (
                "package a;\n"
                "import java.security.MessageDigest;\n"
                "class Caller {\n"
                "  void run() throws Exception {\n"
                '    Sink.md("SHA-256");\n'  # 5
                '    MessageDigest.getInstance("SHA-256");\n'  # 6
                "  }\n"
                "}\n"
            ),
        },
    )
    [sha] = [c for c in bom["components"] if c["name"] == "SHA-256"]
    lines = {(o["location"], o["line"]): o for o in sha["evidence"]["occurrences"]}
    # The static wrapper rule already reports the caller line (5), which gets no second
    # occurrence; the sink line is new.
    assert set(lines) == {("a/Sink.java", 5), ("a/Caller.java", 5), ("a/Caller.java", 6)}
    assert len(sha["evidence"]["occurrences"]) == 3
    assert lines[("a/Sink.java", 5)]["additionalContext"] == "called from a/Caller.java:5"
    assert "unresolved-hash" not in _names(bom)


def test_parameter_operations_follow_the_resolved_algorithm(tmp_path: Path) -> None:
    occ = _occurrences(
        _scan(
            tmp_path,
            {
                "Enc.java": (
                    "import javax.crypto.Cipher;\n"
                    "import java.security.Key;\n"
                    "class Enc {\n"
                    "  private byte[] enc(String t, Key k, byte[] d) throws Exception {\n"
                    "    Cipher c = Cipher.getInstance(t);\n"  # 5
                    "    c.init(Cipher.ENCRYPT_MODE, k);\n"  # 6
                    "    return c.doFinal(d);\n"
                    "  }\n"
                    '  byte[] run(Key k) throws Exception { return enc("AES/GCM/NoPadding", k, null); }\n'
                    "}\n"
                )
            },
        )
    )
    assert set(occ[("Enc.java", 5)]) == {"AES-GCM"}
    assert set(occ[("Enc.java", 6)]) == {"AES-GCM"}
    assert not any(n.startswith("unresolved-") for o in occ.values() for n in o)


FIELDS = """\
import java.security.MessageDigest;

class Fields {
    private String declared = "SHA-256";
    private final String twoCtors;
    private final String differs;
    private String reassigned = "MD5";
    Fields() { twoCtors = "SHA-384"; differs = "SHA-1"; }
    Fields(int x) { this.twoCtors = "SHA-384"; this.differs = "SHA-512"; }
    Fields(String s) { this(); }
    void set() { reassigned = "SHA-1"; }
    void use() throws Exception {
        MessageDigest.getInstance(declared);
        MessageDigest.getInstance(twoCtors);
        MessageDigest.getInstance(this.differs);
        MessageDigest.getInstance(reassigned);
    }
}
"""


def test_single_assignment_fields(tmp_path: Path) -> None:
    occ = _occurrences(_scan(tmp_path, {"Fields.java": FIELDS}))
    assert set(occ[("Fields.java", 13)]) == {"SHA-256"}
    assert set(occ[("Fields.java", 14)]) == {"SHA-384"}
    assert set(occ[("Fields.java", 15)]) == {"unresolved-hash"}
    assert set(occ[("Fields.java", 16)]) == {"unresolved-hash"}


RETURNS = """\
import java.security.MessageDigest;
import java.util.Properties;

class Returns {
    static final String MAC = "HmacSHA256";
    private String digest() { return "SHA-512"; }
    String either(boolean f) { if (f) { return "SHA-256"; } return Algs.DIGEST; }
    private String configured(Properties p) { return p.getProperty("digest"); }
    void use(Properties p) throws Exception {
        MessageDigest.getInstance(digest());
        String local = either(true);
        MessageDigest.getInstance(local);
        MessageDigest.getInstance(configured(p));
    }
}
"""

ALGS = """\
class Algs {
    static final String DIGEST = "SHA3-256";
}
"""


def test_constant_returning_methods(tmp_path: Path) -> None:
    occ = _occurrences(_scan(tmp_path, {"Returns.java": RETURNS, "Algs.java": ALGS}))
    assert set(occ[("Returns.java", 10)]) == {"SHA-512"}
    assert set(occ[("Returns.java", 12)]) == {"SHA-256", "SHA3-256"}
    assert set(occ[("Returns.java", 13)]) == {"unresolved-hash"}


def _chain(depth: int) -> str:
    """A sink reached through `depth` call edges from the method passing the literal."""
    lines = [
        "import java.security.MessageDigest;",
        "class Chain {",
        "  private MessageDigest m0(String a) throws Exception {",
        "    return MessageDigest.getInstance(a);",  # 4
        "  }",
    ]
    for i in range(1, depth):
        lines.append(
            f"  private MessageDigest m{i}(String a) throws Exception {{ return m{i - 1}(a); }}"
        )
    lines.append(f'  MessageDigest top() throws Exception {{ return m{depth - 1}("SHA-224"); }}')
    lines.append("}")
    return "\n".join(lines) + "\n"


def test_call_depth_cap(tmp_path: Path) -> None:
    three = _occurrences(_scan(tmp_path / "three", {"Chain.java": _chain(3)}))
    assert set(three[("Chain.java", 4)]) == {"SHA-224"}
    four = _occurrences(_scan(tmp_path / "four", {"Chain.java": _chain(4)}))
    assert set(four[("Chain.java", 4)]) == {"unresolved-hash"}


def test_mixed_callers_keep_the_unresolved_asset(tmp_path: Path) -> None:
    occ = _occurrences(
        _scan(
            tmp_path,
            {
                "Mixed.java": (
                    "import javax.crypto.Cipher;\n"
                    "import java.util.Properties;\n"
                    "class Mixed {\n"
                    "  private Cipher make(String t) throws Exception {\n"
                    "    return Cipher.getInstance(t);\n"  # 5
                    "  }\n"
                    '  void a() throws Exception { make("AES"); }\n'
                    '  void b(Properties p) throws Exception { make(p.getProperty("c")); }\n'
                    "}\n"
                )
            },
        )
    )
    # Not every caller resolves: the sink keeps only the unresolved asset, and the
    # resolvable value is reported where it is supplied.
    assert set(occ[("Mixed.java", 5)]) == {"unresolved-cipher"}
    assert set(occ[("Mixed.java", 7)]) == {"AES"}
    assert occ[("Mixed.java", 7)]["AES"]["additionalContext"] == "reaches Mixed.java:5"


def test_public_methods_and_value_cap(tmp_path: Path) -> None:
    digests = ["MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512"]
    calls = "\n".join(f'    eight("{d}"); nine("{d}");' for d in digests)
    code = (
        "import java.security.MessageDigest;\n"
        "public class Lib {\n"
        "  public MessageDigest api(String a) throws Exception {\n"
        "    return MessageDigest.getInstance(a);\n"  # 4
        "  }\n"
        "  MessageDigest eight(String a) throws Exception {\n"
        "    return MessageDigest.getInstance(a);\n"  # 7
        "  }\n"
        "  MessageDigest nine(String a) throws Exception {\n"
        "    return MessageDigest.getInstance(a);\n"  # 10
        "  }\n"
        "  void run() throws Exception {\n"
        f"{calls}\n"
        '    nine("SHA-512/256");\n'
        '    api("SHA-256");\n'
        "  }\n"
        "}\n"
    )
    occ = _occurrences(_scan(tmp_path, {"Lib.java": code}))
    # A public method can be called from outside the project: the sink stays unresolved
    # and its project callers report the value at the call.
    assert set(occ[("Lib.java", 4)]) == {"unresolved-hash"}
    assert occ[("Lib.java", 22)]["SHA-256"]["additionalContext"] == "reaches Lib.java:4"
    assert len(occ[("Lib.java", 7)]) == 8
    assert "unresolved-hash" not in occ[("Lib.java", 7)]
    # Nine distinct values collapse to the unresolved asset.
    assert set(occ[("Lib.java", 10)]) == {"unresolved-hash"}


def test_public_method_value_stays_in_the_test_file(tmp_path: Path) -> None:
    occ = _occurrences(
        _scan(
            tmp_path,
            {
                "src/main/java/a/Hasher.java": (
                    "package a;\n"
                    "import java.security.MessageDigest;\n"
                    "public class Hasher {\n"
                    "  public MessageDigest digest(String alg) throws Exception {\n"
                    "    return MessageDigest.getInstance(alg);\n"  # 5
                    "  }\n"
                    "}\n"
                ),
                "src/test/java/a/HasherTest.java": (
                    "package a;\n"
                    "class HasherTest {\n"
                    "  void t() throws Exception {\n"
                    "    Hasher h = new Hasher();\n"
                    '    h.digest("MD5");\n'  # 5
                    "  }\n"
                    "}\n"
                ),
            },
        )
    )
    assert set(occ[("src/main/java/a/Hasher.java", 5)]) == {"unresolved-hash"}
    md5 = occ[("src/test/java/a/HasherTest.java", 5)]["MD5"]
    assert md5["additionalContext"] == "reaches src/main/java/a/Hasher.java:5"
    assert md5["symbol"] == "MessageDigest.getInstance"


def test_every_supplying_call_site_gets_an_occurrence(tmp_path: Path) -> None:
    occ = _occurrences(
        _scan(
            tmp_path,
            {
                "Sites.java": (
                    "import java.security.MessageDigest;\n"
                    "class Sites {\n"
                    "  private MessageDigest md(String a) throws Exception {\n"
                    "    return MessageDigest.getInstance(a);\n"  # 4
                    "  }\n"
                    '  void a() throws Exception { md("SHA-256"); }\n'  # 6
                    '  void b() throws Exception { md("SHA-256"); }\n'  # 7
                    '  void c() throws Exception { md("SHA-512"); }\n'  # 8
                    "}\n"
                )
            },
        )
    )
    assert set(occ[("Sites.java", 4)]) == {"SHA-256", "SHA-512"}
    assert occ[("Sites.java", 4)]["SHA-256"]["additionalContext"] == (
        "called from Sites.java:6 and 1 more"
    )
    for line, name in [(6, "SHA-256"), (7, "SHA-256"), (8, "SHA-512")]:
        assert set(occ[("Sites.java", line)]) == {name}
        assert occ[("Sites.java", line)][name]["additionalContext"] == "reaches Sites.java:4"


def test_resolved_values_must_fit_the_factory(tmp_path: Path) -> None:
    occ = _occurrences(
        _scan(
            tmp_path,
            {
                "Fit.java": (
                    "import java.security.MessageDigest;\n"
                    "class Fit {\n"
                    "  private MessageDigest md(String a) throws Exception {\n"
                    "    return MessageDigest.getInstance(a);\n"  # 4
                    "  }\n"
                    '  void run() throws Exception { md("AES"); md("SHA-1"); }\n'  # 6
                    "}\n"
                )
            },
        )
    )
    # "AES" is no digest: dropped, and the sink keeps its unresolved asset.
    assert set(occ[("Fit.java", 4)]) == {"unresolved-hash"}
    assert set(occ[("Fit.java", 6)]) == {"SHA-1"}


CONSTRUCTORS = """\
import javax.crypto.Cipher;
import java.security.MessageDigest;

class Base {
    private final String alg;
    Base(String alg) { this.alg = alg; }
    Cipher cipher() throws Exception { return Cipher.getInstance(alg); }
}

class Child extends Base {
    Child() { super("AES/GCM/NoPadding"); }
}

class Pair {
    private final String digest;
    Pair(String d) { this.digest = d; }
    Pair() { this("SHA-256"); }
    MessageDigest md() throws Exception { return MessageDigest.getInstance(digest); }
}

public class Open {
    private final String digest;
    public Open(String d) { this.digest = d; }
    MessageDigest md() throws Exception { return MessageDigest.getInstance(digest); }
}

class Users {
    void run() throws Exception {
        new Pair("SHA-512");
        new Open("SHA-384");
    }
}
"""


def test_constructor_parameters_in_final_fields(tmp_path: Path) -> None:
    occ = _occurrences(_scan(tmp_path, {"Ctor.java": CONSTRUCTORS}))
    # super(...) supplies the field of the base class.
    assert set(occ[("Ctor.java", 7)]) == {"AES-GCM"}
    assert occ[("Ctor.java", 11)]["AES-GCM"]["additionalContext"] == "reaches Ctor.java:7"
    # this(...) and new Pair(...) each supply a value, labelled at the sink.
    assert set(occ[("Ctor.java", 18)]) == {"SHA-256", "SHA-512"}
    assert set(occ[("Ctor.java", 17)]) == {"SHA-256"}
    assert set(occ[("Ctor.java", 29)]) == {"SHA-512"}
    # A public constructor may be called from outside: the unresolved asset stays.
    assert set(occ[("Ctor.java", 24)]) == {"SHA-384", "unresolved-hash"}
    assert set(occ[("Ctor.java", 30)]) == {"SHA-384"}


MULTI_CONSTRUCTORS = """\
package m;
import java.security.MessageDigest;

class Two {
    private final String alg;
    Two(String a) { this.alg = a; }
    Two(int n, String b) { this.alg = b; }
    Two() { this("SHA-384"); }
    MessageDigest md() throws Exception { return MessageDigest.getInstance(alg); }
}

class PartialPublic {
    private final String alg;
    PartialPublic(String a) { this.alg = a; }
    public PartialPublic(int n, String b) { this.alg = b; }
    MessageDigest md() throws Exception { return MessageDigest.getInstance(alg); }
}

class NonFinal {
    private String alg;
    NonFinal(String a) { this.alg = a; }
    NonFinal(int n, String b) { this.alg = b; }
    MessageDigest md() throws Exception { return MessageDigest.getInstance(alg); }
}

class MultiUsers {
    void run() throws Exception {
        new Two("SHA-256");
        new Two(1, "SHA-512");
        new Two();
        new PartialPublic("SHA-256");
        new PartialPublic(1, "SHA-512");
        new NonFinal("SHA-256");
        new NonFinal(1, "SHA-512");
    }
}
"""


def test_final_field_assigned_in_multiple_constructors(tmp_path: Path) -> None:
    occ = _occurrences(_scan(tmp_path, {"m/Multi.java": MULTI_CONSTRUCTORS}))
    # A final field assigned constructor parameters across non-delegating constructors
    # resolves every caller and drops the unresolved asset.
    assert set(occ[("m/Multi.java", 9)]) == {"SHA-256", "SHA-384", "SHA-512"}
    assert occ[("m/Multi.java", 8)]["SHA-384"]["additionalContext"] == "reaches m/Multi.java:9"
    assert occ[("m/Multi.java", 28)]["SHA-256"]["additionalContext"] == "reaches m/Multi.java:9"
    assert occ[("m/Multi.java", 29)]["SHA-512"]["additionalContext"] == "reaches m/Multi.java:9"
    # When one non-delegating constructor is public, the unresolved asset stays.
    assert set(occ[("m/Multi.java", 16)]) == {"SHA-256", "SHA-512", "unresolved-hash"}
    assert set(occ[("m/Multi.java", 31)]) == {"SHA-256"}
    assert set(occ[("m/Multi.java", 32)]) == {"SHA-512"}
    # A non-final field assigned different constructor parameters does not resolve.
    assert set(occ[("m/Multi.java", 23)]) == {"unresolved-hash"}


def test_undeclared_constructor_call_is_not_unknown_caller(tmp_path: Path) -> None:
    files = {
        "p/Hasher.java": (
            "package p;\n"
            "import java.security.MessageDigest;\n"
            "import java.util.ArrayList;\n"
            "class Hasher {\n"
            "  private final String alg;\n"
            "  Hasher(String alg) { this.alg = alg; }\n"
            "  MessageDigest md() throws Exception {\n"
            "    new ArrayList<>(1);\n"
            "    return MessageDigest.getInstance(alg);\n"  # 9
            "  }\n"
            "}\n"
            "class PrivHasher {\n"
            "  private final String alg;\n"
            "  private PrivHasher(String alg) { this.alg = alg; }\n"
            "  MessageDigest md() throws Exception {\n"
            "    return MessageDigest.getInstance(alg);\n"  # 16
            "  }\n"
            "  static void make() throws Exception {\n"
            '    new IllegalArgumentException("x");\n'
            '    new PrivHasher("SHA-512").md();\n'  # 20
            "  }\n"
            "}\n"
        ),
        "p/User.java": (
            "package p;\n"
            "import java.util.ArrayList;\n"
            "class User {\n"
            "  void run(int n) throws Exception {\n"
            "    new ArrayList<>(n);\n"
            '    new Hasher("SHA-256").md();\n'  # 6
            "  }\n"
            "}\n"
        ),
    }
    occ = _occurrences(_scan(tmp_path, files))
    # Undeclared 1-arg constructor calls (`new ArrayList<>(n)`, `new IllegalArgumentException(...)`)
    # do not count as unknown callers of package-private or private constructors.
    assert set(occ[("p/Hasher.java", 9)]) == {"SHA-256"}
    assert occ[("p/Hasher.java", 9)]["SHA-256"]["additionalContext"] == "called from p/User.java:6"
    assert set(occ[("p/Hasher.java", 16)]) == {"SHA-512"}
    assert (
        occ[("p/Hasher.java", 16)]["SHA-512"]["additionalContext"] == "called from p/Hasher.java:20"
    )


NESTED_CONSTRUCTORS = """\
package p;
import java.security.MessageDigest;
import java.util.stream.Stream;

class Outer<T> {
    static class Inner<U> {
        private final String alg;
        Inner(String a) { this.alg = a; }
        MessageDigest md() throws Exception { return MessageDigest.getInstance(alg); }
    }
    void run() throws Exception { new Inner<T>("SHA-256").md(); }
}

class User {
    void nested() throws Exception { new Outer.Inner<String>("MD5").md(); }
    void qualified() throws Exception { new p.Outer.Inner<String>("SHA-1").md(); }
}

class Referenced {
    private final String alg;
    Referenced(String a) { this.alg = a; }
    MessageDigest md() throws Exception { return MessageDigest.getInstance(alg); }
    static void run() throws Exception {
        new Referenced("SHA-256").md();
        Stream.of("MD5").map(Referenced::new);
    }
}
"""


def test_nested_class_names_and_constructor_references_are_callers(tmp_path: Path) -> None:
    occ = _occurrences(_scan(tmp_path, {"p/Outer.java": NESTED_CONSTRUCTORS}))
    # `new Outer.Inner(...)` calls the constructor that `new Inner(...)` calls inside `Outer`.
    assert set(occ[("p/Outer.java", 9)]) == {"SHA-256", "MD5", "SHA-1"}
    assert set(occ[("p/Outer.java", 15)]) == {"MD5"}
    assert set(occ[("p/Outer.java", 16)]) == {"SHA-1"}
    # `Referenced::new` may pass any value.
    assert set(occ[("p/Outer.java", 22)]) == {"SHA-256", "unresolved-hash"}


LOCAL_CLASS = """\
package p;

import javax.crypto.Cipher;

class X {
    X(String alg) throws Exception {
        class L {
            final String f = alg;
            void go() throws Exception {
                Cipher.getInstance(f);
            }
        }
        new L().go();
    }

    static void run() throws Exception {
        new X("AES");
    }
}
"""

UNRELATED_CONSTRUCTOR_SINK = """\
package p;

import javax.crypto.Cipher;

class Y {
    private final String a;

    Y(String a) {
        this.a = a;
    }

    void go() throws Exception {
        Cipher.getInstance(a);
    }

    static void r() throws Exception {
        new Y("DES").go();
    }
}
"""


@pytest.mark.parametrize("unrelated", [False, True])
def test_field_initialised_from_a_constructor_parameter(tmp_path: Path, unrelated: bool) -> None:
    # A local class's final field initialised with the enclosing constructor's parameter
    # resolves through that constructor's callers, with or without an unrelated sink that
    # reaches some other constructor parameter.
    files = {"p/X.java": LOCAL_CLASS}
    if unrelated:
        files["p/Y.java"] = UNRELATED_CONSTRUCTOR_SINK
    occ = _occurrences(_scan(tmp_path, files))
    assert set(occ[("p/X.java", 10)]) == {"AES"}
    assert occ[("p/X.java", 17)]["AES"]["additionalContext"] == "reaches p/X.java:10"
    if unrelated:
        assert set(occ[("p/Y.java", 13)]) == {"DES"}


def test_value_tracking_output_is_deterministic(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
    files = {
        "Crypto.java": CRYPTO,
        "Fields.java": FIELDS,
        "Returns.java": RETURNS,
        "Algs.java": ALGS,
        "Ctor.java": CONSTRUCTORS,
    }
    first = json.dumps(_scan(tmp_path, files))
    second = json.dumps(_scan(tmp_path, files))
    assert first == second


RANDOM_JAVA = """\
import java.util.Random;
import java.util.concurrent.ThreadLocalRandom;
import javax.crypto.spec.IvParameterSpec;

class Rng {
    private final Random random = new Random();
    private static final String CHARS = "0123456789abcdef";

    long backoff(long base) {
        long jitter = ThreadLocalRandom.current().nextLong(1000);
        return base + jitter;
    }

    String sessionToken() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 32; i++) {
            sb.append(CHARS.charAt(random.nextInt(CHARS.length())));
        }
        return sb.toString();
    }

    String passwordResetCode() {
        int code = 100000 + new Random().nextInt(900000);
        return String.valueOf(code);
    }

    IvParameterSpec iv() {
        byte[] bytes = new byte[16];
        random.nextBytes(bytes);
        return new IvParameterSpec(bytes);
    }

    private String hex(int n) {
        return Integer.toHexString(random.nextInt(n));
    }

    void issue(User user) {
        String apiToken = hex(4096);
        user.setName(hex(16));
    }
}
"""


def test_java_random_only_at_security_uses(tmp_path: Path) -> None:
    bom = _scan(tmp_path, {"Rng.java": RANDOM_JAVA})
    occ = _occurrences(bom)
    weak = {
        line: (name, o["additionalContext"])
        for (path, line), names in occ.items()
        for name, o in names.items()
        if name in {"java.util.Random", "ThreadLocalRandom"}
    }
    assert weak == {
        17: ("java.util.Random", "predictable generator feeds a session token"),
        23: ("java.util.Random", "predictable generator feeds a password"),
        29: ("java.util.Random", "predictable generator feeds an IV"),
        34: ("java.util.Random", "predictable generator feeds a token"),
    }
    # The jitter draw (line 10) has no security use and is not reported.
    assert ("Rng.java", 10) not in occ
    refs = {c["bom-ref"]: c["name"] for c in bom["components"]}
    verdicts = {refs[v["bom-ref"]]: v for v in evaluate_bom(bom).verdicts}
    random = verdicts["java.util.Random"]
    assert random["result"] == "weak"
    assert random["reason"] == (
        "Predictable generator feeds a password, a session token, a token, an IV"
    )


RANDOM_PYTHON = """\
import random
import string


def retry_delay(attempt):
    jitter = random.random()
    return attempt * 2 + jitter


def new_session_token():
    return "".join(random.choice(string.ascii_letters) for _ in range(32))


def create_user(user):
    user.password_reset_code = random.randint(100000, 999999)


def _digits(n):
    return "".join(random.choice(string.digits) for _ in range(n))


def invite():
    invite_token = _digits(12)
    label = _digits(3)
    return invite_token, label
"""


def test_python_random_only_at_security_uses(tmp_path: Path) -> None:
    occ = _occurrences(_scan(tmp_path, {"rng.py": RANDOM_PYTHON}))
    weak = {
        line: o["additionalContext"]
        for (path, line), names in occ.items()
        for name, o in names.items()
        if name == "random"
    }
    assert weak == {
        11: "predictable generator feeds a session token",
        15: "predictable generator feeds a password",
        19: "predictable generator feeds a token",
    }


STRING_UTILS = """\
import org.apache.commons.lang3.RandomStringUtils;
import java.security.SecureRandom;
import java.util.Random;

class Codes {
    private final Random random = new Random();
    String a() { String token = RandomStringUtils.randomAlphanumeric(32); return token; }
    String b() { String token = RandomStringUtils.secure().nextAlphanumeric(32); return token; }
    String c() { String token = RandomStringUtils.secureStrong().nextNumeric(6); return token; }
    String d() { String token = RandomStringUtils.insecure().nextAlphanumeric(32); return token; }
    String e() { String token = RandomStringUtils.random(8, 0, 0, true, true, null, new SecureRandom()); return token; }
    String f() { String token = RandomStringUtils.random(8, 0, 0, true, true, null, random); return token; }
}
"""

OTHER_STRING_UTILS = """\
class RandomStringUtils { static String randomAlphanumeric(int n) { return ""; } }
class Local {
    String a() { String token = RandomStringUtils.randomAlphanumeric(32); return token; }
}
"""


def _weak_lines(bom: dict) -> dict[tuple[str, int], str]:
    return {
        key: o["additionalContext"]
        for key, names in _occurrences(bom).items()
        for name, o in names.items()
        if name == "java.util.Random"
    }


def test_random_string_utils(tmp_path: Path) -> None:
    files = {"Codes.java": STRING_UTILS, "other/Local.java": OTHER_STRING_UTILS}
    bom = _scan(tmp_path / "unknown", files)
    # secure(), secureStrong(), a SecureRandom argument and a class of the same name
    # outside commons-lang are not reported.
    assert _weak_lines(bom) == {
        ("Codes.java", 7): (
            "predictable generator feeds a token (predictable before commons-lang3 3.16)"
        ),
        ("Codes.java", 10): "predictable generator feeds a token",
        ("Codes.java", 12): "predictable generator feeds a token",
    }
    refs = {c["bom-ref"]: c["name"] for c in bom["components"]}
    verdicts = {refs[v["bom-ref"]]: v for v in evaluate_bom(bom).verdicts}
    # Each use is named once; the qualifier stays only when every use carries it.
    assert verdicts["java.util.Random"]["reason"] == "Predictable generator feeds a token"

    def pom(version: str) -> str:
        return (
            "<project><properties><lang3.version>"
            f"{version}</lang3.version></properties><dependencies><dependency>"
            "<groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId>"
            "<version>${lang3.version}</version></dependency></dependencies></project>"
        )

    old = _weak_lines(_scan(tmp_path / "old", {**files, "pom.xml": pom("3.12.0")}))
    assert old[("Codes.java", 7)] == "predictable generator feeds a token"
    new = _weak_lines(
        _scan(
            tmp_path / "new",
            {**files, "build.gradle": "implementation 'org.apache.commons:commons-lang3:3.17.0'"},
        )
    )
    assert set(new) == {("Codes.java", 10), ("Codes.java", 12)}


SUPPRESSED = """\
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import java.util.Random;

class Suppressed {
    private final Random random = new Random();
    @SuppressFBWarnings("PREDICTABLE_RANDOM")
    String a() { String token = Integer.toString(random.nextInt()); return token; }
    @SuppressWarnings({"unchecked", "java:S2245"})
    String b() { String token = Integer.toString(random.nextInt()); return token; }
    String c() { String token = Integer.toString(random.nextInt()); return token; }
}
"""


def test_suppressed_predictable_random_is_not_reported(tmp_path: Path) -> None:
    assert set(_weak_lines(_scan(tmp_path, {"Suppressed.java": SUPPRESSED}))) == {
        ("Suppressed.java", 10)
    }


def _random_lines(bom: dict, name: str) -> dict[tuple[str, int], str]:
    return {
        key: o["additionalContext"]
        for key, names in _occurrences(bom).items()
        for component, o in names.items()
        if component == name
    }


RANDOM_PYTHON_NOT_USES = """\
import hashlib
import hmac
import random

import oqs


def cache_name():
    return hashlib.md5(str(random.random()).encode()).hexdigest()


def signed(key, msg):
    return hmac.new(key, str(random.random()).encode(), "sha256").hexdigest()


def fetch(client):
    delay = random.uniform(0, 1)
    resp = client.get("/token", timeout=delay)
    token = resp.json()["token"]
    return token


def pick(a, b):
    token = a if random.random() < 0.5 else b
    return token


def rename(user):
    x = random.randint(1, 5)
    x = user.name
    user.set_password(x)


def wrong_ciphertext(kem, ciphertext):
    wrong = bytes(random.getrandbits(8) for _ in range(len(ciphertext)))
    return kem.decap_secret(wrong)


def mine(max_nonce):
    start_nonce = random.randint(0, max_nonce)
    totp_key_id = random.randint(0, 255)
    return start_nonce, totp_key_id
"""


def test_python_random_must_be_the_security_value(tmp_path: Path) -> None:
    """A hashed id, an HMAC message, a value derived from a draw, a condition, a re-assigned
    variable, a call that is not a store, identifiers and bounds are not security uses."""
    bom = _scan(tmp_path, {"rng.py": RANDOM_PYTHON_NOT_USES})
    assert _random_lines(bom, "random") == {}


RANDOM_PYTHON_ROLES = """\
import hashlib
import hmac
import random

from cryptography.hazmat.primitives.ciphers import modes


def mac(msg):
    return hmac.new(random.randbytes(16), msg, "sha256").digest()


def mode():
    return modes.CBC(random.randbytes(16))


def derive(password):
    return hashlib.pbkdf2_hmac("sha256", password, random.randbytes(16), 600000)


def open_session(store):
    session_id = random.getrandbits(64)
    store.add(session_id)


def code(alphabet):
    reset_code = "".join(alphabet[random.randrange(len(alphabet))] for _ in range(8))
    return reset_code
"""


def test_python_random_at_crypto_api_roles(tmp_path: Path) -> None:
    bom = _scan(tmp_path, {"roles.py": RANDOM_PYTHON_ROLES})
    assert _random_lines(bom, "random") == {
        ("roles.py", 9): "predictable generator feeds a key",
        ("roles.py", 13): "predictable generator feeds an IV",
        ("roles.py", 17): "predictable generator feeds a salt",
        ("roles.py", 21): "predictable generator feeds a session token",
        ("roles.py", 26): "predictable generator feeds a token",
    }


RANDOM_JAVA_NOT_USES = """\
import java.util.Random;

class Flows {
    private final Random rand = new Random();

    String derived(Client client) {
        int skew = rand.nextInt(10);
        String proof = client.proof(skew);
        String accessToken = client.send(proof);
        return accessToken;
    }

    String pick(String a, String b) {
        String token = rand.nextBoolean() ? a : b;
        return token;
    }

    void guess(Page page) {
        long guess = (long) (Math.random() * 1000000L);
        page.enterRecoveryCode(String.valueOf(guess));
    }

    byte keyId() {
        final byte totpKeyId = (byte) rand.nextInt();
        return totpKeyId;
    }

    interface Client { String proof(int s); String send(String p); }
    interface Page { void enterRecoveryCode(String c); }
}
"""


def test_java_random_must_be_the_security_value(tmp_path: Path) -> None:
    """A value derived from a draw, a ternary condition, a code entered rather than stored
    and a key identifier are not security uses."""
    bom = _scan(tmp_path, {"Flows.java": RANDOM_JAVA_NOT_USES})
    assert {
        key for name in ("java.util.Random", "Math.random") for key in _random_lines(bom, name)
    } == set()


TEST_SOURCE_JAVA = """\
import java.util.Random;

class TokenTest {
    String token() { String token = Integer.toString(new Random().nextInt()); return token; }
}
"""

TEST_SOURCE_PYTHON = """\
import random
import string


def make_token():
    token = "".join(random.choices(string.ascii_letters, k=32))
    return token
"""


def test_predictable_random_is_not_reported_in_test_sources(tmp_path: Path) -> None:
    files = {
        "src/test/java/p/TokenTest.java": TEST_SOURCE_JAVA,
        "tests/test_x.py": TEST_SOURCE_PYTHON,
        "pkg/tokens.py": TEST_SOURCE_PYTHON,
    }
    bom = _scan(tmp_path, files)
    assert _random_lines(bom, "java.util.Random") == {}
    assert _random_lines(bom, "random") == {
        ("pkg/tokens.py", 6): "predictable generator feeds a token"
    }


# ---------------------------------------------------------------------------
# Callers and values that must not be missed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("terms", [60000])
def test_deep_expressions_after_a_draw_do_not_crash(tmp_path: Path, terms: int) -> None:
    """The taint scans collect a draw's later uses without recursion and bound their walks:
    a long generated expression after the draw must not overflow the stack."""
    chain = " + 1" * terms
    files = {
        "gen.py": f"import random\nx = random.random()\nz = 2\ny = z{chain}\ntoken = x{chain}\n",
        "Gen.java": (
            "import java.util.Random;\n"
            "class Gen {\n"
            "  void f() {\n"
            "    Random r = new Random();\n"
            "    int x = r.nextInt();\n"
            "    int z = 2;\n"
            "    int y;\n"
            f"    y = z{chain};\n"
            f"    y = x{chain};\n"
            "  }\n"
            "}\n"
        ),
    }
    bom = _scan(tmp_path, files)
    # The walk up from a use is bounded too: a use buried that deep is not followed.
    assert _random_lines(bom, "random") == {}
    assert _random_lines(bom, "java.util.Random") == {}


HELPERS_PYTHON = """\
import random


class Dice:
    def make(self):
        return random.randint(0, 9)


def make():
    return "fixed"


def digits():
    return str(random.randint(0, 999999))


def issue():
    token = make()
    reset_token = digits()
    return token, reset_token
"""


def test_python_helpers_are_module_level_functions(tmp_path: Path) -> None:
    """A method that returns a draw is not the module function of the same name."""
    bom = _scan(tmp_path, {"helpers.py": HELPERS_PYTHON})
    assert _random_lines(bom, "random") == {
        ("helpers.py", 14): "predictable generator feeds a token"
    }


COMMENTED_CTOR = """\
import java.security.MessageDigest;
class C {
  private final String alg;
  private C(String a) { this.alg = a; }
  private C() {
    // the default digest
    this("SHA-256");
  }
  MessageDigest d() throws Exception { return MessageDigest.getInstance(alg); }
  static void run() { new C("SHA-512"); new C(); }
}
"""


def test_comment_before_this_call_still_delegates(tmp_path: Path) -> None:
    occ = _occurrences(_scan(tmp_path, {"C.java": COMMENTED_CTOR}))
    assert set(occ[("C.java", 9)]) == {"SHA-256", "SHA-512"}


CONDITIONS_JAVA = """\
import java.util.Random;

class Conditions {
    private final Random rnd = new Random();

    void f(Session s) {
        boolean sessionToken = rnd.nextInt(10) > 5;
        boolean isToken = rnd.nextBoolean();
        s.tokenExpired(rnd.nextInt());
        s.passwordMatches(Integer.toString(rnd.nextInt()));
        String token = Integer.toString(rnd.nextInt());
        s.token(token);
    }

    interface Session {
        void tokenExpired(int t);
        void passwordMatches(String p);
        void token(String t);
    }
}
"""

CONDITIONS_PYTHON = """\
import random


def f(session):
    session_token = random.random() < 0.5
    has_password = random.random()
    session.token_expired(random.random())
    session.password_matches(str(random.random()))
    password = str(random.randint(0, 999999))
    return session_token, has_password, password
"""


def test_conditions_predicates_and_noun_first_calls_are_not_uses(tmp_path: Path) -> None:
    """A comparison result, an is_/has_ predicate and a call such as `tokenExpired(x)` or
    `passwordMatches(x)` are not security values."""
    bom = _scan(tmp_path, {"Conditions.java": CONDITIONS_JAVA, "cond.py": CONDITIONS_PYTHON})
    assert _random_lines(bom, "java.util.Random") == {
        ("Conditions.java", 11): "predictable generator feeds a token"
    }
    assert _random_lines(bom, "random") == {
        ("cond.py", 9): "predictable generator feeds a password"
    }


def test_src_main_is_never_a_test_source(tmp_path: Path) -> None:
    code = (
        "package com.acme.test;\n"
        "import java.util.Random;\n"
        "class TokenTest {\n"
        "  String make() { String token = Long.toString(new Random().nextLong()); return token; }\n"
        "}\n"
    )
    bom = _scan(tmp_path, {"src/main/java/com/acme/test/TokenTest.java": code})
    assert _random_lines(bom, "java.util.Random") == {
        ("src/main/java/com/acme/test/TokenTest.java", 4): "predictable generator feeds a token"
    }


UNKNOWN_CALLERS = """\
import java.security.MessageDigest;
import java.util.function.Function;
class Hashes {
  private MessageDigest viaRef(String a) throws Exception {
    return MessageDigest.getInstance(a);
  }
  private MessageDigest viaOther(String a) throws Exception {
    return MessageDigest.getInstance(a);
  }
  void run(Hashes other) throws Exception {
    viaRef("SHA-256");
    Function<String, Object> f = this::viaRef;
    viaOther("SHA-384");
    other.viaOther(System.getenv("ALG"));
  }
}
"""


def test_unknown_receivers_and_method_references_keep_the_unresolved_asset(
    tmp_path: Path,
) -> None:
    occ = _occurrences(_scan(tmp_path, {"Hashes.java": UNKNOWN_CALLERS}))
    assert set(occ[("Hashes.java", 5)]) == {"unresolved-hash"}
    assert set(occ[("Hashes.java", 11)]) == {"SHA-256"}
    assert set(occ[("Hashes.java", 8)]) == {"unresolved-hash"}
    assert set(occ[("Hashes.java", 13)]) == {"SHA-384"}


def test_package_private_and_protected_callers(tmp_path: Path) -> None:
    files = {
        "p/Lib.java": (
            "package p;\n"
            "import java.security.MessageDigest;\n"
            "public class Lib {\n"
            "  static MessageDigest pkg(String a) throws Exception {\n"
            "    return MessageDigest.getInstance(a);\n"  # 5
            "  }\n"
            "  protected static MessageDigest prot(String a) throws Exception {\n"
            "    return MessageDigest.getInstance(a);\n"  # 8
            "  }\n"
            "}\n"
        ),
        "p/User.java": (
            "package p;\n"
            "class User {\n"
            "  void run() throws Exception {\n"
            '    Lib.pkg("SHA-256");\n'
            '    Lib.prot("SHA-512");\n'
            "  }\n"
            "}\n"
        ),
    }
    occ = _occurrences(_scan(tmp_path, files))
    # A package-private method with every caller in the project resolves at the sink.
    assert set(occ[("p/Lib.java", 5)]) == {"SHA-256"}
    assert occ[("p/Lib.java", 5)]["SHA-256"]["additionalContext"] == "called from p/User.java:4"
    # A protected method may have callers outside the project, as a public one.
    assert set(occ[("p/Lib.java", 8)]) == {"unresolved-hash"}
    assert set(occ[("p/User.java", 5)]) == {"SHA-512"}


def test_commons_lang_2_and_wildcard_imports(tmp_path: Path) -> None:
    files = {
        "Two.java": (
            "import org.apache.commons.lang.RandomStringUtils;\n"
            "class Two {\n"
            "  String a() { String token = RandomStringUtils.randomAlphanumeric(32); return token; }\n"
            "}\n"
        ),
        "Wild.java": (
            "import org.apache.commons.lang3.*;\n"
            "class Wild {\n"
            "  String a() { String token = RandomStringUtils.randomAlphanumeric(32); return token; }\n"
            "}\n"
        ),
    }
    bom = _scan(tmp_path, files)
    assert _random_lines(bom, "java.util.Random") == {
        # commons-lang 2 is always predictable.
        ("Two.java", 3): "predictable generator feeds a token",
        ("Wild.java", 3): (
            "predictable generator feeds a token (predictable before commons-lang3 3.16)"
        ),
    }


GENERATORS_JAVA = """\
import java.util.Random;
import java.util.SplittableRandom;

class Generators {
    String split() {
        SplittableRandom r = new SplittableRandom();
        String token = Long.toString(r.nextLong());
        return token;
    }

    String math() {
        String password = Double.toString(Math.random());
        return password;
    }

    String reassigned(String name) {
        String v = Integer.toString(new Random().nextInt());
        v = name;
        String token = v;
        return token;
    }
}
"""


def test_java_generators_and_reassignment(tmp_path: Path) -> None:
    """SplittableRandom and Math.random feed uses; a variable re-assigned from something
    else before the use is no longer followed."""
    bom = _scan(tmp_path, {"Generators.java": GENERATORS_JAVA})
    weak = {
        key: ctx
        for name in ("SplittableRandom", "Math.random", "java.util.Random")
        for key, ctx in _random_lines(bom, name).items()
    }
    assert weak == {
        ("Generators.java", 7): "predictable generator feeds a token",
        ("Generators.java", 12): "predictable generator feeds a password",
    }


SUPPRESSED_SCOPES = """\
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import java.util.Random;

@SuppressWarnings("java:S2245")
class Whole {
    String a() { String token = Integer.toString(new Random().nextInt()); return token; }
}

class Field {
    @SuppressFBWarnings("PREDICTABLE_RANDOM")
    private final String token = Integer.toString(new Random().nextInt());
    private final String secret = Integer.toString(new Random().nextInt());
}
"""


def test_class_and_field_suppression(tmp_path: Path) -> None:
    bom = _scan(tmp_path, {"Scopes.java": SUPPRESSED_SCOPES})
    assert _random_lines(bom, "java.util.Random") == {
        ("Scopes.java", 12): "predictable generator feeds a key"
    }
