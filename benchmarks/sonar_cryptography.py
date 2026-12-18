# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Score gerion-cbom on the detection fixtures of Sonar Cryptography.

Sonar Cryptography marks each cryptographic call in its Java and Python test fixtures with a comment
that names the asset it expects. ``score`` scans those fixtures with the installed gerion-cbom and
matches every marker with the components reported on its line. ``check`` does the same for both
CycloneDX versions and compares each marker with the committed baseline. ``fetch`` downloads the
fixtures at the pinned commit.

Usage and the meaning of each result are in docs/development/benchmarks.md.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import gerion_cbom
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

REPOSITORY = "https://github.com/cbomkit/sonar-cryptography.git"
TAG = "1.7.0"
COMMIT = "d1d1b8fad50d65e9f06e380e9f632974f32cb7de"
FIXTURES = {
    "java": ("java/src/test/files/rules/detection", "java"),
    "python": ("python/src/test/files/rules/detection", "py"),
}
DEFAULT_CHECKOUT = Path.home() / ".cache" / "gerion-cbom" / "sonar-cryptography"
BASELINE = Path(__file__).resolve().with_name("sonar-cryptography-baseline.json")
SPEC_VERSIONS = {"1.6": SchemaVersion.V1_6, "1.7": SchemaVersion.V1_7}

# A marker: `// Noncompliant {{(BlockCipher) AES}}`, or `# Noncompliant@+1 {{...}}` for the next line.
MARKER = re.compile(r"(?:#|//)\s*Noncompliant(?:@([+-]\d+))?\s*(?=\{\{)")
LABEL = re.compile(r"\{\{(.*?)\}\}")
TYPED_LABEL = re.compile(r"\(([^)]+)\)\s*(.+)")

# The result of one marker, from worst to best. A marker without a type is only checked for an asset.
MISSING = "missing"
OTHER = "other-asset"
UNTYPED = "untyped-asset"
MATCH = "match"
RANK = {MISSING: 0, OTHER: 1, UNTYPED: 1, MATCH: 2}

# Sonar Cryptography types, and the CycloneDX primitive or material type that stands for each.
PRIMITIVES = {
    "AuthenticatedEncryption": "ae",
    "BlockCipher": "block-cipher",
    "StreamCipher": "stream-cipher",
    "MessageDigest": "hash",
    "ExtendableOutputFunction": "xof",
    "PublicKeyEncryption": "pke",
    "Signature": "signature",
    "ProbabilisticSignatureScheme": "signature",
    "Mac": "mac",
    "KeyEncapsulationMechanism": "kem",
    "KeyAgreement": "key-agree",
    "KeyWrap": "key-wrap",
    "PasswordBasedKeyDerivationFunction": "kdf",
    "KeyDerivationFunction": "kdf",
    "PrivateKey": "private-key",
    "PublicKey": "public-key",
    "SecretKey": "secret-key",
    "Key": "key",
    "TLS": "protocol",
}


class BenchmarkError(Exception):
    """The fixtures or the baseline cannot be used."""


# --- matching ----------------------------------------------------------------------------------


def normalized(name: str) -> str:
    """A name without case or punctuation: `SHA-256` and `sha256` are the same."""
    return re.sub(r"[^A-Z0-9]", "", name.upper())


def spellings(name: str, algorithm: Mapping[str, Any]) -> list[str]:
    """The names an algorithm component answers to.

    gerion-cbom spells names as the CycloneDX cryptography registry does and puts the key size,
    mode, cost or scheme in them (`AES-256-GCM`, `PBKDF2-SHA-256-600000`, `RSA-PKCS1-1.5-SHA-256`).
    Sonar Cryptography often names the same asset more briefly or with JCA spellings (`AES`,
    `PBKDF2`, `SHA256withRSA`). Both are accepted; anything else counts as another asset.
    """
    variants = [name]
    if match := re.fullmatch(r"AES(?:-(128|192|256))?(?:-(.+))?", name):
        variants.append("AES")
        if mode := match[2]:
            variants.append(f"AES-{mode}")
    if match := re.fullmatch(
        r"((Argon2id|Argon2i|Argon2d|bcrypt|scrypt|PBKDF2)(?:-SHA-\d+)?)(?:-\d+)+", name
    ):
        variants.extend([match[1], match[2]])
    elif name.startswith("PBKDF2-"):
        variants.append("PBKDF2")
    size = algorithm.get("parameterSetIdentifier")
    if size and name.startswith(("RSA-", "DSA-", "DH-")) and name.endswith(f"-{size}"):
        variants.append(name.removesuffix(f"-{size}"))
    for variant in tuple(variants):
        if match := re.fullmatch(r"RSA-PKCS1-1\.5-(MD5|SHA-\d+)", variant):
            variants.append(f"{match[1]}withRSA")
        elif match := re.fullmatch(r"RSA-PSS-SHA-(\d+)", variant):
            variants.append(f"RSASSA-PSS-{match[1]}")
        elif match := re.fullmatch(r"ECDSA-P-\d+-SHA-(\d+)", variant):
            variants.append(f"SHA{match[1]}withECDSA")
        elif variant.startswith("RSA-OAEP"):
            variants.extend(["RSA", "RSA-OAEP"])
        elif match := re.fullmatch(r"PBKDF2-(SHA.+)", variant):
            variants.append(f"PBKDF2-HMAC-{match[1]}")
    # Sonar Cryptography names random generators by their strength.
    if name in {"SecureRandom", "os.urandom", "secrets"}:
        variants.append("StrongRandomness")
    if name in {"java.util.Random", "random", "ThreadLocalRandom"}:
        variants.extend(["WeakRandomness", "Random"])
    parts = [name]
    for field in ("parameterSetIdentifier", "mode", "padding"):
        if value := algorithm.get(field):
            parts.append(value)
            variants.append("-".join(parts))
    return variants


def observed(
    component: Mapping[str, Any], by_ref: Mapping[str, Any], dependencies: Any
) -> dict[str, Any]:
    """The type of a component and the names it answers to.

    A key answers to the names of the algorithms it depends on.
    """
    props = component["cryptoProperties"]
    algorithm = props.get("algorithmProperties", {})
    name = component["name"].split("@")[0]
    kind = algorithm.get("primitive", props["assetType"])
    variants = [name]
    if material := props.get("relatedCryptoMaterialProperties"):
        kind = material["type"]
        variants = [
            variant
            for ref in dependencies.get(component["bom-ref"], [])
            if ref in by_ref and "algorithmProperties" in by_ref[ref].get("cryptoProperties", {})
            for variant in observed(by_ref[ref], by_ref, dependencies)["variants"]
        ]
        occurrences = component.get("evidence", {}).get("occurrences", [])
        if occurrences and all(o.get("symbol") == "Fernet" for o in occurrences):
            variants.append("Fernet")
    elif algorithm:
        variants = spellings(name, algorithm)
    return {"name": name, "kind": kind, "variants": variants}


def judge(label: str, candidates: Sequence[Mapping[str, Any]]) -> str:
    """The result of one marker, given the components reported on its line."""
    if not candidates:
        return MISSING
    match = TYPED_LABEL.fullmatch(label)
    if not match:
        return UNTYPED
    wanted_kind = PRIMITIVES.get(match[1], match[1])
    wanted_name = normalized(match[2])
    if any(
        c["kind"] == wanted_kind and any(normalized(v) == wanted_name for v in c["variants"])
        for c in candidates
    ):
        return MATCH
    return OTHER


# --- scoring -----------------------------------------------------------------------------------


def evaluate(checkout: Path, version: str) -> dict[str, Any]:
    """Every marker of every fixture, with its result and the components on its line."""
    report: dict[str, Any] = {}
    for language, (directory, extension) in FIXTURES.items():
        root = (checkout / directory).resolve()
        files = sorted(root.rglob(f"*.{extension}"))
        if not files:
            raise BenchmarkError(f"no fixtures in {root}: run `fetch` first")
        # One scan of the whole directory, so that a fixture can use a constant from another.
        document = gerion_cbom.scan_directory(str(root), spec_version=version)
        error = JsonStrictValidator(SPEC_VERSIONS[version]).validate_str(document)
        if error is not None:
            raise BenchmarkError(f"{language}: not valid CycloneDX {version}: {error}")
        bom = json.loads(document)
        by_ref = {c["bom-ref"]: c for c in bom["components"]}
        dependencies = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
        found: dict[Path, dict[int, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
        for component in by_ref.values():
            if component["type"] != "cryptographic-asset":
                continue
            for occurrence in component["evidence"]["occurrences"]:
                location = root / occurrence["location"]
                entry = observed(component, by_ref, dependencies)
                found[location][occurrence["line"]].append(entry)
        markers = []
        for path in files:
            relative = path.relative_to(root).as_posix()
            for number, source in enumerate(path.read_text().splitlines(), 1):
                marker = MARKER.search(source)
                if not marker:
                    continue
                line = number + int(marker[1] or "0")
                on_line = found[path].get(line, [])
                for label in LABEL.findall(source[marker.end() :]):
                    markers.append(
                        {
                            "file": relative,
                            "line": line,
                            "expected": label,
                            "result": judge(label, on_line),
                            "reported": sorted({f"{c['kind']}: {c['name']}" for c in on_line}),
                        }
                    )
        report[language] = {
            "files": len(files),
            "files_with_assets": sum(bool(found[path]) for path in files),
            "markers": markers,
        }
    return report


def summary(language_report: Mapping[str, Any]) -> dict[str, int]:
    """The counts shown in the table."""
    results = Counter(m["result"] for m in language_report["markers"])
    return {
        "files": language_report["files"],
        "files with assets": language_report["files_with_assets"],
        "markers": len(language_report["markers"]),
        "asset on line": len(language_report["markers"]) - results[MISSING],
        "type and name": results[MATCH],
        "untyped": results[UNTYPED],
    }


def table(version: str, report: Mapping[str, Any]) -> str:
    """The summary of one CycloneDX version, one row per language."""
    columns = list(summary(next(iter(report.values()))))
    lines = [f"CycloneDX {version}".ljust(14) + "".join(c.rjust(len(c) + 3) for c in columns)]
    for language, data in report.items():
        counts = summary(data)
        cells = "".join(str(counts[c]).rjust(len(c) + 3) for c in columns)
        lines.append(language.ljust(14) + cells)
    return "\n".join(lines)


def results(report: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    """The result of each marker, keyed by file, line and label: what the baseline holds."""
    keyed: dict[str, dict[str, str]] = {}
    for language, data in report.items():
        keyed[language] = {}
        for marker in data["markers"]:
            key = f"{marker['file']}:{marker['line']} {marker['expected']}"
            # The same label twice on one line is two markers.
            unique, n = key, 1
            while unique in keyed[language]:
                n += 1
                unique = f"{key} #{n}"
            keyed[language][unique] = marker["result"]
    return keyed


# --- checkout and baseline ---------------------------------------------------------------------


def checkout_commit(checkout: Path) -> str:
    """The commit of a fixtures checkout."""
    try:
        process = subprocess.run(
            ["git", "-C", str(checkout), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise BenchmarkError(f"cannot run git: {exc}") from exc
    if process.returncode != 0:
        raise BenchmarkError(f"no fixtures checkout in {checkout}: run `fetch` first")
    return process.stdout.strip()


def require_pinned(checkout: Path) -> None:
    """Results are comparable only on the pinned fixtures."""
    commit = checkout_commit(checkout)
    if commit != COMMIT:
        raise BenchmarkError(
            f"{checkout} is at {commit[:12]}, not at Sonar Cryptography {TAG} ({COMMIT[:12]})"
        )


def fetch(checkout: Path) -> None:
    """Download the Java and Python fixtures at the pinned commit."""
    if checkout.exists():
        require_pinned(checkout)
        print(f"Sonar Cryptography {TAG} is already in {checkout}")
        return
    checkout.parent.mkdir(parents=True, exist_ok=True)
    clone = ["clone", "--quiet", "--depth", "1", "--branch", TAG, "--filter=blob:none", "--sparse"]
    commands = [
        ["git", "-c", "advice.detachedHead=false", *clone, REPOSITORY, str(checkout)],
        ["git", "-C", str(checkout), "sparse-checkout", "set", *(d for d, _ in FIXTURES.values())],
    ]
    for command in commands:
        if subprocess.run(command, check=False).returncode != 0:
            raise BenchmarkError(f"failed: {' '.join(command)}")
    require_pinned(checkout)
    print(f"Sonar Cryptography {TAG} fixtures are in {checkout}")


def load_baseline(path: Path) -> dict[str, Any]:
    """The committed results."""
    try:
        baseline: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BenchmarkError(f"cannot read the baseline {path}: {exc}") from exc
    if baseline.get("fixtures", {}).get("commit") != COMMIT:
        raise BenchmarkError(f"{path} was recorded on other fixtures: run `check --update`")
    return baseline


def differences(
    before: Mapping[str, Mapping[str, str]], after: Mapping[str, Mapping[str, str]]
) -> tuple[list[str], list[str]]:
    """The markers whose result got worse and those that got better."""
    worse, better = [], []
    for language, now in after.items():
        then = before.get(language, {})
        if then.keys() != now.keys():
            raise BenchmarkError(f"{language}: the markers differ from the baseline's")
        for key, result in now.items():
            line = f"{language} {key}: {then[key]} -> {result}"
            if RANK[result] < RANK[then[key]]:
                worse.append(line)
            elif result != then[key]:
                better.append(line)
    return worse, better


# --- command line ------------------------------------------------------------------------------


def command_score(args: argparse.Namespace) -> int:
    require_pinned(args.fixtures)
    report = evaluate(args.fixtures, args.spec_version)
    print(table(args.spec_version, report))
    if args.json:
        args.json.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
        print(f"every marker is in {args.json}")
    return 0


def command_check(args: argparse.Namespace) -> int:
    require_pinned(args.fixtures)
    current = {version: results(evaluate(args.fixtures, version)) for version in SPEC_VERSIONS}
    if args.update:
        fixtures = {"repository": REPOSITORY, "tag": TAG, "commit": COMMIT}
        text = json.dumps({"fixtures": fixtures, **current}, indent=1, sort_keys=True)
        args.baseline.write_text(text + "\n", encoding="utf-8")
        print(f"recorded the results in {args.baseline}")
        return 0
    baseline = load_baseline(args.baseline)
    regressed = improved = False
    for version in SPEC_VERSIONS:
        worse, better = differences(baseline[version], current[version])
        for title, lines in (("worse", worse), ("better", better)):
            if lines:
                print(f"CycloneDX {version}, {len(lines)} {title}:")
                print("\n".join(f"  {line}" for line in lines))
        if not worse and not better:
            print(f"CycloneDX {version}: same results as the baseline")
        regressed |= bool(worse)
        improved |= bool(better)
    if improved and not regressed:
        print("Record the improvement with `check --update` and commit the baseline.")
    return 1 if regressed else 0


def main(argv: Sequence[str] | None = None) -> int:
    """Exit code: 0 done, 1 a marker got worse, 2 error."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--fixtures", type=Path, default=DEFAULT_CHECKOUT, help="Sonar Cryptography checkout"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("fetch", help="download the fixtures")
    score = commands.add_parser("score", help="print the results for one CycloneDX version")
    score.add_argument("--spec-version", choices=list(SPEC_VERSIONS), default="1.7")
    score.add_argument("--json", type=Path, help="also write every marker to this file")
    check = commands.add_parser("check", help="compare both versions with the baseline")
    check.add_argument("--baseline", type=Path, default=BASELINE, help=argparse.SUPPRESS)
    check.add_argument("--update", action="store_true", help="record the results as the baseline")
    args = parser.parse_args(argv)
    args.fixtures = args.fixtures.expanduser().absolute()
    try:
        if args.command == "fetch":
            fetch(args.fixtures)
            return 0
        if args.command == "score":
            return command_score(args)
        return command_check(args)
    except BenchmarkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
