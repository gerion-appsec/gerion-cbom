# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Measure the installed scanner on the Java and Python fixtures in Hyperion 1.7.0."""

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

import gerion_cbom
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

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


def normalized(name: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", name.upper())


def observed(component: dict, by_ref: dict, dependencies: dict) -> dict:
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
        # Keep the old base and transformation spellings when a key size or
        # registry scheme now qualifies the component name.
        if match := re.fullmatch(r"AES(?:-(128|192|256))?(?:-(.+))?", name):
            variants.append("AES")
            if mode := match[2]:
                variants.append(f"AES-{mode}")
        # Password hashes and KDFs carry their cost parameters in the registry name
        # (Argon2id-65536-3-4, bcrypt-12, PBKDF2-SHA-256-600000); keep the bare scheme.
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
        if name in {"SecureRandom", "os.urandom", "secrets"}:
            variants.append("StrongRandomness")
        if name in {"java.util.Random", "random", "ThreadLocalRandom"}:
            variants.extend(["WeakRandomness", "Random"])
        parts = [name]
        for field in ("parameterSetIdentifier", "mode", "padding"):
            if value := algorithm.get(field):
                parts.append(value)
                variants.append("-".join(parts))
    return {"name": name, "kind": kind, "variants": variants, "properties": props}


def score(label: str, candidates: list[dict]) -> str:
    match = re.fullmatch(r"\(([^)]+)\)\s*(.+)", label)
    if not match:
        return "untyped-expectation"
    wanted_kind = PRIMITIVES.get(match[1], match[1])
    wanted_name = normalized(match[2])
    if any(
        c["kind"] == wanted_kind and any(normalized(v) == wanted_name for v in c["variants"])
        for c in candidates
    ):
        return "type-and-name"
    return "different-on-line" if candidates else "missing-on-line"


def evaluate(checkout: Path, version: str) -> dict:
    report = {}
    for language, extension in (("java", "java"), ("python", "py")):
        root = (checkout / language / "src/test/files/rules/detection").resolve()
        files = sorted(root.rglob(f"*.{extension}"))
        if not files:
            raise ValueError(f"No fixtures in {root}")
        # A project-wide scan exercises resolution between fixtures in the same Java package.
        document = gerion_cbom.scan_directory(str(root), spec_version=version)
        schema = SchemaVersion.V1_7 if version == "1.7" else SchemaVersion.V1_6
        error = JsonStrictValidator(schema).validate_str(document)
        if error is not None:
            raise ValueError(f"{language} CycloneDX {version}: {error}")
        bom = json.loads(document)
        by_ref = {c["bom-ref"]: c for c in bom["components"]}
        dependencies = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
        found = defaultdict(lambda: defaultdict(list))
        for c in by_ref.values():
            if c["type"] == "cryptographic-asset":
                for occ in c["evidence"]["occurrences"]:
                    loc = Path(occ["location"])
                    if not loc.is_absolute():
                        loc = root / loc
                    found[loc][occ["line"]].append(observed(c, by_ref, dependencies))
        rows = []
        counts = Counter(files=len(files))
        for path in files:
            locations = found[path]
            counts["files_with_assets"] += bool(locations)
            markers = []
            for line, source in enumerate(path.read_text().splitlines(), 1):
                marker = re.search(r"(?:#|//)\s*Noncompliant(?:@([+-]\d+))?\s*(?=\{\{)", source)
                if marker:
                    expected_line = line + int(marker[1] or "0")
                    for label in re.findall(r"\{\{(.*?)\}\}", source[marker.end() :]):
                        result = score(label, locations.get(expected_line, []))
                        markers.append({"line": expected_line, "expected": label, "result": result})
                        counts[result] += 1
                        counts["marked"] += 1
                        counts["marked_with_asset_on_line"] += bool(locations.get(expected_line))
            rows.append(
                {
                    "file": str(path.relative_to(root)),
                    "expectations": markers,
                    "observed": dict(locations),
                }
            )
        report[language] = {
            "summary": dict(counts),
            "files": rows,
            "coverage": bom["metadata"]["properties"],
        }
    return report


def compare(baseline: dict, current: dict, target: Path) -> None:
    with target.open("w", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(
            [
                "language",
                "file",
                "line",
                "expectation",
                "baseline_1.6",
                "current",
                "current_assets_on_line",
            ]
        )
        for lang, data in current.items():
            previous = {f["file"]: f for f in baseline[lang]["files"]}
            for item in data["files"]:
                old = previous[item["file"]]["expectations"]
                assert [(e["line"], e["expected"]) for e in old] == [
                    (e["line"], e["expected"]) for e in item["expectations"]
                ]
                if not old:
                    writer.writerow([lang, item["file"], "", "", "", "", ""])
                for before, after in zip(old, item["expectations"], strict=True):
                    hits = item["observed"].get(after["line"], [])
                    names = sorted({f"{c['kind']}: {', '.join(c['variants'])}" for c in hits})
                    writer.writerow(
                        [
                            lang,
                            item["file"],
                            after["line"],
                            after["expected"],
                            before["result"],
                            after["result"],
                            " | ".join(names),
                        ]
                    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--spec-version", choices=["1.6", "1.7"], default="1.6")
    parser.add_argument("--compare", type=Path, help="Baseline JSON report to compare against")
    parser.add_argument("--csv", type=Path, help="Per-expectation comparison output")
    args = parser.parse_args()
    if bool(args.compare) != bool(args.csv):
        parser.error("--compare and --csv must be used together")
    report = evaluate(args.checkout, args.spec_version)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    if args.compare:
        compare(json.loads(args.compare.read_text()), report, args.csv)
    for language, result in report.items():
        print(language, result["summary"])
