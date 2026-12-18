# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Compare the output of two builds of gerion-cbom over the same files.

``record`` scans a set of inputs with the build behind ``--python`` and stores the SHA-256 and the
component counts of every output in a manifest. ``compare`` reports what differs between two
manifests and shows the first difference.

The inputs are the Sonar Cryptography fixtures (``sonar_cryptography.py fetch`` downloads them),
the fixtures and tests of this repository, and any directory given with ``--project``. Every scan runs in a subprocess of the chosen interpreter: this file,
started with the hidden ``_worker`` command.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import gerion_cbom
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

REPO_ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = REPO_ROOT / "benchmarks" / "results" / "builds"
DEFAULT_FIXTURES = Path.home() / ".cache" / "gerion-cbom" / "sonar-cryptography"
WORKER_COMMAND = "_worker"
SCHEMAS = {"1.6": SchemaVersion.V1_6, "1.7": SchemaVersion.V1_7}
VARIANTS: dict[str, dict[str, bool]] = {
    "default": {},
    "no-unresolved": {"emit_unresolved": False},
    "no-material": {"scan_material": False},
}
SNIPPET = "scan_code_str"
LANGUAGES = {".java": "java", ".kt": "kotlin", ".py": "python"}
SONAR_FIXTURES = (
    "java/src/test/files/rules/detection",
    "python/src/test/files/rules/detection",
)
REPOSITORY_INPUTS = ("crates/core/tests/fixtures", "tests")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
MAX_DIFF_LINES = 200


class ComparisonError(Exception):
    """A recording or comparison cannot run: missing input, invalid output or failed worker."""


@dataclass(frozen=True)
class Job:
    """One scan: a path, the name it has in the manifest, a CycloneDX version and a variant."""

    name: str
    path: str
    schema: str
    variant: str


def key(entry: Mapping[str, Any]) -> tuple[str, str, str]:
    """What identifies an entry in both manifests."""
    return entry["name"], entry["schema"], entry["variant"]


# --- worker: runs inside the interpreter of the build under test -------------------------------


def count(components: Iterable[Any]) -> dict[str, int]:
    """Components per asset type, or per component type without one."""
    kinds = Counter(
        str((c.get("cryptoProperties") or {}).get("assetType") or c.get("type"))
        for c in components
        if isinstance(c, dict)
    )
    return dict(sorted(kinds.items()))


def scan(job: Mapping[str, Any]) -> tuple[str, dict[str, int]]:
    """The output of one scan and its component counts."""
    path = Path(job["path"])
    if job["variant"] == SNIPPET:
        code = path.read_text(encoding="utf-8", errors="replace")
        text = gerion_cbom.scan_code_str(code, LANGUAGES[path.suffix])
        return text, count(json.loads(text))
    options: dict[str, Any] = VARIANTS[job["variant"]]
    text = gerion_cbom.scan_directory(str(path), spec_version=job["schema"], **options)
    invalid = JsonStrictValidator(SCHEMAS[job["schema"]]).validate_str(text)
    if invalid is not None:
        raise ValueError(f"not valid CycloneDX {job['schema']}: {str(invalid)[:300]}")
    return text, count(json.loads(text)["components"])


def worker_main() -> int:
    """Read jobs on stdin and write one JSON line for each on stdout."""
    extension = Path(gerion_cbom._gerion_cbom.__file__ or "")
    print(json.dumps({"build": hashlib.sha256(extension.read_bytes()).hexdigest()}), flush=True)
    for job in json.load(sys.stdin):
        try:
            text, counts = scan(job)
        except (RuntimeError, ValueError, OSError) as exc:
            print(json.dumps({"error": f"{job['name']}: {exc}"}), flush=True)
            return 1
        print(json.dumps({"text": text, "counts": counts}), flush=True)
    return 0


# --- inputs ------------------------------------------------------------------------------------


def directory_jobs(name: str, path: Path, variants: Iterable[str]) -> list[Job]:
    """One job per variant and CycloneDX version."""
    return [Job(name, str(path), schema, v) for v in variants for schema in SCHEMAS]


def sonar_jobs(checkout: Path) -> list[Job]:
    """The fixture directories, then each fixture file as a snippet."""
    jobs: list[Job] = []
    for root in SONAR_FIXTURES:
        directory = checkout.expanduser().absolute() / root
        if not directory.is_dir():
            raise ComparisonError(
                f"Sonar Cryptography fixtures missing: {directory} (use --fixtures DIR)"
            )
        jobs += directory_jobs(f"sonar:{root}", directory, VARIANTS)
        jobs += [
            Job(f"sonar:{root}/{file.relative_to(directory)}", str(file), "-", SNIPPET)
            for file in sorted(directory.rglob("*"))
            if file.suffix in LANGUAGES
        ]
    return jobs


def project_jobs(projects: Iterable[Path]) -> list[Job]:
    """The directories given with ``--project``, named after their folder."""
    jobs: list[Job] = []
    names: set[str] = set()
    for project in projects:
        path = project.expanduser().resolve()
        if not path.is_dir():
            raise ComparisonError(f"not a directory: {project}")
        if path.name in names:
            raise ComparisonError(f"two projects are named {path.name}")
        names.add(path.name)
        jobs += directory_jobs(f"project:{path.name}", path, ["default"])
    return jobs


def repository_jobs() -> list[Job]:
    """The fixtures and tests of this repository."""
    return [
        job
        for name in REPOSITORY_INPUTS
        if (REPO_ROOT / name).is_dir()
        for job in directory_jobs(f"repo:{name}", REPO_ROOT / name, VARIANTS)
    ]


# --- record ------------------------------------------------------------------------------------


def run_worker(python: Path, jobs: Sequence[Job]) -> tuple[str, list[dict[str, Any]]]:
    """Scan the jobs in one subprocess; the digest of its build and one result per job."""
    # Absolute without resolving: a virtual environment is recognised by its symlink.
    command = [os.path.abspath(python), str(Path(__file__).resolve()), WORKER_COMMAND]  # noqa: PTH100
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    env |= {"SOURCE_DATE_EPOCH": "0", "PYTHONHASHSEED": "0"}
    try:
        process = subprocess.run(
            command,
            input=json.dumps([asdict(job) for job in jobs]),
            stdout=subprocess.PIPE,
            text=True,
            env=env,
            check=False,
        )
    except OSError as exc:
        raise ComparisonError(f"cannot start {python}: {exc}") from exc
    messages = [json.loads(line) for line in process.stdout.splitlines()]
    if messages and "error" in messages[-1]:
        raise ComparisonError(messages[-1]["error"])
    if process.returncode != 0 or len(messages) != len(jobs) + 1:
        raise ComparisonError(f"the worker of {python} failed with status {process.returncode}")
    return messages[0]["build"], messages[1:]


def record(label: str, python: Path, jobs: Sequence[Job], keep: Path | None = None) -> int:
    """Scan the jobs and write their manifest; nothing is written on failure."""
    build, results = run_worker(python, jobs)
    entries = []
    for job, result in zip(jobs, results, strict=True):
        digest = hashlib.sha256(result["text"].encode()).hexdigest()
        entries.append({**asdict(job), "sha256": digest, "counts": result["counts"]})
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            file = re.sub(r"[^A-Za-z0-9._-]+", "_", "__".join(key(entries[-1]))) + ".json"
            (keep / file).write_text(result["text"], encoding="utf-8")
    manifest = {"python": os.path.abspath(python), "build": build, "entries": entries}  # noqa: PTH100
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    target = RESULTS_DIR / f"{label}.json"
    target.write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    print(f"recorded {len(entries)} outputs in {target}")
    return 0


# --- compare -----------------------------------------------------------------------------------


def load(label: str) -> dict[str, Any]:
    """The manifest of a label."""
    path = RESULTS_DIR / f"{label}.json"
    try:
        manifest: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        manifest["entries"] = {key(entry): entry for entry in manifest["entries"]}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ComparisonError(f"cannot read the recording {path}: {exc}") from exc
    return manifest


def describe(a: Mapping[str, Any], b: Mapping[str, Any]) -> list[str]:
    """The header and the component counts that changed between two entries."""
    name, schema, variant = key(a)
    left, right = a["counts"], b["counts"]
    changed = [k for k in sorted(left | right) if left.get(k, 0) != right.get(k, 0)]
    deltas = [f"  {k}: {left.get(k, 0)} -> {right.get(k, 0)}" for k in changed]
    return [f"{name} ({schema}, {variant}): differs", *(deltas or ["  same counts"])]


def diff(manifests: Sequence[Mapping[str, Any]], which: tuple[str, str, str]) -> list[str]:
    """Scan one input again with both builds and return the unified diff."""
    texts = []
    for manifest in manifests:
        entry = manifest["entries"][which]
        job = Job(entry["name"], entry["path"], entry["schema"], entry["variant"])
        _, (result,) = run_worker(Path(manifest["python"]), [job])
        texts.append(json.dumps(json.loads(result["text"]), indent=2).splitlines())
    lines = list(difflib.unified_diff(*texts, "A", "B", lineterm=""))
    if not lines:
        return ["(both builds give the same output now: the input files changed since)"]
    more = len(lines) - MAX_DIFF_LINES
    return lines[:MAX_DIFF_LINES] + ([f"... {more} more lines"] if more > 0 else [])


def compare(label_a: str, label_b: str) -> int:
    """0 when every output is identical, 1 when any differs or is missing."""
    a, b = load(label_a), load(label_b)
    if a["build"] == b["build"]:
        print("warning: both recordings come from the same build", file=sys.stderr)
    left, right = a["entries"], b["entries"]
    both = [k for k in left if k in right]
    different = [k for k in both if left[k]["sha256"] != right[k]["sha256"]]
    missing = [(k, "B") for k in left if k not in right]
    missing += [(k, "A") for k in right if k not in left]
    for (name, schema, variant), side in missing:
        print(f"{name} ({schema}, {variant}): missing in {side}")
    for which in different:
        print("\n".join(describe(left[which], right[which])))
    if different:
        print("\n".join(diff((a, b), different[0])))
    if different or missing:
        return 1
    print(f"identical ({len(both)} outputs)")
    return 0


# --- command line ------------------------------------------------------------------------------


def parse_label(text: str) -> str:
    """A label is a file name."""
    if not LABEL.fullmatch(text):
        raise argparse.ArgumentTypeError("a label has letters, digits, '.', '_' and '-'")
    return text


def main(argv: Sequence[str] | None = None) -> int:
    """Exit code: 0 identical or recorded, 1 different, 2 error."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    rec = commands.add_parser("record", help="scan the inputs with one build")
    rec.add_argument("label", type=parse_label)
    rec.add_argument("--python", type=Path, default=Path(sys.executable), help="build to use")
    rec.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES, help="fixtures checkout")
    rec.add_argument("--project", type=Path, action="append", default=[], help="also scan DIR")
    rec.add_argument("--keep-outputs", type=Path, help="also write every output to DIR")
    com = commands.add_parser("compare", help="compare two recordings")
    com.add_argument("label_a", type=parse_label)
    com.add_argument("label_b", type=parse_label)
    commands.add_parser(WORKER_COMMAND)
    args = parser.parse_args(argv)
    if args.command == WORKER_COMMAND:
        return worker_main()
    try:
        if args.command == "compare":
            return compare(args.label_a, args.label_b)
        jobs = sonar_jobs(args.fixtures) + repository_jobs() + project_jobs(args.project)
        return record(args.label, args.python, jobs, args.keep_outputs)
    except ComparisonError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
