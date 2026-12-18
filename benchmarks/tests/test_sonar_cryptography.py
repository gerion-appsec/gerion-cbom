# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The scoring of Sonar Cryptography markers, on a small checkout made here."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import sonar_cryptography as sonar

JAVA = """\
import java.security.MessageDigest;

class Digests {
    void run() throws Exception {
        MessageDigest.getInstance("SHA-256"); // Noncompliant {{(MessageDigest) SHA-256}}
        // Noncompliant@+1 {{(MessageDigest) SHA-512}}
        MessageDigest.getInstance("SHA-1");
        int nothing = 0; // Noncompliant {{(BlockCipher) AES}}
    }
}
"""

PYTHON = """\
import hashlib

hashlib.md5(b"x")  # Noncompliant {{(MessageDigest) MD5}}
hashlib.sha1(b"x")  # Noncompliant {{SHA1}}
"""


def git(checkout: Path, *args: str) -> str:
    command = ["git", "-C", str(checkout), "-c", "user.name=t", "-c", "user.email=t@t", *args]
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A git checkout with one Java and one Python fixture, pinned as the expected commit."""
    root = tmp_path / "sonar"
    for language, name, text in (("java", "Digests.java", JAVA), ("python", "digests.py", PYTHON)):
        directory = root / sonar.FIXTURES[language][0]
        directory.mkdir(parents=True)
        (directory / name).write_text(text)
    git(root.parent, "init", "--quiet", str(root))
    git(root, "add", ".")
    git(root, "commit", "--quiet", "-m", "fixtures")
    monkeypatch.setattr(sonar, "COMMIT", git(root, "rev-parse", "HEAD"))
    return root


@pytest.fixture
def baseline(tmp_path: Path) -> Path:
    return tmp_path / "baseline.json"


def run(checkout: Path, *args: str) -> int:
    return sonar.main(["--fixtures", str(checkout), *args])


def test_each_marker_is_judged_on_its_line(checkout: Path) -> None:
    report = sonar.evaluate(checkout, "1.7")
    java = {m["expected"]: m["result"] for m in report["java"]["markers"]}
    assert java == {
        "(MessageDigest) SHA-256": sonar.MATCH,
        "(MessageDigest) SHA-512": sonar.OTHER,  # the next line has SHA-1
        "(BlockCipher) AES": sonar.MISSING,
    }
    python = {m["expected"]: m["result"] for m in report["python"]["markers"]}
    assert python == {"(MessageDigest) MD5": sonar.MATCH, "SHA1": sonar.UNTYPED}
    assert sonar.summary(report["java"]) == {
        "files": 1,
        "files with assets": 1,
        "markers": 3,
        "asset on line": 2,
        "type and name": 1,
        "untyped": 0,
    }


@pytest.mark.parametrize(
    ("name", "algorithm", "marker"),
    [
        ("AES-256-GCM", {}, "AES"),
        ("RSA-PKCS1-1.5-SHA-256", {}, "SHA256withRSA"),
        ("PBKDF2-SHA-256-600000", {}, "PBKDF2"),
        ("RSA-2048", {"parameterSetIdentifier": "2048"}, "RSA"),
    ],
)
def test_registry_names_answer_to_shorter_spellings(
    name: str, algorithm: dict[str, str], marker: str
) -> None:
    variants = {sonar.normalized(v) for v in sonar.spellings(name, algorithm)}
    assert sonar.normalized(marker) in variants


def test_score_prints_a_table_and_writes_every_marker(
    checkout: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "report.json"
    assert run(checkout, "score", "--json", str(target)) == 0
    assert "CycloneDX 1.7" in capsys.readouterr().out
    assert len(json.loads(target.read_text())["python"]["markers"]) == 2


def test_check_passes_on_its_own_baseline(
    checkout: Path, baseline: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(checkout, "check", "--baseline", str(baseline), "--update") == 0
    assert set(json.loads(baseline.read_text())) == {"fixtures", "1.6", "1.7"}
    assert run(checkout, "check", "--baseline", str(baseline)) == 0
    assert "same results as the baseline" in capsys.readouterr().out


def test_check_fails_when_a_marker_gets_worse(
    checkout: Path, baseline: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run(checkout, "check", "--baseline", str(baseline), "--update")
    recorded = json.loads(baseline.read_text())
    recorded["1.7"]["java"]["Digests.java:8 (BlockCipher) AES"] = sonar.MATCH
    baseline.write_text(json.dumps(recorded))
    assert run(checkout, "check", "--baseline", str(baseline)) == 1
    assert "Digests.java:8 (BlockCipher) AES: match -> missing" in capsys.readouterr().out


def test_check_reports_an_improvement_without_failing(
    checkout: Path, baseline: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run(checkout, "check", "--baseline", str(baseline), "--update")
    recorded = json.loads(baseline.read_text())
    recorded["1.6"]["java"]["Digests.java:5 (MessageDigest) SHA-256"] = sonar.MISSING
    baseline.write_text(json.dumps(recorded))
    assert run(checkout, "check", "--baseline", str(baseline)) == 0
    assert "check --update" in capsys.readouterr().out


def test_other_fixtures_are_refused(
    checkout: Path, baseline: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run(checkout, "check", "--baseline", str(baseline), "--update")
    monkeypatch.setattr(sonar, "COMMIT", "0" * 40)
    assert run(checkout, "score") == 2
    assert run(checkout, "check", "--baseline", str(baseline)) == 2
    assert run(checkout.parent / "absent", "score") == 2


def test_fetch_keeps_a_pinned_checkout(checkout: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(checkout, "fetch") == 0
    assert "already in" in capsys.readouterr().out
