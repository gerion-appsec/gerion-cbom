# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The comparison of two builds, on small inputs."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import golden


@pytest.fixture(autouse=True)
def results_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "results"
    monkeypatch.setattr(golden, "RESULTS_DIR", directory)
    return directory


@pytest.fixture
def project(tmp_path: Path) -> Path:
    path = tmp_path / "app"
    path.mkdir()
    (path / "a.py").write_text('import hashlib\n\nhashlib.md5(b"x")\n')
    return path


def record(label: str, project: Path, keep: Path | None = None) -> int:
    return golden.record(label, Path(sys.executable), golden.project_jobs([project]), keep)


def test_the_same_input_is_identical(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert record("a", project) == 0
    assert record("b", project) == 0
    assert golden.main(["compare", "a", "b"]) == 0
    captured = capsys.readouterr()
    assert "identical (2 outputs)" in captured.out
    assert "same build" in captured.err


def test_a_changed_output_is_reported_with_its_counts(
    project: Path, results_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    record("a", project)
    manifest: dict[str, Any] = json.loads((results_dir / "a.json").read_text())
    manifest["entries"][0] |= {"sha256": "0", "counts": {"algorithm": 5}}
    (results_dir / "b.json").write_text(json.dumps(manifest))
    assert golden.main(["compare", "a", "b"]) == 1
    out = capsys.readouterr().out
    assert "project:app (1.6, default): differs" in out
    assert "algorithm: 1 -> 5" in out
    assert "the input files changed since" in out


def test_an_input_in_one_recording_only_is_a_difference(
    project: Path, results_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    record("a", project)
    manifest = json.loads((results_dir / "a.json").read_text())
    manifest["entries"].pop()
    (results_dir / "b.json").write_text(json.dumps(manifest))
    assert golden.main(["compare", "a", "b"]) == 1
    assert "project:app (1.7, default): missing in B" in capsys.readouterr().out


def test_outputs_can_be_kept(project: Path, tmp_path: Path) -> None:
    record("a", project, tmp_path / "kept")
    kept = sorted((tmp_path / "kept").iterdir())
    assert [p.name for p in kept] == [
        "project_app__1.6__default.json",
        "project_app__1.7__default.json",
    ]
    assert json.loads(kept[1].read_text())["specVersion"] == "1.7"


def test_hyperion_gives_directories_and_snippets(tmp_path: Path) -> None:
    for root, name in zip(golden.HYPERION_FIXTURES, ("A.java", "b.py"), strict=True):
        (tmp_path / root).mkdir(parents=True)
        (tmp_path / root / name).write_text("")
    jobs = golden.hyperion_jobs(tmp_path)
    assert len(jobs) == 2 * (len(golden.VARIANTS) * len(golden.SCHEMAS) + 1)
    assert sum(job.variant == golden.SNIPPET for job in jobs) == 2


def test_errors_exit_2(tmp_path: Path) -> None:
    assert golden.main(["compare", "absent", "absent"]) == 2
    assert golden.main(["record", "a", "--hyperion", str(tmp_path)]) == 2
    with pytest.raises(golden.GoldenError, match="not a directory"):
        golden.project_jobs([tmp_path / "absent"])


def test_a_snippet_with_a_library_is_counted(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import hashlib\n\nhashlib.md5()\n")
    _, counts = golden.scan({"path": str(tmp_path / "a.py"), "variant": golden.SNIPPET})
    assert counts == {"algorithm": 1, "library": 1}
