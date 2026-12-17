# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Acceptance row "Repository URL": ``gerion-cbom scan https://host/org/repo[@ref]``."""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import gerion_cbom
import pytest
from gerion_cbom.repository import RepositoryError, parse_repository_url
from typer.testing import CliRunner

DEMO = Path(__file__).parents[1] / "viewer" / "tests" / "fixtures" / "demo"
COMMITTER = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid"]


def git(cwd: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *COMMITTER, *args], cwd=cwd, capture_output=True, text=True, check=True
    )
    return completed.stdout.strip()


def commit_tree(work: Path, source: Path, message: str) -> str:
    for child in work.iterdir():
        if child.name != ".git":
            shutil.rmtree(child) if child.is_dir() else child.unlink()
    shutil.copytree(source, work, dirs_exist_ok=True)
    git(work, "add", "--all")
    git(work, "commit", "--quiet", "-m", message)
    return git(work, "rev-parse", "HEAD")


@pytest.fixture
def remote(tmp_path: Path) -> dict[str, Any]:
    """A bare repository with v1 (tag v1, branch release) and v2 on main."""
    work = tmp_path / "work"
    work.mkdir()
    git(work, "init", "--quiet", "-b", "main")
    v1 = commit_tree(work, DEMO / "v1", "v1")
    git(work, "tag", "v1")
    git(work, "branch", "release")
    v2 = commit_tree(work, DEMO / "v2", "v2")
    bare = tmp_path / "demo.git"
    git(tmp_path, "clone", "--quiet", "--bare", str(work), str(bare))
    return {"url": bare.as_uri(), "v1": v1, "v2": v2}


@pytest.fixture
def temp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "tmp"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


def scan(target: str, output: Path, *extra: str) -> Any:
    return CliRunner().invoke(
        gerion_cbom.app,
        [target, "-o", str(output), "-q", "--spec-version", "1.7", *extra],
        env={"SOURCE_DATE_EPOCH": "0"},
    )


@pytest.mark.parametrize(("ref", "version"), [("v1", "v1"), ("release", "v1"), ("", "v2")])
def test_repository_scan_records_vcs_and_equals_a_local_scan(
    ref: str, version: str, remote: dict[str, Any], temp_root: Path, tmp_path: Path
) -> None:
    target = remote["url"] + (f"@{ref}" if ref else "")
    result = scan(target, tmp_path / "remote.json")
    assert result.exit_code == 0, result.output
    local = scan(str(DEMO / version), tmp_path / "local.json", "--name", "demo")
    assert local.exit_code == 0, local.output
    remote_bom = json.loads((tmp_path / "remote.json").read_text())
    local_bom = json.loads((tmp_path / "local.json").read_text())

    component = remote_bom["metadata"]["component"]
    assert component["name"] == "demo"
    assert component["externalReferences"] == [{"type": "vcs", "url": remote["url"]}]
    assert component["pedigree"] == {"commits": [{"uid": remote[version]}]}
    assert "externalReferences" not in local_bom["metadata"]["component"]

    for key in ("components", "dependencies"):
        assert remote_bom[key] == local_bom[key]
    locations = {
        occurrence["location"]
        for item in remote_bom["components"]
        for occurrence in item.get("evidence", {}).get("occurrences", [])
    }
    assert locations and all(not Path(location).is_absolute() for location in locations)
    assert list(temp_root.iterdir()) == []


def test_repository_scan_by_commit(remote: dict[str, Any], temp_root: Path, tmp_path: Path) -> None:
    result = scan(f"{remote['url']}@{remote['v1']}", tmp_path / "sha.json")
    assert result.exit_code == 0, result.output
    bom = json.loads((tmp_path / "sha.json").read_text())
    assert bom["metadata"]["component"]["pedigree"]["commits"][0]["uid"] == remote["v1"]
    assert list(temp_root.iterdir()) == []


def test_failed_fetch_exits_1_and_removes_the_checkout(
    remote: dict[str, Any], temp_root: Path, tmp_path: Path
) -> None:
    result = scan(f"{remote['url']}@no-such-ref", tmp_path / "bad.json")
    assert result.exit_code == 1
    assert "git fetch failed" in result.output
    assert not (tmp_path / "bad.json").exists()
    assert list(temp_root.iterdir()) == []


def test_checkout_runs_no_hooks(
    remote: dict[str, Any], temp_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    marker = tmp_path / "hook-ran"
    for name in ("post-checkout", "reference-transaction", "post-index-change"):
        hook = hooks / name
        hook.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        hook.chmod(0o755)
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.hooksPath")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", str(hooks))
    result = scan(remote["url"], tmp_path / "hooked.json")
    assert result.exit_code == 0, result.output
    assert not marker.exists()


@pytest.mark.parametrize(
    ("target", "clone_url", "ref", "name", "public_url"),
    [
        (
            "https://github.com/org/repo",
            "https://github.com/org/repo",
            None,
            "repo",
            "https://github.com/org/repo",
        ),
        (
            "https://github.com/org/repo.git@v1.2.0",
            "https://github.com/org/repo.git",
            "v1.2.0",
            "repo",
            "https://github.com/org/repo.git",
        ),
        (
            "https://user:token@example.com/group/sub/proj@release/2026",
            "https://user:token@example.com/group/sub/proj",
            "release/2026",
            "proj",
            "https://example.com/group/sub/proj",
        ),
    ],
)
def test_parse_repository_url(
    target: str, clone_url: str, ref: str | None, name: str, public_url: str
) -> None:
    parsed = parse_repository_url(target)
    assert (parsed.clone_url, parsed.ref, parsed.name, parsed.public_url) == (
        clone_url,
        ref,
        name,
        public_url,
    )


@pytest.mark.parametrize(
    "target",
    [
        "http://example.com/org/repo",
        "ext::sh -c touch% /tmp/x",
        "https://example.com/org/repo@--upload-pack=x",
        "https://example.com/org/repo@-x",
        "https://example.com/",
    ],
)
def test_parse_repository_url_rejects_unsafe_targets(target: str) -> None:
    with pytest.raises(RepositoryError):
        parse_repository_url(target)
