# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The guides and the reference match the tool: links, options and the sample run."""

import json
import re
import subprocess
from pathlib import Path

import gerion_cbom
import pytest
import typer
from gerion_cbom.cli import app

ROOT = Path(__file__).parents[1]
DOCS = [
    ROOT / "README.md",
    ROOT / "AGENTS.md",
    ROOT / "CONTRIBUTING.md",
    ROOT / "CODE_OF_CONDUCT.md",
    ROOT / "SECURITY.md",
    ROOT / "viewer" / "README.md",
    ROOT / "CHANGELOG.md",
    *sorted((ROOT / "docs" / "development").rglob("*.md")),
    *sorted((ROOT / "docs" / "guides").rglob("*.md")),
    *sorted((ROOT / "docs" / "reference").rglob("*.md")),
]
LINK = re.compile(r"\]\(([^)\s]+)\)")
# Development history that means nothing to a reader of the documentation.
INTERNAL = re.compile(
    r"\bphase \d|\bbatch \d|hold-?out|hyperion|\bgolden\b|docs/changes|gerion-front|owner decision",
    re.IGNORECASE,
)


def anchors(path: Path) -> set[str]:
    """The GitHub anchors of the headings of a Markdown file."""
    headings = re.findall(r"^#+ (.+)$", path.read_text(), re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", h.lower()).strip().replace(" ", "-") for h in headings}


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_links_resolve(doc: Path) -> None:
    for link in LINK.findall(doc.read_text()):
        if link.startswith(("http://", "https://")):
            continue
        target, _, anchor = link.partition("#")
        path = (doc.parent / target).resolve() if target else doc
        assert path.exists(), f"{doc.name}: {link}"
        if anchor:
            assert anchor in anchors(path), f"{doc.name}: {link}"


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_named_tests_exist_and_no_internal_terms(doc: Path) -> None:
    text = doc.read_text()
    found = {term.lower() for term in INTERNAL.findall(text)}
    if doc.name == "testing.md":  # names the regression tools
        found -= {"hyperion", "golden"}
    assert not found
    for name in re.findall(r"`((?:tests|crates|policies)/[\w./-]+\.(?:py|rs|rego))`", text):
        assert (ROOT / name).exists(), name


@pytest.mark.parametrize("command", ["scan", "check", "view"])
def test_cli_reference_lists_every_option(command: str) -> None:
    text = (ROOT / "docs" / "reference" / "cli.md").read_text()
    section = re.split(r"^## ", text, flags=re.MULTILINE)
    section = next(s for s in section if s.startswith(f"`gerion-cbom {command}"))
    documented = set(re.findall(r"^\| `(--[\w-]+)", section, re.MULTILINE))
    parameters = typer.main.get_command(app).commands[command].params  # type: ignore[attr-defined]
    options = {
        next(o for o in p.opts if o.startswith("--"))
        for p in parameters
        if any(o.startswith("--") for o in p.opts) and p.name != "help"
    }
    assert documented == options


def test_agent_guide_sample_gives_the_documented_verdicts(tmp_path: Path) -> None:
    guide = (ROOT / "docs" / "guides" / "agents.md").read_text()
    source = re.search(r"<!-- sample:source -->\n```python\n(.*?)```", guide, re.DOTALL)
    expected = re.search(r"<!-- sample:verdicts -->\n```text\n(.*?)```", guide, re.DOTALL)
    assert source is not None
    assert expected is not None
    (tmp_path / "sample.py").write_text(source[1])
    bom = json.loads(gerion_cbom.scan_directory(str(tmp_path)))
    verdicts = gerion_cbom.policy.evaluate_bom(bom).verdicts
    components = [bom["components"][v["index"]] for v in verdicts]
    rows = sorted(
        f"{v['result']}\t{c['cryptoProperties']['assetType']}\t{c['name']}"
        for v, c in zip(verdicts, components, strict=True)
    )
    assert rows == expected[1].splitlines()


def test_python_api_example_runs(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    text = (ROOT / "docs" / "reference" / "api.md").read_text()
    example = re.search(r"```python\n(.*?)```", text, re.DOTALL)
    assert example is not None
    (tmp_path / "sample.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    exec(example[1].replace("/path/to/project", tmp_path.as_posix()), {})  # noqa: S102
    assert capsys.readouterr().out == "weak MD5 None\n"


@pytest.mark.parametrize(
    "name",
    [
        "AGENTS.md",
        "CONTRIBUTING.md",
        "docs/development/architecture.md",
        "docs/development/adding-a-language.md",
        "docs/development/releasing.md",
        "docs/development/testing.md",
    ],
)
def test_contributor_docs_name_existing_paths(name: str) -> None:
    text = (ROOT / name).read_text()
    top = r"crates|docs|policies|python|scripts|tests|viewer"
    core = r"ecosystem|export|lang|pipeline"
    paths = [ROOT / p for p in re.findall(rf"`((?:{top})/[\w./-]+)`", text)]
    source = ROOT / "crates" / "core" / "src"
    paths += [source / p for p in re.findall(rf"`((?:{core})/[\w./-]+)`", text)]
    assert paths
    assert [p for p in paths if not p.exists()] == []


def source_files() -> list[Path]:
    """Every source file of the project, without the samples that the scanner reads."""
    listed = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "*.rs", "*.py", "*.ts", "*.rego", "*.sh"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    return [ROOT / f for f in listed if "fixtures/" not in f and (ROOT / f).exists()]


def test_source_files_have_the_licence_header() -> None:
    sources = source_files()
    assert sources
    assert [f for f in sources if "SPDX-License-Identifier" not in f.read_text()[:300]] == []


def test_source_files_hold_no_development_history() -> None:
    history = re.compile(r"\b[Pp]hase \d|docs/changes|gerion-front|owner decision")
    files = [f for f in source_files() if f != Path(__file__)]
    assert [f for f in files if history.search(f.read_text())] == []
