# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

import json
from pathlib import Path

import gerion_cbom
import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from typer.testing import CliRunner

KEYS = Path(__file__).resolve().parents[1] / "crates/core/tests/fixtures/keys.py"


def normalized_report(document: str) -> dict:
    """Strip only volatile per-run fields; bom-refs and order are deterministic."""
    bom = json.loads(document)
    del bom["serialNumber"], bom["metadata"]["timestamp"]
    return bom


@pytest.mark.parametrize(
    "version,schema", [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)]
)
def test_export_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str, schema: SchemaVersion
) -> None:
    monkeypatch.chdir(tmp_path)
    root = Path("src")
    root.mkdir()
    source = root / "keys.py"
    source.write_bytes(KEYS.read_bytes())
    (root / "broken.py").write_bytes(b"\xff")
    args = [str(root), "--spec-version", version, "-q", "-o", "-"]
    cli = CliRunner().invoke(gerion_cbom.app, args)
    assert cli.exit_code == 0, cli.output
    api = gerion_cbom.scan_directory(str(root), spec_version=version)
    for document in (cli.stdout, api):
        assert JsonStrictValidator(schema).validate_str(document) is None
    bom = normalized_report(api)
    assert normalized_report(cli.stdout) == bom
    assert bom["specVersion"] == version
    components = bom["components"]
    assert any(c["type"] == "library" for c in components)
    assert {occ["location"] for c in components for occ in c["evidence"]["occurrences"]} == {
        "keys.py"
    }
    properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert (
        properties["gerion:cbom:files-scanned"],
        properties["gerion:cbom:files-failed"],
        properties["gerion:cbom:walk-errors"],
    ) == ("1", "1", "0")
    assert "broken.py" in properties["gerion:cbom:scan-error"]

    algorithms = {
        c["evidence"]["occurrences"][0]["line"]: c["bom-ref"]
        for c in components
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    edges = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
    provides = {d["ref"]: d.get("provides", []) for d in bom["dependencies"]}
    keys = [
        c
        for c in components
        if c.get("cryptoProperties", {}).get("assetType") == "related-crypto-material"
    ]
    assert len(keys) == 2
    for key in keys:
        parent = algorithms[key["evidence"]["occurrences"][0]["line"]]
        assert edges[key["bom-ref"]] == [parent]
        material = key["cryptoProperties"]["relatedCryptoMaterialProperties"]
        assert material["algorithmRef"] == parent
        if version == "1.7":
            assert material["relatedCryptographicAssets"] == [{"type": "algorithm", "ref": parent}]
        else:
            assert "relatedCryptographicAssets" not in material
    assert set(provides["pkg:pypi/cryptography"]) == set(algorithms.values())


def test_invalid_inputs(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match=r"Supported CycloneDX versions are 1\.6 and 1\.7"):
        gerion_cbom.scan_directory(str(tmp_path), spec_version="2")
    with pytest.raises(ValueError, match="Unknown language: cobol"):
        gerion_cbom.scan_code_str("", "cobol")
    output = tmp_path / "report.json"
    result = CliRunner().invoke(
        gerion_cbom.app, [str(tmp_path), "--spec-version", "2", "-o", str(output)]
    )
    assert result.exit_code == 2
    assert not output.exists()


def test_default_exports_match_explicit_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GERION_CBOM_OUTPUT", raising=False)
    monkeypatch.delenv("GERION_CBOM_SPEC_VERSION", raising=False)
    source = str(KEYS)
    result = CliRunner().invoke(gerion_cbom.app, [source])
    assert result.exit_code == 0, result.output
    explicit = normalized_report(gerion_cbom.scan_directory(source, spec_version="1.7"))
    assert (
        normalized_report(Path("cbom.json").read_text())
        == normalized_report(gerion_cbom.scan_directory(source))
        == explicit
    )
    assert {
        occ["location"] for c in explicit["components"] for occ in c["evidence"]["occurrences"]
    } == {"keys.py"}


def test_relative_locations_across_input_forms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = tmp_path / "fixture"
    pkg = fixture / "pkg"
    pkg.mkdir(parents=True)
    target = pkg / "keys.py"
    target.write_bytes(KEYS.read_bytes())

    abs_bom = normalized_report(gerion_cbom.scan_directory(str(fixture)))

    monkeypatch.chdir(tmp_path)
    rel_bom = normalized_report(gerion_cbom.scan_directory("fixture"))
    dot_rel_bom = normalized_report(gerion_cbom.scan_directory("./fixture"))

    monkeypatch.chdir(fixture)
    dot_bom = normalized_report(gerion_cbom.scan_directory("."))

    assert abs_bom == rel_bom == dot_rel_bom == dot_bom
    locations = {
        occ["location"] for c in abs_bom["components"] for occ in c["evidence"]["occurrences"]
    }
    assert locations == {"pkg/keys.py"}
    for loc in locations:
        assert not loc.startswith("/")
        assert not loc.startswith("./")
        assert "\\" not in loc

    single_bom = normalized_report(gerion_cbom.scan_directory(str(target)))
    single_locations = {
        occ["location"] for c in single_bom["components"] for occ in c["evidence"]["occurrences"]
    }
    assert single_locations == {"keys.py"}
