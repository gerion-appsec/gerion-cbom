# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Acceptance rows "Same verdicts" and "Check in CI" for ``gerion-cbom check``."""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import gerion_cbom
import jsonschema
import pytest
from gerion_cbom.policy import evaluate_bom, policy_wasm
from typer.testing import CliRunner

FIXTURES = Path(__file__).parent / "fixtures"
POLICY_FIXTURES = sorted((FIXTURES / "policy").glob("*.cbom.json"))
SARIF_SCHEMA = json.loads((FIXTURES / "sarif-2.1.0-subset.schema.json").read_text())
VIEWER_HTML = Path(__file__).parents[1] / "viewer" / "dist" / "gerion-cbom-viewer.html"
POLICIES = Path(__file__).parents[1] / "policies"


def expected_for(cbom: Path) -> dict[str, Any]:
    name = cbom.name.removesuffix(".cbom.json") + ".verdicts.json"
    return json.loads(cbom.with_name(name).read_text())


def check(*args: str) -> Any:
    return CliRunner().invoke(gerion_cbom.app, ["check", *args])


@pytest.mark.parametrize("cbom", POLICY_FIXTURES, ids=lambda path: path.name)
def test_wasm_verdicts_equal_the_rego_interpreter(cbom: Path) -> None:
    expected = expected_for(cbom)
    report = evaluate_bom(json.loads(cbom.read_text()))
    assert sorted(report.verdicts, key=lambda entry: entry["index"]) == expected["verdicts"]
    assert sorted(report.denied, key=lambda entry: entry["index"]) == expected["deny"]

    result = check(str(cbom), "--format", "json")
    document = json.loads(result.stdout)
    keys = ("index", "bom-ref", "result", "rule", "reason")
    assert [{key: entry[key] for key in keys} for entry in document["verdicts"]] == [
        {key: entry[key] for key in keys} for entry in expected["verdicts"]
    ]
    denied = {entry["index"] for entry in expected["deny"]}
    assert [entry["index"] for entry in document["verdicts"] if entry["denied"]] == sorted(denied)
    assert document["summary"]["denied"] == len(denied)


def test_viewer_embeds_the_same_policy_wasm() -> None:
    document = json.loads(check(str(POLICY_FIXTURES[0]), "-f", "json").stdout)
    assert document["policy"]["sha256"] == hashlib.sha256(policy_wasm()).hexdigest()
    assert document["policy"]["entrypoints"] == [
        "policies/quantum_safe/verdicts",
        "policies/quantum_safe/deny",
    ]
    assert base64.b64encode(policy_wasm()).decode() in VIEWER_HTML.read_text()


def weak_generator_names() -> list[str]:
    """The generator names the Rego rates weak: its name set and one ``random.*`` function."""
    rego = (POLICIES / "quantum_safe.rego").read_text(encoding="utf-8")
    match = re.search(r"^weak_random_names := \{(?P<names>[^}]*)\}", rego, re.MULTILINE)
    assert match is not None, "weak_random_names is not a one-line set in quantum_safe.rego"
    return [*re.findall(r'"([^"]+)"', match["names"]), "random.random"]


def generator_bom(names: list[str]) -> dict[str, Any]:
    """A BOM with one generator component per name, shaped as the scanner writes it."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "bom-ref": f"crypto/algorithm/{name.lower()}",
                "type": "cryptographic-asset",
                "name": name,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "other", "cryptoFunctions": ["generate"]},
                },
            }
            for name in names
        ],
    }


def test_packaged_wasm_rates_every_weak_generator_weak() -> None:
    # A stale policy.wasm once rated kotlin.random.Random `unknown` while the Rego said `weak`.
    names = weak_generator_names()
    assert "KOTLIN.RANDOM.RANDOM" in names
    report = evaluate_bom(generator_bom(names))
    results = {names[entry["index"]]: entry["result"] for entry in report.verdicts}
    assert results == dict.fromkeys(names, "weak")


@pytest.mark.skipif(shutil.which(os.environ.get("OPA", "opa")) is None, reason="needs opa")
def test_packaged_wasm_agrees_with_opa_eval_on_weak_generators(tmp_path: Path) -> None:
    bom = generator_bom(weak_generator_names())
    cbom = tmp_path / "generators.cbom.json"
    cbom.write_text(json.dumps(bom), encoding="utf-8")
    report = evaluate_bom(bom)
    for rule, wasm_result in (("verdicts", report.verdicts), ("deny", report.denied)):
        query = f"data.policies.quantum_safe.{rule}"
        opa = os.environ.get("OPA", "opa")
        completed = subprocess.run(
            [opa, "eval", "--format", "json", "-d", str(POLICIES), "-i", str(cbom), query],
            capture_output=True,
            text=True,
            check=True,
        )
        rego = json.loads(completed.stdout)["result"][0]["expressions"][0]["value"]

        def by_index(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return sorted(entries, key=lambda entry: entry["index"])

        assert by_index(wasm_result) == by_index(rego)


@pytest.mark.parametrize(
    ("fixture", "exit_code"),
    [("clean.cbom.json", 0), ("mixed.cbom.json", 4), ("demo-v1.cbom.json", 4)],
)
@pytest.mark.parametrize("report_format", ["text", "json", "sarif"])
def test_exit_code_reports_denials_and_input_is_untouched(
    fixture: str, exit_code: int, report_format: str, tmp_path: Path
) -> None:
    cbom = tmp_path / fixture
    cbom.write_bytes((FIXTURES / "policy" / fixture).read_bytes())
    before = cbom.read_bytes()
    report = tmp_path / "report.out"
    result = check(str(cbom), "--format", report_format, "-o", str(report))
    assert result.exit_code == exit_code, result.output
    assert cbom.read_bytes() == before
    assert report.stat().st_size > 0


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b'{"bomFormat": ', "not valid JSON"),
        (b'{"bomFormat": "SPDX", "components": []}', "CycloneDX"),
        (b'{"bomFormat": "CycloneDX", "components": {}}', "components"),
        (b"\xff\xfe", "not valid"),
    ],
)
def test_invalid_input_exits_1_without_touching_it(
    content: bytes, message: str, tmp_path: Path
) -> None:
    cbom = tmp_path / "input.json"
    cbom.write_bytes(content)
    result = check(str(cbom))
    assert result.exit_code == 1
    assert message in result.output
    assert cbom.read_bytes() == content


def test_missing_input_and_overwriting_the_input_exit_1(tmp_path: Path) -> None:
    assert check(str(tmp_path / "missing.json")).exit_code == 1
    cbom = tmp_path / "clean.cbom.json"
    cbom.write_bytes((FIXTURES / "policy" / "clean.cbom.json").read_bytes())
    before = cbom.read_bytes()
    result = check(str(cbom), "-o", str(cbom))
    assert result.exit_code == 1
    assert cbom.read_bytes() == before


def test_text_report_names_each_denied_asset() -> None:
    result = check(str(FIXTURES / "policy" / "demo-v1.cbom.json"))
    assert result.exit_code == 4
    assert "quantum-vulnerable" in result.stdout
    assert "RSA-2048" in result.stdout
    assert "weak" in result.stdout and "MD5" in result.stdout
    assert result.stdout.endswith("Policy denies 5 assets.\n")


def test_weak_assets_are_denied_as_broken_today() -> None:
    result = check(str(FIXTURES / "policy" / "demo-v1.cbom.json"), "--format", "sarif")
    assert result.exit_code == 4
    run = json.loads(result.stdout)["runs"][0]
    messages = {item["ruleId"]: item["message"]["text"] for item in run["results"]}
    assert "classical_weakness" in [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert "is broken today (classically weak)" in messages["classical_weakness"]
    assert "is quantum-vulnerable" in messages["asymmetric_quantum_safe"]


def test_sarif_validates_and_locates_every_occurrence() -> None:
    cbom = FIXTURES / "policy" / "mixed.cbom.json"
    bom = json.loads(cbom.read_text())
    result = check(str(cbom), "--format", "sarif")
    assert result.exit_code == 4
    sarif = json.loads(result.stdout)
    jsonschema.validate(sarif, SARIF_SCHEMA)
    run = sarif["runs"][0]
    rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    denied = expected_for(cbom)["deny"]
    assert len(run["results"]) == len(denied)
    for entry, sarif_result in zip(denied, run["results"], strict=True):
        assert rule_ids[sarif_result["ruleIndex"]] == sarif_result["ruleId"] == entry["rule"]
        assert sarif_result["level"] == "error"
        occurrences = bom["components"][entry["index"]].get("evidence", {}).get("occurrences", [])
        expected = {(item["location"], item.get("line")) for item in occurrences}
        located = {
            (
                location["physicalLocation"]["artifactLocation"]["uri"],
                location["physicalLocation"].get("region", {}).get("startLine"),
            )
            for location in sarif_result["locations"]
        }
        if expected:
            assert located == expected
            assert len(sarif_result["locations"]) == len(expected)
        else:
            assert sarif_result["locations"] == [
                {"physicalLocation": {"artifactLocation": {"uri": cbom.as_posix()}}}
            ]


def test_evaluate_bom_validates_profile_options_and_ignores_bom_smuggling() -> None:
    smuggled = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "profile": "cnsa-2.0",
        "fail_before": 1999,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "aes-128",
                "name": "AES-128-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "ae", "parameterSetIdentifier": "128"},
                },
            }
        ],
    }
    report = evaluate_bom(smuggled)
    assert report.profile == "default"
    assert report.verdicts[0]["result"] == "na"
    assert smuggled["profile"] == "cnsa-2.0"  # input dict was not mutated

    with pytest.raises(ValueError, match="Unknown policy profile"):
        evaluate_bom(smuggled, profile="not-a-profile")
    with pytest.raises(ValueError, match=r"cnsa-2\.0"):
        evaluate_bom(smuggled, profile="nist-ir-8547", cnsa_category="operating-systems")
    with pytest.raises(ValueError, match=r"Unknown CNSA 2\.0 category"):
        evaluate_bom(smuggled, profile="cnsa-2.0", cnsa_category="unknown-category")
