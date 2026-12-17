# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

import json
import re
from importlib.metadata import version
from pathlib import Path

import gerion_cbom
import jsonschema
import pytest
from typer.testing import CliRunner


def test_version_without_target() -> None:
    result = CliRunner().invoke(gerion_cbom.app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"gerion-cbom {version('gerion-cbom')}"


def test_stdout_is_json_and_flags_override_environment(tmp_path: Path) -> None:
    source = tmp_path / "demo.py"
    source.write_text("hashlib.sha256()")
    output = tmp_path / "subdir" / "report.json"
    env = {"GERION_CBOM_OUTPUT": str(output), "GERION_CBOM_SPEC_VERSION": "1.6"}
    runner = CliRunner()
    result = runner.invoke(gerion_cbom.app, [str(source), "-q"], env=env)
    assert result.exit_code == 0, result.output
    assert result.output == ""
    assert json.loads(output.read_text())["specVersion"] == "1.6"
    result = runner.invoke(
        gerion_cbom.app, [str(source), "-o", "-", "--spec-version", "1.7"], env=env
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["specVersion"] == "1.7"
    assert "Files scanned: 1" in result.stderr


def test_partial_strict_mode_retains_json_and_diagnostics(tmp_path: Path) -> None:
    (tmp_path / "bad.py").write_bytes(b"\xff")
    result = CliRunner().invoke(
        gerion_cbom.app, [str(tmp_path), "-o", "-", "-q", "--fail-on-partial"]
    )
    assert result.exit_code == 3, result.output
    assert json.loads(result.stdout)["components"] == []
    assert "bad.py" in result.stderr


def test_usage_error_and_output_collision_preserve_input(tmp_path: Path) -> None:
    source = tmp_path / "demo.py"
    source.write_text("hashlib.sha256()")
    runner = CliRunner()
    assert runner.invoke(gerion_cbom.app, [str(source), "--spec-version", "2"]).exit_code == 2
    collision = runner.invoke(gerion_cbom.app, [str(source), "-o", str(source)])
    assert collision.exit_code == 1
    assert "destination" in collision.stderr
    assert source.read_text() == "hashlib.sha256()"


def test_failed_write_preserves_previous_report(tmp_path: Path, monkeypatch) -> None:
    source = tmp_path / "demo.py"
    source.write_text("hashlib.sha256()")
    output = tmp_path / "report.json"
    output.write_text("previous report")

    def fail_write(path: Path, *args, **kwargs) -> int:
        with path.open("w") as stream:
            stream.write("{")
        raise OSError("disk full")

    monkeypatch.setattr(Path, "write_text", fail_write)
    result = CliRunner().invoke(gerion_cbom.app, [str(source), "-o", str(output)])
    assert result.exit_code == 1
    assert "disk full" in result.stderr
    assert output.read_text() == "previous report"


def test_default_schema_is_1_7_and_name_option(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "hashlib.sha256(b'a')\n"
        "rsa.generate_private_key(65537, 2048)\n"
    )
    result = CliRunner().invoke(
        gerion_cbom.app, [str(tmp_path), "--name", "custom-app", "-o", "-", "-q"], env={}
    )
    assert result.exit_code == 0, result.output
    bom = json.loads(result.stdout)
    assert bom["specVersion"] == "1.7"
    assert bom["metadata"]["component"]["name"] == "custom-app"
    assert bom["metadata"]["component"]["bom-ref"] == "app:custom-app"
    assert any(c["type"] == "library" for c in bom["components"])
    assert json.loads(gerion_cbom.scan_directory(str(tmp_path)))["specVersion"] == "1.7"


def test_cbomkit_compat_is_removed(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import hashlib\nhashlib.sha256(b'a')\n")
    result = CliRunner().invoke(gerion_cbom.app, [str(tmp_path), "--cbomkit-compat", "-o", "-"])
    assert result.exit_code == 2
    plain_stderr = re.sub(r"\x1b\[[0-9;]*m", "", result.stderr)
    assert "--cbomkit-compat" in plain_stderr
    with pytest.raises(TypeError, match="cbomkit_compat"):
        gerion_cbom.scan_directory(str(tmp_path), cbomkit_compat=True)  # type: ignore[call-arg]


@pytest.mark.parametrize("version", ["1.6", "1.7"])
def test_no_unresolved_flag(tmp_path: Path, version: str) -> None:
    (tmp_path / "demo.py").write_text("import hashlib\nhashlib.new(name)\nhashlib.new('sha256')\n")
    runner = CliRunner()

    def names(*flags: str) -> set[str]:
        result = runner.invoke(
            gerion_cbom.app,
            [str(tmp_path), "-o", "-", "--spec-version", version, *flags],
        )
        assert result.exit_code == 0, result.output
        return {c["name"] for c in json.loads(result.stdout)["components"]}

    assert {"SHA-256", "unresolved-hash"} <= names()
    without = names("--no-unresolved")
    assert "SHA-256" in without
    assert "unresolved-hash" not in without


def _profile_cbom(path: Path) -> Path:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "rsa-2048",
                "name": "RSA-2048",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.1",
                    "algorithmProperties": {
                        "primitive": "pke",
                        "parameterSetIdentifier": "2048",
                        "classicalSecurityLevel": 112,
                        "nistQuantumSecurityLevel": 0,
                    },
                },
                "evidence": {"occurrences": [{"location": "app.py", "line": 10}]},
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "ecdsa-p256",
                "name": "ECDSA-P-256-SHA-256",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.10045.4.3.2",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "curve": "nist/P-256",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 0,
                    },
                },
                "evidence": {"occurrences": [{"location": "app.py", "line": 20}]},
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "aes-128",
                "name": "AES-128-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.1.6",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "128",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 1,
                    },
                },
                "evidence": {"occurrences": [{"location": "app.py", "line": 30}]},
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "aes-256",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.1.46",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "256",
                        "classicalSecurityLevel": 256,
                        "nistQuantumSecurityLevel": 5,
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "sha-256",
                "name": "SHA-256",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.2.1",
                    "algorithmProperties": {"primitive": "hash", "parameterSetIdentifier": "256"},
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "sha-384",
                "name": "SHA-384",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.2.2",
                    "algorithmProperties": {"primitive": "hash", "parameterSetIdentifier": "384"},
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "hyb-768",
                "name": "X25519MLKEM768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "key-agree"},
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "hyb-1024",
                "name": "SecP384r1MLKEM1024",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "key-agree"},
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "comp-sig-87",
                "name": "id-MLDSA87-ECDSA-P384-SHA512",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.3.6.1.5.5.7.6.49",
                    "algorithmProperties": {"primitive": "signature"},
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "ml-kem-1024",
                "name": "ML-KEM-1024",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.4.3",
                    "algorithmProperties": {"primitive": "kem", "nistQuantumSecurityLevel": 5},
                },
            },
        ],
    }
    target = path / "profile.cbom.json"
    target.write_text(json.dumps(bom), encoding="utf-8")
    return target


def test_check_without_profile_preserves_default_contract() -> None:
    fixtures = Path(__file__).parent / "fixtures" / "policy"
    runner = CliRunner()

    clean_text = runner.invoke(gerion_cbom.app, ["check", str(fixtures / "clean.cbom.json")])
    assert clean_text.exit_code == 0
    assert not clean_text.stdout.startswith("Profile:")
    assert "deadline" not in clean_text.stdout

    demo_json = runner.invoke(
        gerion_cbom.app, ["check", str(fixtures / "demo-v1.cbom.json"), "--format", "json"]
    )
    assert demo_json.exit_code == 4
    doc = json.loads(demo_json.stdout)
    assert set(doc["policy"].keys()) == {"sha256", "entrypoints"}
    for entry in doc["verdicts"]:
        assert set(entry.keys()) == {
            "index",
            "bom-ref",
            "name",
            "assetType",
            "result",
            "rule",
            "reason",
            "denied",
        }

    demo_sarif = runner.invoke(
        gerion_cbom.app, ["check", str(fixtures / "demo-v1.cbom.json"), "--format", "sarif"]
    )
    assert demo_sarif.exit_code == 4
    sarif_run = json.loads(demo_sarif.stdout)["runs"][0]
    assert "properties" not in sarif_run
    for result in sarif_run["results"]:
        assert "deadline" not in result["properties"]
        assert "profile" not in result["properties"]


def test_check_profiles_and_cnsa_category_across_formats(tmp_path: Path) -> None:
    sarif_schema = json.loads(
        (Path(__file__).parent / "fixtures" / "sarif-2.1.0-subset.schema.json").read_text()
    )
    cbom = _profile_cbom(tmp_path)
    runner = CliRunner()

    # Explicit default profile shows profile metadata and recognises hybrids.
    res_default = runner.invoke(
        gerion_cbom.app, ["check", str(cbom), "--profile", "default", "--format", "json"]
    )
    assert res_default.exit_code == 4
    doc_default = json.loads(res_default.stdout)
    assert doc_default["policy"]["profile"] == "default"
    by_ref = {v["bom-ref"]: v for v in doc_default["verdicts"]}
    assert by_ref["hyb-768"]["result"] == "quantum-safe"
    assert by_ref["hyb-1024"]["result"] == "quantum-safe"
    assert by_ref["comp-sig-87"]["result"] == "quantum-safe"
    assert by_ref["aes-128"]["result"] == "na"
    assert by_ref["rsa-2048"]["deadline"] is None

    # NIST IR 8547 profile (Final Oct 2026): public-key deadline 2030, AES-128 safe.
    res_nist_text = runner.invoke(
        gerion_cbom.app, ["check", str(cbom), "--profile", "nist-ir-8547"]
    )
    assert res_nist_text.exit_code == 4
    assert "Profile: nist-ir-8547" in res_nist_text.stdout
    assert "deadline 2030" in res_nist_text.stdout

    res_nist_json = runner.invoke(
        gerion_cbom.app, ["check", str(cbom), "--profile", "nist-ir-8547", "--format", "json"]
    )
    assert res_nist_json.exit_code == 4
    doc_nist = json.loads(res_nist_json.stdout)
    assert doc_nist["policy"]["profile"] == "nist-ir-8547"
    nist_by_ref = {v["bom-ref"]: v for v in doc_nist["verdicts"]}
    assert nist_by_ref["rsa-2048"]["deadline"] == 2030
    assert nist_by_ref["ecdsa-p256"]["deadline"] == 2030
    assert nist_by_ref["aes-128"]["result"] == "quantum-safe"
    assert nist_by_ref["aes-128"]["deadline"] is None
    assert nist_by_ref["hyb-768"]["result"] == "quantum-safe"

    # CNSA 2.0 profile (default category: web-browsers-servers-and-cloud-services -> PK 2033, sym 2030).
    res_cnsa = runner.invoke(
        gerion_cbom.app, ["check", str(cbom), "--profile", "cnsa-2.0", "--format", "json"]
    )
    assert res_cnsa.exit_code == 4
    doc_cnsa = json.loads(res_cnsa.stdout)
    assert doc_cnsa["policy"]["profile"] == "cnsa-2.0"
    assert doc_cnsa["policy"]["cnsaCategory"] == "web-browsers-servers-and-cloud-services"
    cnsa_by_ref = {v["bom-ref"]: v for v in doc_cnsa["verdicts"]}
    assert cnsa_by_ref["aes-128"]["result"] == "quantum-vulnerable"
    assert cnsa_by_ref["aes-128"]["deadline"] == 2030
    assert cnsa_by_ref["aes-128"]["reason"] == "below CNSA 2.0 parameters"
    assert cnsa_by_ref["sha-256"]["result"] == "quantum-vulnerable"
    assert cnsa_by_ref["sha-256"]["deadline"] == 2030
    assert cnsa_by_ref["rsa-2048"]["deadline"] == 2033
    assert cnsa_by_ref["hyb-768"]["result"] == "quantum-vulnerable"
    assert cnsa_by_ref["hyb-768"]["deadline"] == 2033
    assert cnsa_by_ref["hyb-1024"]["result"] == "quantum-safe"
    assert cnsa_by_ref["comp-sig-87"]["result"] == "quantum-safe"
    assert cnsa_by_ref["aes-256"]["result"] == "quantum-safe"
    assert cnsa_by_ref["sha-384"]["result"] == "quantum-safe"

    # CNSA 2.0 with software-and-firmware-signing category moves public-key deadline to 2030.
    res_fw = runner.invoke(
        gerion_cbom.app,
        [
            "check",
            str(cbom),
            "--profile",
            "cnsa-2.0",
            "--cnsa-category",
            "software-and-firmware-signing",
            "--format",
            "json",
        ],
    )
    assert res_fw.exit_code == 4
    doc_fw = json.loads(res_fw.stdout)
    assert doc_fw["policy"]["cnsaCategory"] == "software-and-firmware-signing"
    fw_by_ref = {v["bom-ref"]: v for v in doc_fw["verdicts"]}
    assert fw_by_ref["rsa-2048"]["deadline"] == 2030

    # SARIF output carries profile and deadlines and passes schema validation.
    res_sarif = runner.invoke(
        gerion_cbom.app, ["check", str(cbom), "--profile", "cnsa-2.0", "--format", "sarif"]
    )
    assert res_sarif.exit_code == 4
    sarif = json.loads(res_sarif.stdout)
    jsonschema.validate(sarif, sarif_schema)
    run = sarif["runs"][0]
    assert run["properties"]["profile"] == "cnsa-2.0"
    assert run["properties"]["cnsaCategory"] == "web-browsers-servers-and-cloud-services"
    by_sarif_ref = {r["properties"]["bom-ref"]: r for r in run["results"]}
    assert by_sarif_ref["aes-128"]["properties"]["deadline"] == 2030
    assert by_sarif_ref["rsa-2048"]["properties"]["deadline"] == 2033
    assert "deadline 2030" in by_sarif_ref["aes-128"]["message"]["text"]


def test_check_fail_before_and_option_validation(tmp_path: Path) -> None:
    cbom = _profile_cbom(tmp_path)
    runner = CliRunner()

    # Before 2030: nothing denied under CNSA 2.0.
    res_2029 = runner.invoke(
        gerion_cbom.app,
        ["check", str(cbom), "--profile", "cnsa-2.0", "--fail-before", "2029", "--format", "json"],
    )
    assert res_2029.exit_code == 0, res_2029.output
    assert json.loads(res_2029.stdout)["summary"]["denied"] == 0

    # At 2030: only AES-128 and SHA-256 (deadline 2030) are denied; RSA-2048 (2033) is not.
    res_2030 = runner.invoke(
        gerion_cbom.app,
        ["check", str(cbom), "--profile", "cnsa-2.0", "--fail-before", "2030", "--format", "json"],
    )
    assert res_2030.exit_code == 4
    doc_2030 = json.loads(res_2030.stdout)
    assert doc_2030["policy"]["failBefore"] == 2030
    denied_refs = {v["bom-ref"] for v in doc_2030["verdicts"] if v["denied"]}
    assert denied_refs == {"aes-128", "sha-256"}

    # At 2033: public-key algorithms (2033) are also denied.
    res_2033 = runner.invoke(
        gerion_cbom.app,
        ["check", str(cbom), "--profile", "cnsa-2.0", "--fail-before", "2033", "--format", "json"],
    )
    assert res_2033.exit_code == 4
    denied_2033 = {v["bom-ref"] for v in json.loads(res_2033.stdout)["verdicts"] if v["denied"]}
    assert {"aes-128", "sha-256", "rsa-2048", "ecdsa-p256", "hyb-768"} == denied_2033

    # --cnsa-category is rejected outside --profile cnsa-2.0, and unknown profiles exit 2.
    bad_cat = runner.invoke(
        gerion_cbom.app,
        ["check", str(cbom), "--profile", "nist-ir-8547", "--cnsa-category", "operating-systems"],
    )
    assert bad_cat.exit_code == 2
    bad_profile = runner.invoke(gerion_cbom.app, ["check", str(cbom), "--profile", "unknown"])
    assert bad_profile.exit_code == 2
