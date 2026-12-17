# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Policy verdicts for ``gerion-cbom check`` in text, JSON and SARIF form.

The CBOM is only read. Verdicts come from :mod:`gerion_cbom.policy`.
"""

import json
import re
from collections import Counter
from importlib.metadata import version
from pathlib import Path
from typing import Any

from .policy import DENY_ENTRYPOINT, VERDICTS_ENTRYPOINT, PolicyReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
RULES = {
    "classical_weakness": (
        "Classically weak algorithm",
        (
            "Broken today, without a quantum computer: MD5, SHA-1, DES, triple DES, RC2, RC4, "
            "Blowfish, RSA, DSA or DH keys under 2048 bits, elliptic curves under 224 bits, or a "
            "non-cryptographic random number generator. Replace it first."
        ),
    ),
    "asymmetric_quantum_safe": (
        "Quantum-vulnerable algorithm",
        (
            "Classical public-key algorithms (RSA, DSA, DH, elliptic curves) are broken by a "
            "cryptographically relevant quantum computer. Plan a migration to ML-KEM, ML-DSA "
            "or SLH-DSA."
        ),
    ),
    "nist_ir_8547": (
        "Algorithm outside NIST IR 8547 transition criteria",
        (
            "Under NIST IR 8547 (Final, October 27, 2026), approved quantum-vulnerable public-key "
            "algorithms are deprecated after 2030 and disallowed after 2035, and 112-bit symmetric "
            "or hash parameters are deprecated after 2030."
        ),
    ),
    "cnsa_2_0": (
        "Algorithm below NSA CNSA 2.0 parameters",
        (
            "NSA CNSA 2.0 (U/OO/194427-22) requires ML-KEM-1024, ML-DSA-87, LMS/XMSS for "
            "software/firmware signing, AES-256, and SHA-384 or SHA-512."
        ),
    ),
    "linked_algorithm": (
        "Material or certificate of a weak or quantum-vulnerable algorithm",
        "Keys and certificates inherit the verdict of the algorithm they are linked to.",
    ),
}


class CbomError(ValueError):
    """The input is not a CycloneDX JSON document."""


def load_cbom(path: Path) -> dict[str, Any]:
    """Read a CycloneDX JSON document without modifying it.

    Args:
        path: The JSON file.

    Returns:
        The decoded document.

    Raises:
        CbomError: If the file is not valid JSON or not a CycloneDX document.
    """
    try:
        document = json.loads(path.read_bytes())
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CbomError(f"'{path}' is not valid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise CbomError(f"'{path}' is not a CycloneDX document (bomFormat must be 'CycloneDX').")
    if not isinstance(document.get("components", []), list):
        raise CbomError(f"'{path}' has a 'components' value that is not a list.")
    return document


def printable(value: Any) -> str:
    """Render a CBOM value as one line without terminal control characters.

    Args:
        value: Any value of the document.

    Returns:
        Its string form with each control character replaced by ``?``.
    """
    return CONTROL_CHARACTERS.sub("?", str(value))


def component_at(bom: dict[str, Any], index: int) -> dict[str, Any]:
    """Return the component at ``index``, or an empty mapping when it is not an object."""
    component = bom.get("components", [])[index]
    return component if isinstance(component, dict) else {}


def asset_type(component: dict[str, Any]) -> str:
    """Return the ``assetType`` of a component, falling back to its CycloneDX ``type``."""
    properties = component.get("cryptoProperties")
    if isinstance(properties, dict):
        kind = properties.get("assetType")
        if isinstance(kind, str):
            return kind
    return str(component.get("type", "unknown"))


def verdict_rows(
    bom: dict[str, Any], report: PolicyReport, *, include_profile: bool = False
) -> list[dict[str, Any]]:
    """Join each verdict with the component's name and type.

    Args:
        bom: The CycloneDX document.
        report: The policy report of the document.
        include_profile: Add the deadline and requirement of each verdict.

    Returns:
        One row per verdict, in verdict order.
    """
    denied = {entry["index"] for entry in report.denied}
    rows = []
    for verdict in report.verdicts:
        component = component_at(bom, verdict["index"])
        row: dict[str, Any] = {
            "index": verdict["index"],
            "bom-ref": verdict["bom-ref"],
            "name": component.get("name"),
            "assetType": asset_type(component),
            "result": verdict["result"],
            "rule": verdict["rule"],
            "reason": verdict["reason"],
            "denied": verdict["index"] in denied,
        }
        if include_profile:
            row["deadline"] = verdict.get("deadline")
            row["requirement"] = verdict.get("requirement", "")
        rows.append(row)
    return rows


def summary(report: PolicyReport) -> dict[str, Any]:
    """Count the evaluated and denied assets and the verdicts by result."""
    results = Counter(verdict["result"] for verdict in report.verdicts)
    return {
        "assets": len(report.verdicts),
        "denied": len(report.denied),
        "results": dict(sorted(results.items())),
    }


def _profile_header(report: PolicyReport) -> str:
    parts = [f"Profile: {report.profile}"]
    if report.cnsa_category is not None:
        parts.append(f"category: {report.cnsa_category}")
    if report.fail_before is not None:
        parts.append(f"fail-before: {report.fail_before}")
    return "  ".join(parts)


def render_text(bom: dict[str, Any], report: PolicyReport, *, include_profile: bool = False) -> str:
    """Render the verdicts as aligned text lines followed by a summary.

    Args:
        bom: The CycloneDX document.
        report: The policy report of the document.
        include_profile: Add the profile header, deadlines and requirements.

    Returns:
        The report text, without a trailing newline.
    """
    rows = verdict_rows(bom, report, include_profile=include_profile)
    if include_profile:
        lines = [_profile_header(report)]
        for row in rows:
            deadline = row.get("deadline")
            deadline_text = f"deadline {deadline}" if deadline is not None else "—"
            requirement = row.get("requirement") or ""
            detail = f"{requirement} ({row['reason']})" if requirement else row["reason"]
            lines.append(
                f"{row['result']:<18}  {deadline_text:<13}  {row['assetType']:<23}  {printable(row['name'])} — {detail}"
            )
    else:
        lines = [
            f"{row['result']:<18}  {row['assetType']:<23}  {printable(row['name'])} — {row['reason']}"
            for row in rows
        ]
    totals = summary(report)
    counts = ", ".join(f"{count} {result}" for result, count in totals["results"].items())
    lines.append("")
    lines.append(f"{totals['assets']} assets evaluated" + (f": {counts}." if counts else "."))
    lines.append(
        f"Policy denies {totals['denied']} asset{'s' if totals['denied'] != 1 else ''}."
        if totals["denied"]
        else "Policy denies no asset."
    )
    return "\n".join(lines)


def render_json(
    path: Path, bom: dict[str, Any], report: PolicyReport, *, include_profile: bool = False
) -> str:
    """Render the verdicts, the summary and the policy digest as a JSON document.

    Args:
        path: The CBOM file, recorded in the report.
        bom: The CycloneDX document.
        report: The policy report of the document.
        include_profile: Add the profile fields and each verdict's deadline.

    Returns:
        The JSON text.
    """
    policy_meta: dict[str, Any] = {
        "sha256": report.policy_sha256,
        "entrypoints": [VERDICTS_ENTRYPOINT, DENY_ENTRYPOINT],
    }
    if include_profile:
        policy_meta["profile"] = report.profile
        if report.cnsa_category is not None:
            policy_meta["cnsaCategory"] = report.cnsa_category
        if report.fail_before is not None:
            policy_meta["failBefore"] = report.fail_before
    document = {
        "cbom": str(path),
        "policy": policy_meta,
        "summary": summary(report),
        "verdicts": verdict_rows(bom, report, include_profile=include_profile),
    }
    return json.dumps(document, indent=2, ensure_ascii=False)


def sarif_locations(component: dict[str, Any], cbom_path: Path) -> list[dict[str, Any]]:
    """One SARIF location per distinct occurrence file and line."""
    evidence = component.get("evidence")
    occurrences = evidence.get("occurrences", []) if isinstance(evidence, dict) else []
    seen: set[tuple[str, int | None]] = set()
    locations = []
    for occurrence in occurrences:
        if not isinstance(occurrence, dict) or not isinstance(occurrence.get("location"), str):
            continue
        line = occurrence.get("line")
        line = line if isinstance(line, int) and line >= 1 else None
        key = (occurrence["location"], line)
        if key in seen:
            continue
        seen.add(key)
        physical: dict[str, Any] = {
            "artifactLocation": {"uri": occurrence["location"], "uriBaseId": "%SRCROOT%"}
        }
        if line is not None:
            physical["region"] = {"startLine": line}
        locations.append({"physicalLocation": physical})
    if not locations:
        locations.append({"physicalLocation": {"artifactLocation": {"uri": cbom_path.as_posix()}}})
    return locations


def sarif_rule(rule_id: str) -> dict[str, Any]:
    """Describe a policy rule as a SARIF ``reportingDescriptor``."""
    name, description = RULES.get(rule_id, (rule_id, f"Asset denied by policy rule {rule_id}."))
    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": name},
        "fullDescription": {"text": description},
        "defaultConfiguration": {"level": "error"},
    }


DENIED_RESULTS = {
    "weak": "is broken today (classically weak)",
    "quantum-vulnerable": "is quantum-vulnerable",
}


def render_sarif(
    path: Path, bom: dict[str, Any], report: PolicyReport, *, include_profile: bool = False
) -> str:
    """Render the denied assets as a SARIF 2.1.0 log.

    Args:
        path: The CBOM file, used when a component has no source location.
        bom: The CycloneDX document.
        report: The policy report of the document.
        include_profile: Add the profile, deadline and requirement to each result.

    Returns:
        The SARIF JSON text.
    """
    rule_ids = sorted({entry["rule"] for entry in report.denied})
    verdict_of = {verdict["index"]: verdict for verdict in report.verdicts}
    results = []
    for entry in report.denied:
        component = component_at(bom, entry["index"])
        name = printable(component.get("name", "unnamed asset"))
        verdict = verdict_of.get(entry["index"], {})
        result_code = verdict.get("result", "")
        status = DENIED_RESULTS.get(result_code, f"is denied ({result_code})")
        deadline = verdict.get("deadline")
        requirement = verdict.get("requirement", "")
        if include_profile:
            deadline_suffix = f" (deadline {deadline})" if deadline is not None else ""
            req_suffix = f" {requirement}." if requirement else ""
            message_text = f"{name} {status}{deadline_suffix}. {entry['reason']}.{req_suffix}"
        else:
            message_text = f"{name} {status}. {entry['reason']}."
        properties: dict[str, Any] = {"assetType": asset_type(component)}
        if include_profile:
            properties["profile"] = report.profile
            if deadline is not None:
                properties["deadline"] = deadline
            if requirement:
                properties["requirement"] = requirement
        result: dict[str, Any] = {
            "ruleId": entry["rule"],
            "ruleIndex": rule_ids.index(entry["rule"]),
            "level": "error",
            "message": {"text": message_text},
            "locations": sarif_locations(component, path),
            "properties": properties,
        }
        if entry["bom-ref"] is not None:
            result["partialFingerprints"] = {"gerionCbomBomRef/v1": str(entry["bom-ref"])}
            result["properties"]["bom-ref"] = entry["bom-ref"]
        results.append(result)
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "gerion-cbom",
                "version": version("gerion-cbom"),
                "rules": [sarif_rule(rule_id) for rule_id in rule_ids],
            }
        },
        "results": results,
    }
    if include_profile:
        run_props: dict[str, Any] = {"profile": report.profile}
        if report.cnsa_category is not None:
            run_props["cnsaCategory"] = report.cnsa_category
        if report.fail_before is not None:
            run_props["failBefore"] = report.fail_before
        run["properties"] = run_props
    document = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)
