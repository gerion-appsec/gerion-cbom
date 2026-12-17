"""Regenerate the expected verdicts with the reference Rego interpreter.

    python tests/fixtures/policy/expected.py

Writes ``<name>.verdicts.json`` next to each ``<name>.cbom.json`` using
``opa eval`` (OPA 1.23.3, set OPA to choose the binary). The CLI test and the
viewer test compare their Wasm evaluation of ``policy.wasm`` with these files,
so the interpreter, wasmtime and the browser SDK must all agree.
"""

import json
import os
import subprocess
from pathlib import Path

FIXTURES = Path(__file__).parent
POLICIES = FIXTURES.parents[2] / "policies"


def evaluate(cbom: Path, query: str) -> list[dict]:
    completed = subprocess.run(
        [os.environ.get("OPA", "opa"), "eval", "--format", "json", "-d", str(POLICIES)]
        + ["-i", str(cbom), query],
        capture_output=True,
        text=True,
        check=True,
    )
    result = json.loads(completed.stdout)["result"][0]["expressions"][0]["value"]
    return sorted(result, key=lambda entry: entry["index"])


def main() -> None:
    for cbom in sorted(FIXTURES.glob("*.cbom.json")):
        expected = {
            "verdicts": evaluate(cbom, "data.policies.quantum_safe.verdicts"),
            "deny": evaluate(cbom, "data.policies.quantum_safe.deny"),
        }
        target = cbom.with_name(cbom.name.removesuffix(".cbom.json") + ".verdicts.json")
        target.write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {target.name}")


if __name__ == "__main__":
    main()
