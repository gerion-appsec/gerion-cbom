# Testing

```bash
scripts/check.sh quick    # Rust and Python
scripts/check.sh          # also the Rust docs, the policy and the viewer
```

## Where a test goes

| To prove | Write it in |
| --- | --- |
| That an API is detected in a snippet | `tests/test_detection.py`, `tests/test_semantic.py`, `tests/test_kotlin.py` |
| That a value is followed | `tests/test_value_tracking.py`, `tests/test_python_project.py` |
| How findings become components | `tests/test_cbom_export.py`, `tests/test_unique_assets.py` |
| Keys, certificates and configuration files | `tests/test_material.py` |
| A command or option | `tests/test_cli.py` |
| A verdict | `policies/quantum_safe_test.rego`, `tests/test_check.py` |
| An internal rule of the Rust core | A `#[cfg(test)]` module next to the code |

A snippet is enough for most detection tests:

```python
import json
import gerion_cbom

findings = json.loads(gerion_cbom.scan_code_str("import hashlib\nhashlib.md5()\n", "python"))
assert "MD5" in [f["name"] for f in findings]
```

Test what must **not** be reported too: a project class with the same name, a mock, a value that cannot be known.

Documentation is tested as well. `tests/test_docs.py` checks links, options, named files and the sample in the agent guide.

## Compare two builds

The tests cover the cases someone thought of. Before merging a change to detection or export, run the [benchmarks](benchmarks.md):

- `scripts/check.sh` checks every marker of the Sonar Cryptography fixtures against the committed baseline.
- [`compare_builds.py`](benchmarks.md#compare-two-builds) compares the full output of your branch with `develop`. A refactor must give identical output; for any other change, explain every difference.

## Check a real project

Scan one that uses the API you changed, read the result, and validate it in both versions:

```bash
gerion-cbom /path/to/project -o /tmp/project.cbom.json
python - <<'PYTHON'
from pathlib import Path
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

error = JsonStrictValidator(SchemaVersion.V1_7).validate_str(Path("/tmp/project.cbom.json").read_text())
assert error is None, str(error)
PYTHON
```

For 1.6, add `--spec-version 1.6` to the scan and use `SchemaVersion.V1_6`.
