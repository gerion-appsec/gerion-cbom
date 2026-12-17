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

The tests cover the cases someone thought of. Before merging a change to detection or export, compare the full output with the one from `develop`.

Get the public detection fixtures of [Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography) (Hyperion), and build `develop` beside your branch:

```bash
git clone --branch 1.7.0 --depth 1 https://github.com/cbomkit/sonar-cryptography.git ~/.cache/gerion-cbom/hyperion
git worktree add ../cbom-develop develop
(cd ../cbom-develop && uv sync --locked --extra dev)
```

**Did anything change?** Record the output of both builds over the same files and compare them:

```bash
.venv/bin/python benchmarks/golden.py record before --python ../cbom-develop/.venv/bin/python
.venv/bin/python benchmarks/golden.py record after
.venv/bin/python benchmarks/golden.py compare before after
```

Add `--project DIR` to both recordings to include a real project.

A refactor must give identical output. For any other change, explain every difference.

**Is detection still as good?** Score both builds against the annotations in the fixtures:

```bash
../cbom-develop/.venv/bin/python benchmarks/hyperion.py ~/.cache/gerion-cbom/hyperion /tmp/before.json
.venv/bin/python benchmarks/hyperion.py ~/.cache/gerion-cbom/hyperion /tmp/after.json
```

No figure may go down. The default is CycloneDX 1.6: repeat with `--spec-version 1.7`. The fixtures are short examples of crypto APIs: they show that detection did not get worse, not how well it does on real projects. Do not add a rule only to raise the score.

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
