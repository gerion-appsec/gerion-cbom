# Python and Rust API

## Python

```python
import json
import gerion_cbom

bom = json.loads(gerion_cbom.scan_directory("/path/to/project"))
report = gerion_cbom.policy.evaluate_bom(bom, profile="nist-ir-8547")
for verdict in report.verdicts:
    component = bom["components"][verdict["index"]]
    print(verdict["result"], component["name"], verdict["deadline"])
```

| Function | Result |
| --- | --- |
| `scan_directory(path, *, spec_version="1.7", name=None, emit_unresolved=True, scan_material=True)` | The BOM as a JSON string, for a file or directory. `RuntimeError` for an unsupported version. |
| `scan_code_str(code, lang)` | A JSON array with one finding per occurrence, for source text. `lang` is `java`, `kotlin` or `python`; `ValueError` for any other. Only that text is analysed: no other files, manifests or key material. |
| `policy.evaluate_bom(bom, *, profile="default", cnsa_category=None, fail_before=None)` | A report with the lists `verdicts` and `denied`. Each verdict has `index`, `bom-ref`, `result`, `rule`, `reason`, `deadline` and `requirement`; `index` is the position in `components`. To test for denial, compare the `index` values in `denied`. `ValueError` for an invalid profile, category or year. |

`emit_unresolved=False` and `scan_material=False` match the CLI's `--no-unresolved` and `--no-material`.

`scan_directory` does not raise for a path that does not exist: it returns a BOM whose `gerion:cbom:walk-errors` is not zero. Check [scan coverage](cbom-format.md#scan-coverage) before trusting an empty result.

## Rust

The crate is `gerion-cbom-core`.

| Item | Use |
| --- | --- |
| `scan_with_options(path, ScanOptions)` | Scan a file or directory into a `Bom`. |
| `execute_scan(path)` | The same with `ScanOptions::default()`. |
| `ScanOptions { version, name, vcs, emit_unresolved, scan_material }` | Defaults: CycloneDX 1.7, no name, no repository, both switches on. |
| `VcsReference { url, commit }` | Repository and commit recorded in `metadata.component`. |
| `collect_findings(path)`, `collect_findings_with(path, scan_material)` | Findings and `ScanCoverage`, before export. |
| `export_bom(findings, coverage, options)` | Build a `Bom` from findings. |

Run `cargo doc --open --no-deps -p gerion-cbom-core` for the full API.

Tests: `tests/test_scan_options.py`, `tests/test_detection.py`, `crates/core/tests/scan_options.rs`.
