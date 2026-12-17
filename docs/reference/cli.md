# Command line

`gerion-cbom PATH` is short for `gerion-cbom scan PATH`.

## Exit codes

| Code | Command | Meaning |
| ---: | --- | --- |
| 0 | all | Success. For `scan`, this includes a partial scan; for `check`, nothing was denied. |
| 1 | all | Runtime error: missing path, failed fetch, unreadable or invalid CBOM, output that cannot be written, port in use. |
| 2 | all | Invalid option or value. Nothing is written. |
| 3 | `scan` | Partial scan with `--fail-on-partial`. The report is written. |
| 4 | `check` | The policy denied at least one asset. The report is written. |

Exit 4 is a finding, not a crash.

## `gerion-cbom scan PATH_OR_URL`

Writes a CycloneDX JSON document for a file, a directory or a Git repository.

| Option | Default | Effect |
| --- | --- | --- |
| `--output`, `-o` | `cbom.json` | Destination file. `-` writes the JSON to stdout and everything else to stderr. Environment: `GERION_CBOM_OUTPUT`. |
| `--spec-version` | `1.7` | CycloneDX version, `1.6` or `1.7`. Environment: `GERION_CBOM_SPEC_VERSION`. |
| `--name` | directory or repository name | Application name in `metadata.component`. |
| `--no-unresolved` | off | Omit algorithms chosen at runtime ([unresolved assets](cbom-format.md#unresolved-assets)). |
| `--no-material` | off | Read source code only: no certificates, keys, keystores, TLS configuration or library versions. |
| `--quiet`, `-q` | off | Print only errors. |
| `--fail-on-partial` | off | Exit 3 when a file failed or could not be read. |
| `--version` | | Print the version and exit. |

Flags take precedence over environment variables. `SOURCE_DATE_EPOCH` makes the output [reproducible](cbom-format.md#reproducible-output).

**What is read.** `.gitignore` is honoured, also outside a Git repository. Hidden directories are skipped. Nothing in the scanned tree is built, imported or executed. The only file written is the report, which replaces an existing file atomically.

**Partial scans.** A file with syntax errors counts as failed but keeps the findings that could be recovered. The reasons are in the `gerion:cbom:scan-error` [properties](cbom-format.md#scan-coverage).

### Repository URLs

```bash
gerion-cbom scan https://github.com/org/repo@v2.1.0 -o repo.cbom.json
```

- Schemes: `https://`, `ssh://` and `file://`.
- `@REF` is a branch, tag or commit. Without it, the remote `HEAD` is used.
- One commit is fetched at depth 1 into a temporary directory that is always removed. Hooks, symlinks and LFS downloads are disabled.
- The BOM records the URL without credentials and the resolved commit.

## `gerion-cbom check CBOM`

Evaluates the [quantum-safety policy](policy.md) on any CycloneDX JSON document, including other tools' output. The CBOM is never modified.

| Option | Default | Effect |
| --- | --- | --- |
| `--format`, `-f` | `text` | `text`, `json` or `sarif`. |
| `--output`, `-o` | stdout | Write the report to a file. It cannot be the CBOM being checked. |
| `--profile`, `-p` | `default` | `default`, `nist-ir-8547` or `cnsa-2.0`. |
| `--cnsa-category` | `web-browsers-servers-and-cloud-services` | CNSA 2.0 system category. Only with `--profile cnsa-2.0`. |
| `--fail-before YEAR` | | Deny only assets that are `weak`, or whose deadline is `YEAR` or earlier. |

**JSON report:**

| Field | Content |
| --- | --- |
| `cbom` | The path given. |
| `policy` | `sha256` and `entrypoints` of the evaluated policy. |
| `summary` | `assets`, `denied`, and `results` with a count per verdict. |
| `verdicts[]` | `index` (position in the CBOM's `components`), `bom-ref`, `name`, `assetType`, `result`, `rule`, `reason`, `denied`. |

When `--profile`, `--cnsa-category` or `--fail-before` is given, `policy` also has the active `profile`, and each verdict has `deadline` (a year or `null`) and `requirement`.

**SARIF report:** SARIF 2.1.0 with one `error` result per denied asset and one location per distinct file and line, relative to `%SRCROOT%`.

## `gerion-cbom view [CBOM ...]`

Serves the offline viewer and the given CBOMs on `127.0.0.1`, under a random path, and opens the browser. It runs until Ctrl+C, so do not call it from a non-interactive job.

| Option | Default | Effect |
| --- | --- | --- |
| `--port` | `0` | Port. `0` picks a free one. |
| `--no-browser` | off | Print the URL without opening a browser. |

Tests: `tests/test_cli.py`, `tests/test_check.py`, `tests/test_repository.py`, `tests/test_view.py`, `tests/test_scan_options.py`.
