# Command line

Every command, option and value of `gerion-cbom`, with examples.

| Command | What it does |
| --- | --- |
| `gerion-cbom scan PATH_OR_URL` | Scan a file, a directory or a Git repository and write a CBOM. |
| `gerion-cbom PATH_OR_URL` | The same: a first argument that is not a command is scanned. |
| `gerion-cbom check CBOM` | Rate every asset of a CBOM against the quantum-safety policy. |
| `gerion-cbom view [CBOM ...]` | Open CBOMs in the offline viewer. |

## Global options

| Option | Effect |
| --- | --- |
| `--version` | Print the version and exit. |
| `--help` | Print the help of `gerion-cbom`, or of a command after its name (`gerion-cbom check --help`). |
| `--install-completion` | Install tab completion for the current shell (bash, zsh, fish or PowerShell). |
| `--show-completion` | Print the completion script, to install it by hand. |

`gerion-cbom` without arguments prints the usage and exits 2.

## Exit codes

| Code | Command | Meaning |
| ---: | --- | --- |
| 0 | all | Success. For `scan`, this includes a partial scan; for `check`, nothing was denied. |
| 1 | all | Runtime error: missing path, failed fetch, unreadable or invalid CBOM, output that cannot be written, port in use. |
| 2 | all | Invalid option or value. Nothing is written. |
| 3 | `scan` | Partial scan with `--fail-on-partial`. The report is written. |
| 4 | `check` | The policy denied at least one asset. The report is written. |

Exit 4 is a finding, not a crash.

## Environment variables

| Variable | Same as |
| --- | --- |
| `GERION_CBOM_OUTPUT` | `scan --output` |
| `GERION_CBOM_SPEC_VERSION` | `scan --spec-version` |
| `SOURCE_DATE_EPOCH` | Fixes the timestamp and serial number, for [reproducible output](cbom-format.md#reproducible-output). |

Flags take precedence over environment variables.

## `gerion-cbom scan PATH_OR_URL`

Writes a CycloneDX JSON document for a file, a directory or a Git repository, and prints a summary table.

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

```bash
gerion-cbom scan .                                   # the current directory, into cbom.json
gerion-cbom src/main/java -o app.cbom.json           # one folder, to another file
gerion-cbom scan . --spec-version 1.6 --name billing # CycloneDX 1.6, with an application name
gerion-cbom scan . --no-material --no-unresolved     # source code only, resolved algorithms only
gerion-cbom scan . -o - -q | jq '.components | length'   # JSON to stdout
```

**What is read.** `.gitignore` is honoured, also outside a Git repository. Hidden directories are skipped. Nothing in the scanned tree is built, imported or executed. The only file written is the report, which replaces an existing file atomically.

**Partial scans.** A file with syntax errors counts as failed but keeps the findings that could be recovered. The reasons are in the `gerion:cbom:scan-error` [properties](cbom-format.md#scan-coverage).

### Repository URLs

```bash
gerion-cbom scan https://github.com/org/repo                     # the default branch
gerion-cbom scan https://github.com/org/repo@v2.1.0 -o repo.cbom.json   # a tag
gerion-cbom scan https://github.com/org/repo@<full commit hash>   # a commit
gerion-cbom scan ssh://git@github.com/org/private-repo.git@main   # over SSH, with your keys
```

- Schemes: `https://`, `ssh://` and `file://`.
- `@REF` is a branch, a tag or a full commit hash. Without it, the remote `HEAD` is used.
- One commit is fetched at depth 1 into a temporary directory that is always removed. Hooks, symlinks and LFS downloads are disabled.
- The BOM records the URL without credentials and the resolved commit.

## `gerion-cbom check CBOM`

Evaluates the [quantum-safety policy](policy.md) on any CycloneDX JSON document, including other tools' output. The CBOM is never modified.

| Option | Default | Effect |
| --- | --- | --- |
| `--format`, `-f` | `text` | `text`, `json` or `sarif`. |
| `--output`, `-o` | stdout | Write the report to a file. It cannot be the CBOM being checked. |
| `--profile`, `-p` | `default` | `default`, `nist-ir-8547` or `cnsa-2.0`. See [profiles](policy.md#profiles). |
| `--cnsa-category` | `web-browsers-servers-and-cloud-services` | CNSA 2.0 system category, which sets the public-key deadline. Only with `--profile cnsa-2.0`. |
| `--fail-before YEAR` | | Deny only assets that are `weak`, or whose deadline is `YEAR` or earlier. |

The CNSA 2.0 categories are `software-and-firmware-signing`, `traditional-networking-equipment`, `web-browsers-servers-and-cloud-services`, `operating-systems`, `niche-equipment` and `custom-applications-and-legacy-equipment`. Their deadlines are in the [policy](policy.md#profiles).

```bash
gerion-cbom check cbom.json                               # default profile, text
gerion-cbom check cbom.json -p nist-ir-8547 --fail-before 2030   # fail only on what is due by 2030
gerion-cbom check cbom.json -p cnsa-2.0 --cnsa-category software-and-firmware-signing
gerion-cbom check cbom.json -f sarif -o cbom.sarif        # for GitHub code scanning
gerion-cbom check cbom.json -f json -o report.json        # for scripts
```

**Text report:** one line per asset with its verdict, type, name and reason, then the count per verdict and the number denied.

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

Serves the offline viewer and the given CBOMs on `127.0.0.1`, under a random path, and opens the browser. Each CBOM opens in a tab; with two or more, a *Compare* view shows what was added, removed and changed. It runs until Ctrl+C, so do not call it from a non-interactive job.

| Option | Default | Effect |
| --- | --- | --- |
| `--port` | `0` | Port. `0` picks a free one. |
| `--no-browser` | off | Print the URL without opening a browser. |

```bash
gerion-cbom view cbom.json                       # one CBOM
gerion-cbom view before.cbom.json after.cbom.json   # two, to compare
gerion-cbom view --port 8080 --no-browser        # empty viewer at a fixed port; open files from the page
```

The same viewer is a single HTML file that works without a server: open `gerion_cbom/gerion-cbom-viewer.html` from the installed package, or `viewer/dist/` in a checkout.

## Recipes

```bash
# Inventory a repository and fail a CI job on anything broken today
gerion-cbom scan . -q && gerion-cbom check cbom.json --fail-before 2000

# Compare a release with the current branch
gerion-cbom scan https://github.com/org/repo@v1.0.0 -o old.cbom.json
gerion-cbom scan . -o new.cbom.json
gerion-cbom view old.cbom.json new.cbom.json
```

More for CI, including SARIF upload, is in [Check cryptography in CI](../guides/ci.md).

Tests: `tests/test_cli.py`, `tests/test_check.py`, `tests/test_repository.py`, `tests/test_view.py`, `tests/test_scan_options.py`.
