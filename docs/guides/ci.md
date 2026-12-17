# Check cryptography in CI

Scan on every push, publish the findings to GitHub code scanning and fail the build when the policy denies something.

## GitHub Actions

```yaml
name: Cryptography

on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # to upload SARIF

jobs:
  cbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7.0.1
      - uses: actions/setup-python@v7.1.0
        with:
          python-version: "3.12"
      - name: Install gerion-cbom
        run: python -m pip install "gerion-cbom==0.7.*"
      - name: Scan
        run: gerion-cbom scan . -o cbom.json --quiet --fail-on-partial
      - name: Check
        run: gerion-cbom check cbom.json --profile nist-ir-8547 --fail-before 2030 --format sarif -o cbom.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && hashFiles('cbom.sarif') != ''
        with:
          sarif_file: cbom.sarif
      - uses: actions/upload-artifact@v7.0.2
        if: always() && hashFiles('cbom.json') != ''
        with:
          name: cbom
          path: cbom.json
```

The `always()` conditions matter: `check` exits 4 when it denies an asset, and the report must be uploaded then too.

## Other systems

```bash
gerion-cbom scan . -o cbom.json --quiet --fail-on-partial   # 3: incomplete scan
gerion-cbom check cbom.json --format json -o check.json     # 4: assets denied
```

Every code is in [exit codes](../reference/cli.md#exit-codes).

## Choose what fails the build

A project with RSA or elliptic curves fails the default check, because they are quantum-vulnerable. Start with what is broken today and tighten later:

| Fail on | Command |
| --- | --- |
| Only what is broken today | `gerion-cbom check cbom.json --fail-before 2000` |
| Also what NIST deprecates after 2030 | `gerion-cbom check cbom.json --profile nist-ir-8547 --fail-before 2030` |
| Everything that is not post-quantum | `gerion-cbom check cbom.json` |

`--fail-before` always includes `weak` assets. A year before every deadline leaves only those.

To report without failing on findings, accept exit code 4 and keep failing on real errors:

```bash
gerion-cbom check cbom.json || [ $? -eq 4 ]
```

## Compare two builds

With `SOURCE_DATE_EPOCH` set, an unchanged project gives an identical file, so a plain `diff` shows what changed. To see it as a table, open both CBOMs in the viewer:

```bash
gerion-cbom view main.cbom.json branch.cbom.json
```
