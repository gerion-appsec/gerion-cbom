# Evaluate gerion-cbom on a project

A complete run for an AI agent or a person in a hurry: install, verify, scan, interpret, report. Run the steps in order. Each one says how to tell that it worked.

## Before you start

| Question | Answer |
| --- | --- |
| Does it run the scanned code? | No. It only parses it. |
| Does it use the network? | Only to fetch a repository when you pass a URL. Scanning a local path and `check` work offline. Installing downloads the package and its dependencies. |
| What does it write? | Only the report, `cbom.json` in the current directory unless you pass `-o`. |
| Can the output leak secrets? | Key bytes and passwords are never written. The CBOM does contain file paths, line numbers and short source snippets, so treat it like the source code. |
| Which command must I avoid? | `gerion-cbom view` starts a server and does not return. |

## 1. Install

Requirement: Python 3.12 or later.

```bash
python3 -m venv /tmp/gerion-cbom-venv
/tmp/gerion-cbom-venv/bin/python -m pip install gerion-cbom
export PATH="/tmp/gerion-cbom-venv/bin:$PATH"
gerion-cbom --version
```

It worked if the last command prints `gerion-cbom <version>`. There are wheels for Linux with glibc (x86-64 and ARM), macOS and Windows (x86-64). Elsewhere, or to try a checkout with `pip install .`, pip compiles the Rust core: that needs [rustup](https://rustup.rs/) and a C compiler, and takes several minutes.

| Error | Cause |
| --- | --- |
| `rustc` or `cargo` not found | rustup is not installed, or not on `PATH` |
| `linker 'cc' not found` | No C compiler |
| `requires a different Python` | Python is older than 3.12 |

## 2. Verify with a known sample

Write this file as `sample/sample.py`:

<!-- sample:source -->
```python
import hashlib
import random

from cryptography.hazmat.primitives.asymmetric import rsa


def fingerprint(data: bytes) -> bytes:
    return hashlib.md5(data).digest()


def digest(name: str, data: bytes) -> bytes:
    return hashlib.new(name, data).digest()


def reset_token() -> str:
    token = str(random.random())
    return token


key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
```

```bash
gerion-cbom sample -o sample.cbom.json --quiet
gerion-cbom check sample.cbom.json --format json -o sample.check.json; echo "exit $?"
jq -r '.verdicts[] | [.result, .assetType, .name] | @tsv' sample.check.json | sort
```

It worked if you see `exit 4` (assets were denied, which is expected) and exactly this:

<!-- sample:verdicts -->
```text
quantum-vulnerable	algorithm	RSA-3072
quantum-vulnerable	related-crypto-material	RSA-3072-private-key
unknown	algorithm	unresolved-hash
weak	algorithm	MD5
weak	algorithm	random
```

If the result differs, stop and report it: do not interpret other scans with that installation.

## 3. Scan the project

```bash
gerion-cbom /path/to/project -o cbom.json --quiet
jq -r '.metadata.properties[] | [.name, .value] | @tsv' cbom.json
```

Check the coverage **before** reading the results:

- `files-scanned` is 0: the project has no Java, Kotlin or Python, or the path is wrong. This is not a clean result.
- `files-failed` or `walk-errors` is not 0: read the `scan-error` messages. The inventory is incomplete.

## 4. Read the results

Choose the profile by what the user needs:

| Need | Command |
| --- | --- |
| What is broken, what is quantum-vulnerable | `gerion-cbom check cbom.json` |
| NIST dates | add `--profile nist-ir-8547` |
| US national security systems | add `--profile cnsa-2.0` |

Findings with their source location:

```bash
gerion-cbom check cbom.json --format json -o check.json
jq -r --slurpfile bom cbom.json '
  .verdicts[] | select(.denied or .result == "unknown") as $v
  | $bom[0].components[$v.index].evidence.occurrences[]?
  | [$v.result, $v.name, "\(.location):\(.line)", $v.reason] | @tsv' check.json | sort -u
```

Crypto libraries and versions:

```bash
jq -r '.components[] | select(.type == "library") | [.name, .version // "unknown", .purl] | @tsv' cbom.json
```

| Verdict | What to tell the user | Next step |
| --- | --- | --- |
| `weak` | Broken today | Open the location and confirm its purpose. MD5 as a cache key is not MD5 for passwords. Then propose the replacement |
| `quantum-vulnerable` | Sound today, must migrate | Inventory it for the migration plan. Not an emergency |
| `unknown` | The scanner could not tell | Open the location and find where the value comes from |

Also check the two problems that have no verdict:

```bash
jq -r '.metadata.properties[] | select(.name | startswith("gerion:cbom:jws-")) | [.name, .value] | @tsv' cbom.json
```

## 5. Report

Include:

1. The version, the command and the commit scanned.
2. Coverage: files scanned, files failed, languages in the project that were not covered.
3. `weak` assets with location and purpose, after reading the code.
4. `quantum-vulnerable` assets grouped by algorithm, with deadlines if a profile was used.
5. `unknown` assets and what you found at each location.

Rules for the report:

- Do not claim that the project has no other cryptography. See [limitations](../reference/limitations.md).
- Do not call a finding a vulnerability before reading its code.
- Quote confidence below 1.0: the value was inferred ([confidence](../reference/cbom-format.md#confidence)).
- Do not change the scanned project unless the user asks.

## Reference

[CI](ci.md) · [Command line](../reference/cli.md) · [API](../reference/api.md) · [CBOM format](../reference/cbom-format.md) · [Policy](../reference/policy.md) · Detection: [Java and Kotlin](../reference/detection/java-kotlin.md), [Python](../reference/detection/python.md), [files and TLS](../reference/detection/files-and-tls.md) · [Limitations](../reference/limitations.md)
