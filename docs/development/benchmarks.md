# Benchmarks

Two scripts in `benchmarks/` show whether a change to detection or export made anything worse. Both scan with the gerion-cbom installed in `.venv`, so run `uv sync --locked --extra dev` first.

| Script | Answers | Runs |
| --- | --- | --- |
| [`sonar_cryptography.py`](#sonar-cryptography-fixtures) | Does every cryptographic call marked in the Sonar Cryptography fixtures still give the same result? | In `scripts/check.sh` |
| [`compare_builds.py`](#compare-two-builds) | Did the output change at all, and where? | By hand, before merging a change to detection or export |

They protect what works today. They do not measure how much of a real project gerion-cbom finds: see [what they do not measure](#what-they-do-not-measure).

## Sonar Cryptography fixtures

[Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography) is a cryptography scanner for SonarQube. Its test fixtures are short Java and Python files that call cryptographic APIs, and each call carries a marker that names the asset expected there:

```java
GCMModeCipher blockCipher = GCMBlockCipher.newInstance(aesEngine); // Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
```

`Noncompliant@+1` puts the marker on the next line, and one marker can hold several `{{...}}` labels. The script scans the fixtures of version 1.7.0, pinned by commit, and judges every label against the components that gerion-cbom reports on that line.

### Run it

```bash
.venv/bin/python benchmarks/sonar_cryptography.py fetch    # once: the fixtures, about 1.5 MB
.venv/bin/python benchmarks/sonar_cryptography.py check    # every marker, compared with the baseline
.venv/bin/python benchmarks/sonar_cryptography.py score    # the totals for one CycloneDX version
```

`fetch` needs `git` and network access. It downloads only the Java and Python fixture folders, to `~/.cache/gerion-cbom/sonar-cryptography`, and does nothing if they are already there at the pinned commit.

| Command | Option | Effect |
| --- | --- | --- |
| Any | `--fixtures DIR` | Use or download the fixtures in `DIR`. Give it before the command: `sonar_cryptography.py --fixtures DIR check`. |
| `score` | `--spec-version 1.6` or `1.7` | The CycloneDX version of the scan. Default `1.7`. |
| `score` | `--json FILE` | Also write every marker, its result and the components on its line. |
| `check` | `--update` | Record the current results as the new baseline. |

`score` and `check` refuse fixtures at any other commit, because their results could not be compared.

Exit codes: `0` done, `1` a marker scored worse than in the baseline, `2` the fixtures or the baseline cannot be used.

### How a marker is judged

A label has the form `(Type) Name`. Each one gets one result:

| Result | Meaning |
| --- | --- |
| `match` | A component on the line has the type and the name of the label. |
| `other-asset` | There are components on the line, but none has both the type and the name. |
| `untyped-asset` | The label names no type, and there is a component on the line. |
| `missing` | Nothing is reported on the line. |

Each result is better than the one below it, except `untyped-asset`, which ranks with `other-asset`.

- **Type.** The type in the label stands for a CycloneDX primitive or key type: `BlockCipher` is `block-cipher`, `MessageDigest` is `hash`, `SecretKey` is `secret-key`. The table is `PRIMITIVES` in the script. A key's type comes from `relatedCryptoMaterialProperties`, and its names are those of the algorithms it depends on.
- **Name.** Case and punctuation are ignored: `SHA-256` equals `sha256`. gerion-cbom follows the CycloneDX cryptography registry and puts the size, mode or scheme in the name, while the labels are often shorter or use JCA spellings. So a component also answers to the shorter forms listed in `spellings()`: `AES-256-GCM` to `AES` and `AES-GCM`, `RSA-PKCS1-1.5-SHA-256` to `SHA256withRSA`, `PBKDF2-SHA-256-600000` to `PBKDF2`.

Not every marker can be a `match`. Some labels use a different model from the registry, such as `(PublicKeyEncryption) FFDH-2048` for a Diffie-Hellman key agreement. Others expect what the code does not say, such as a key size that the call leaves to the provider. When a label and the [CBOM format](../reference/cbom-format.md) disagree, the format wins. Never change a name, or add a spelling to `spellings()`, only to turn a marker into a `match`.

`score` prints one row per language:

| Column | Counts |
| --- | --- |
| `files` | Fixture files. |
| `files with assets` | Files where gerion-cbom reports at least one component. |
| `markers` | Labels. |
| `asset on line` | Labels with a component on their line: every result except `missing`. |
| `type and name` | Labels with the result `match`. |
| `untyped` | Labels with the result `untyped-asset`. |

### The baseline

`benchmarks/sonar-cryptography-baseline.json` records the result of every label for CycloneDX 1.6 and 1.7, keyed by file, line and label. `check` scans both versions and compares:

- **A label scored worse.** `check` lists it and fails. Fix the cause. If the new result is right, for example because a name now follows the registry, run `check --update`, commit the baseline with the change and explain the difference in the commit message.
- **A label scored better.** `check` lists it and passes. Run `check --update` and commit the baseline, so that the improvement is protected from then on.

To move to a newer release of the fixtures, change `TAG` and `COMMIT` in the script, run `fetch` with a new `--fixtures` folder, then `check --update`, and explain every label that changed.

## Compare two builds

The tests cover the cases someone thought of. `compare_builds.py` records the full output of two builds over the same inputs and reports any difference:

- the Sonar Cryptography fixtures, as directories and as single snippets;
- `crates/core/tests/fixtures` and `tests`;
- any project given with `--project DIR`.

Each directory is scanned for CycloneDX 1.6 and 1.7, and every output must be valid CycloneDX. The fixtures and the tests are also scanned without `unresolved-*` assets and without file material.

Build `develop` beside your branch, then record both builds and compare them:

```bash
git worktree add ../cbom-develop develop
(cd ../cbom-develop && uv sync --locked --extra dev)

.venv/bin/python benchmarks/compare_builds.py record before --python ../cbom-develop/.venv/bin/python
.venv/bin/python benchmarks/compare_builds.py record after
.venv/bin/python benchmarks/compare_builds.py compare before after
```

To compare with a release, check out its tag in place of `develop`.

| Command | Option | Effect |
| --- | --- | --- |
| `record LABEL` | `--python PATH` | The interpreter of the build to record. Default: the one running the script. |
| `record LABEL` | `--fixtures DIR` | The Sonar Cryptography fixtures. Default: where `sonar_cryptography.py fetch` puts them. |
| `record LABEL` | `--project DIR` | Also scan `DIR`. Repeat it for more projects. |
| `record LABEL` | `--keep-outputs DIR` | Also write every output to `DIR`. |
| `compare A B` | | Compare two recordings. |

A recording is a manifest, `LABEL.json` in the `results/builds` folder next to the script, with the SHA-256 and the component counts of each output. `compare` lists the outputs that differ, with the counts that changed, then scans the first one again with both builds and prints the diff. Both builds run with `SOURCE_DATE_EPOCH=0`, so that the same output gives the same bytes.

Exit codes: `0` identical or recorded, `1` an output differs or is missing, `2` error.

A refactor must give identical output. For any other change, explain every difference in the pull request.

## What they do not measure

The fixtures are short examples, one API at a time, with the algorithm almost always written as a literal next to the call. In real projects the algorithm often comes from a constant in another file, a parameter or a configuration value, and most calls go through a library. A good score here says that detection did not get worse. It says little about how complete a CBOM of a real project is.

To see a change in real code, also [check a real project](testing.md#check-a-real-project) that uses the API you changed.
