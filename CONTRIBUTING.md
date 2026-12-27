# Contributing to gerion-cbom

## Development setup

Install [rustup](https://rustup.rs/), [uv](https://docs.astral.sh/uv/) and Python 3.12 or later. From the repository root:

```bash
uv sync --locked --extra dev
source .venv/bin/activate
```

This builds the Rust extension into a virtual environment together with pytest, Ruff, mypy and the CycloneDX schema validators. Run the sync again after editing Rust code, a `config.toml` or a tree-sitter query, so that Python picks up the new extension.

To refresh dependencies, update the direct requirements, run `cargo update` and `uv lock --upgrade`, then run every check below.

## Checks

```bash
scripts/check.sh quick    # Rust and Python
scripts/check.sh          # also the Rust docs, the policy (OPA 1.23.3) and the viewer (Node 24)
```

`cargo fmt --all` and `ruff format .` apply the formatting. After a change in `policies/` or `viewer/src/`, run `npm run build:policy` and `npm run build` in `viewer/` and commit the rebuilt files.

A change to detection or export also needs a [comparison with `develop`](docs/development/benchmarks.md#compare-two-builds).

## Where things are

| To change | Edit | Contract | Tests |
| --- | --- | --- | --- |
| An algorithm's name, OID, primitive or security level | `crates/core/src/catalog.rs` | [CBOM format](docs/reference/cbom-format.md) | `tests/test_detection.py` |
| A JCA string (`AES/GCM/NoPadding`) | `crates/core/src/lang/jvm/names.rs` | [Java and Kotlin](docs/reference/detection/java-kotlin.md) | `tests/test_semantic.py` |
| A class or method to detect by name | `crates/core/src/lang/java/config.toml` (also Kotlin), `crates/core/src/lang/python/config.toml` | [Detection](docs/reference/detection/java-kotlin.md) | `tests/test_detection.py` |
| A Java or Kotlin API whose arguments matter | `crates/core/src/lang/jvm/` | [Java and Kotlin](docs/reference/detection/java-kotlin.md) | `tests/test_semantic.py`, `tests/test_jvm_platform.py` |
| Kotlin syntax | `crates/core/src/lang/kotlin/`, `crates/core/src/lang/semantic/kotlin_frontend.rs` | [Java and Kotlin](docs/reference/detection/java-kotlin.md#kotlin-specifics) | `tests/test_kotlin.py` |
| A Python API | `crates/core/src/lang/semantic/python.rs` | [Python](docs/reference/detection/python.md) | `tests/test_python_ecosystem.py` |
| Values followed across methods or files | `crates/core/src/lang/jvm/values.rs`, `crates/core/src/lang/semantic/python_project.rs` | [How values are followed](docs/reference/detection/java-kotlin.md#how-values-are-followed) | `tests/test_value_tracking.py`, `tests/test_python_project.py` |
| Keys, certificates, TLS configuration | `crates/core/src/material.rs`, `crates/core/src/config_files.rs` | [Files and TLS](docs/reference/detection/files-and-tls.md) | `tests/test_material.py` |
| Library recognition and versions | `crates/core/src/ecosystem/` | [Library versions](docs/reference/detection/files-and-tls.md#library-versions) | `tests/test_material.py`, `tests/test_python_ecosystem.py` |
| Components, names, merging, dependencies | `crates/core/src/export/` | [CBOM format](docs/reference/cbom-format.md) | `tests/test_cbom_export.py`, `tests/test_unique_assets.py` |
| Commands and options | `python/gerion_cbom/cli.py` | [Command line](docs/reference/cli.md) | `tests/test_cli.py` |
| Verdicts and profiles | `policies/quantum_safe.rego` | [Policy](docs/reference/policy.md) | `policies/quantum_safe_test.rego`, `tests/test_check.py` |
| The viewer | `viewer/src/` | [Viewer](viewer/README.md) | `viewer/tests/` |

## Extending detection

Detection rules live in each language's `config.toml`: [`lang/java/config.toml`](crates/core/src/lang/java/config.toml) and [`lang/python/config.toml`](crates/core/src/lang/python/config.toml). Kotlin reuses the Java file: [`lang/kotlin/queries.rs`](crates/core/src/lang/kotlin/queries.rs) builds the Kotlin queries from it. Add class names to an existing query group:

```toml
# lang/java/config.toml: a Bouncy Castle engine, and a jjwt enum
[[constructors]]
packages = ["org.bouncycastle"]
classes = ["AESEngine"]

[[enum_constants]]
classes = ["RsaSignatureAlgorithm"]
```

A constructor counts only when its class is in one of `packages`.

APIs whose arguments decide the algorithm or the material also need a semantic handler: Java and Kotlin handlers are in [`lang/jvm/`](crates/core/src/lang/jvm/), Python handlers in [`lang/semantic/`](crates/core/src/lang/semantic/). Library import rules and manifest readers are in [`ecosystem/`](crates/core/src/ecosystem/). Algorithm names, OIDs and security levels are in the [catalog](crates/core/src/catalog.rs).

## Development guides

- [Architecture](docs/development/architecture.md): how a source tree becomes a CBOM.
- [Testing](docs/development/testing.md): where a test goes.
- [Benchmarks](docs/development/benchmarks.md): the Sonar Cryptography fixtures and the comparison of two builds.
- [Adding a language](docs/development/adding-a-language.md).
- [Design decisions](docs/development/decisions.md): choices that need a discussion before they change.
- [Releasing](docs/development/releasing.md): how a version is published.

## Changes and commits

- Cover a change with a test. If a user could notice it, update the [reference](docs/reference/) and the [changelog](CHANGELOG.md).
- Branch from `develop` into `feature/<name>`, and merge back with a non-fast-forward merge. `main` holds releases.
- Use [Conventional Commits](https://www.conventionalcommits.org/): `type(scope): description`.
- Start every new Rust, Python, TypeScript or Rego file with the licence header:

  ```rust
  // SPDX-FileCopyrightText: 2026 Elihú Salcedo
  // SPDX-License-Identifier: AGPL-3.0-or-later
  ```

  Use `#` instead of `//` in Python and Rego. Test fixtures that the scanner reads are left without it. You keep the copyright in what you write: add your own `SPDX-FileCopyrightText` line, with the year and your name, to a file you create or change substantially.

## Licence and contributor agreement

gerion-cbom is licensed under [AGPL-3.0-or-later](LICENSE). Its owner, Elihú Salcedo, also offers it under commercial licences and may change its licence in the future. For that, every contributor signs the [contributor licence agreement](CLA.md) before their first pull request is merged. You keep the copyright in your contribution and grant the owner a licence to use and relicense it. In return, your contribution always stays available as free software (section 4), and the signature data is handled as section 12 describes.

**Pull requests are not accepted yet**, while the agreement and the bot that collects signatures are being set up. Issues are welcome: report bugs, missed detections and ideas.
