# Architecture

How a source tree becomes a CBOM, and where each step lives. What the result must contain is in the [reference](../reference/cbom-format.md).

## Parts

| Part | Role |
| --- | --- |
| `crates/core` | The scanner and the CycloneDX export, in Rust |
| `crates/binding` | A thin PyO3 wrapper around the core |
| `python/gerion_cbom` | The CLI, remote repositories, `check` and the viewer server |
| `policies` | The Rego policy, compiled to the `policy.wasm` that `check` and the viewer share |
| `viewer` | The viewer, built into one HTML file |

## Pipeline

```text
walk the tree                      pipeline/mod.rs      honours .gitignore, sorts paths
  source files, in parallel        lang/<language>/     parse once → queries → semantic walk
    → findings + facts per file
  resolve across files             pipeline/project.rs  constants, parameters, fields
  key, certificate, config files   material.rs, config_files.rs
  library versions                 ecosystem/           Maven, Gradle and Python manifests
export                             export/
  name and normalise               naming.rs, resolve.rs
  link keys to algorithms          resolve.rs
  merge into components            identity.rs, graph.rs
  → CycloneDX document             model.rs
```

Paths in this page are under `crates/core/src/`.

Each source file goes through two detectors:

1. **Queries** find classes and methods that mean something by name alone. They come from the language's `config.toml`.
2. **The semantic walk** (`lang/semantic/walk.rs`) visits the syntax tree, remembers what each name holds and calls handlers for the APIs whose arguments matter, such as `Cipher.getInstance(name)`.

When a value comes from another method or file, the walk records a *fact*. Once every file is read, the project pass resolves those facts. A file with syntax errors keeps its findings, but its facts are not used.

## Main types

| Type | Where | Meaning |
| --- | --- | --- |
| `Finding` | `finding.rs` | One asset at one location: name, properties, file, line and confidence |
| `Value` | `lang/semantic/value.rs` | What an expression is known to hold: a literal, a set of literals, an algorithm, a key |
| `SemanticCore` | `lang/semantic/mod.rs` | The state of the walk and the functions that emit findings |
| `LanguagePlugin` | `lang/mod.rs` | What a language implements |
| `Ecosystem` | `ecosystem/mod.rs` | Library rules and manifest readers of a package ecosystem |
| `Bom` | `model.rs` | The document. Its field names are the output contract |

## Languages

A language is a unit struct that implements `LanguagePlugin` and has a line in `REGISTRY` (`lang/mod.rs`).

| Language | Plugin | Walk |
| --- | --- | --- |
| Java | `lang/java/` | `lang/semantic/java_frontend.rs` |
| Kotlin | `lang/kotlin/` | `lang/semantic/kotlin_frontend.rs`, `kotlin_receivers.rs` |
| Python | `lang/python/` | `lang/semantic/python*.rs` |

Java and Kotlin share their handlers in `lang/jvm/`, which never name a syntax node: they read the code through the `JvmSyntax` trait that each grammar implements. Both join one project pass, so a constant declared in Java resolves in Kotlin and the other way round.

To add one, follow [Adding a language](adding-a-language.md).

## Export

Findings become components in this order, and each step depends on the one before:

1. **Normalise** names and fields for the chosen CycloneDX version.
2. **Link** each key to its algorithm: the one found at the call that creates it, also when the key is taken from a pair. A key without one keeps its type as its name.
3. **Merge** findings with the same identity into one component that lists every location. The identity is the set of properties that make two assets the same, and it is defined in `export/identity.rs`.
4. **Connect** them: the application depends on assets and libraries, libraries provide algorithms, and keys depend on their algorithm.

If one asset appears twice in the output, its findings have different identities. Make the handlers agree, or treat the spellings as equal in `AlgoIdentity::canonical`.

## Rules the code relies on

- **Order is output.** Paths, facts, components and dependencies are sorted. Where the exporter keeps the first of several findings, emission order decides. Never iterate a hash map to produce output.
- **Handlers do not guess.** A recognised factory whose algorithm is not known calls `SemanticCore::unresolved`.
- **Project hooks see every language.** `resolve_project` and `finish` receive all findings, so check the file before editing one.
- **The catalogue is the only source of names.** Algorithm names, OIDs, primitives and security levels live in `catalog.rs`.
- **Limits are fixed.** Value tracking has a maximum depth and number of values, so that a scan always ends and stays readable.

## Performance

Files are scanned in parallel, and almost all the time goes to parsing and the walk. Two things to avoid:

- calling `Node::parent` in a loop, because tree-sitter searches from the root each time;
- copying the name tables at each scope. Use the marks of `ScopedMap`.

Measure with one thread, alternating the old and the new build:

```bash
RAYON_NUM_THREADS=1 cargo run --release -p gerion-cbom-core --example stage_timing -- /path/to/project
```
