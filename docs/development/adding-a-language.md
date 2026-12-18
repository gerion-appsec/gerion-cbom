# Adding a language

Read [Architecture](architecture.md) first. Paths are under `crates/core/src/` unless they start elsewhere.

## Copy from

| Part | Start from |
| --- | --- |
| Plugin, queries and configuration | `lang/toy/`, a minimal language used only in tests |
| A language on the JVM | `lang/kotlin/` and `lang/semantic/kotlin_frontend.rs`: they reuse the handlers of `lang/jvm/` |
| Any other language | `lang/python/` and `lang/semantic/python*.rs` |

## Steps

1. **Choose the grammar.** Use a tree-sitter crate that depends on `tree-sitter-language`, not on `tree-sitter`, and add it to `crates/core/Cargo.toml`. The build must link exactly one grammar per language: two crates can export the same C symbol, and the linker then keeps one without a warning. Check with `cargo tree`.

2. **Create the plugin** in `lang/<name>/mod.rs`: `NAME`, `EXTENSIONS`, `ECOSYSTEM` and `scan_file`. Leave the project hooks at their defaults for now.

3. **Describe the syntax** in `lang/<name>/syntax.rs` by implementing `Grammar`. Map each node kind to a `Role`. Kinds that you leave out are only descended into. An interpolated string is not a literal.

4. **Add the queries:** class and method names in `config.toml`, imports in `imports.scm`.

5. **Write the frontend** in `lang/semantic/<name>_frontend.rs`. Implement `Frontend` and add an `enrich_<name>` function in `lang/semantic/mod.rs`. On the JVM, implement `JvmSyntax` and the handlers come with it.

6. **Report what you cannot resolve.** Every recognised factory with an unknown algorithm calls `SemanticCore::unresolved`.

7. **Add the ecosystem.** Reuse Maven for the JVM. Otherwise create `ecosystem/<name>.rs` with library rules and manifest readers, and list it in `EcosystemId`, `ECOSYSTEMS` and `LIBRARY_SEARCH_ORDER`.

8. **Register it** with one line in `REGISTRY` (`lang/mod.rs`). If its extension is in `NEVER_CONFIGURATION` (`config_files.rs`), remove it there.

9. **Resolve across files,** if the language needs it. Define `Facts`, collect them in the frontend and implement `resolve_project`. Implement `declared_package` so that a project's own packages are not reported as libraries.

10. **Recognise test files** with `is_test_file_name`.

11. **Document it:** a page in `docs/reference/detection/`, the language table in `README.md`, the [limitations](../reference/limitations.md) and `CHANGELOG.md`.

## Tests to write

- Every node kind has a role, and a grammar without roles reports nothing. Extend `lang/semantic/walk_tests.rs` and `lang/semantic/tests.rs`.
- One test per API: a literal, a constant, a parameter, and a value that cannot be known.
- Code that must report nothing: a project class with the same name as a crypto class, a mock, a comparison.
- A directory with several files, valid in both CycloneDX versions.

Then run the [regression comparison](benchmarks.md#compare-two-builds). Java, Kotlin and Python output must not change.

## Good to know

- File extensions are case-sensitive, as they are for compilers.
- `Frontend` is visible only inside `lang/semantic/`, which is why frontends live there and not next to their plugin.
- Tests can inject a plugin with `pipeline::collect_with`, but `is_test_source`, the configuration reader and the manifest readers always use the global registries.
