# Instructions for coding agents

gerion-cbom inventories the cryptography in Java, Kotlin and Python source and writes a CycloneDX CBOM.

**Asked to try or run this tool on a project?** Follow [docs/guides/agents.md](docs/guides/agents.md) and ignore the rest of this file, which is for changing gerion-cbom.

## Commands

```bash
uv sync --locked --extra dev      # rebuild: needed after any change to Rust, config.toml or a query
scripts/check.sh quick            # Rust and Python checks
scripts/check.sh                  # all checks; also needs OPA 1.23.3 and Node 24
```

Without the rebuild, the Python tests and the CLI silently use the old code.

## Making a change

1. Find the files, contract and tests in [Where things are](CONTRIBUTING.md#where-things-are). The [reference](docs/reference/) is the contract.
2. Reproduce with a minimal source file and write a failing test.
3. Fix the general rule, then try the neighbours: Java and Kotlin, a literal, a constant and a parameter.
4. If a user could notice it, update the reference and `CHANGELOG.md`.
5. Run `scripts/check.sh`. Report anything you did not run.

## Invariants

- One asset in the code is one component with one name. No duplicates.
- Never guess: when a value may be something else, keep the `unresolved-*` asset.
- Never drop silently: files that cannot be read appear in the coverage properties.
- No key bytes, passwords or private values in any output.
- Scanned code is never executed, built or imported.
- Output is deterministic, and valid CycloneDX 1.6 and 1.7.

## Do not

- Match a class by its bare name: require the import, so that a project's own class reports nothing.
- Special-case a project or fixture, or change an expected value in a test without explaining why it was wrong.
- Edit `policy.wasm` or the built viewer by hand: run `npm run build:policy && npm run build` in `viewer/`.
- Add a dependency, or change a public option, function, exit code or property, without asking.
- Write development history in docs or comments: no phases, dates, task codes or benchmark figures.

## Git

- Branch from `develop` as `feature/<name>` and merge with `--no-ff`. `main` holds releases.
- Use Conventional Commits, without co-author trailers or mentions of AI.
- Wait for explicit approval before you commit, merge, push or tag.
