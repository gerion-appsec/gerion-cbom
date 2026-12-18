#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Run the checks that CI runs. Stops at the first failure and exits with its code.
#   scripts/check.sh          everything
#   scripts/check.sh quick    Rust and Python only, without docs, policies and viewer

set -euo pipefail
cd "$(dirname "$0")/.."

mode="${1:-all}"
case "$mode" in
  all | quick) ;;
  *)
    echo "usage: scripts/check.sh [quick]" >&2
    exit 2
    ;;
esac

step() { printf '\n== %s\n' "$1"; }

step "Rust format and lints"
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings

step "Rust tests"
cargo test --locked --workspace --quiet

step "Build the Python extension"
uv sync --locked --extra dev --quiet

step "Python format, lints and types"
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy --strict python/gerion_cbom

step "Python tests"
.venv/bin/python -m pytest tests benchmarks/tests -q

step "Sonar Cryptography fixtures"
.venv/bin/python benchmarks/sonar_cryptography.py fetch
.venv/bin/python benchmarks/sonar_cryptography.py check

if [[ "$mode" == all ]]; then
  step "Rust documentation"
  RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --workspace --quiet

  step "Policies"
  opa fmt --fail --diff policies
  opa check --strict policies
  opa test policies

  step "Viewer"
  cd viewer
  [[ -d node_modules ]] || npm ci --ignore-scripts
  npm run check:policy
  npm run check:build
  npm run typecheck
  npm test
fi

printf '\nAll checks passed (%s).\n' "$mode"
