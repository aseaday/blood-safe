#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

echo "[loop-check] 1/5 cargo fmt --check"
cargo fmt --check

echo "[loop-check] 2/5 cargo clippy --locked --all-targets -- -D warnings"
cargo clippy --locked --all-targets -- -D warnings

echo "[loop-check] 3/5 cargo test --locked"
cargo test --locked

echo "[loop-check] 4/5 hermit fmt check"
cargo fmt --manifest-path platform/hermit/Cargo.toml --check

echo "[loop-check] 5/5 blood example regression (orders, compute, commerce)"
./scripts/blood-build.sh orders
./scripts/blood-build.sh compute
./scripts/blood-build.sh commerce

for script in evolution-loop/targets/*/run-conformance.sh; do
  if [ -x "$script" ]; then
    echo "[loop-check] running target conformance: $script"
    "$script"
  fi
done

echo "[loop-check] ALL CHECKS PASSED"
