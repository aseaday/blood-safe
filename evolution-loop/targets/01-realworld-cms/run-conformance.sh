#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT"

echo "[conformance:01-realworld-cms] building Blood ABI v3 guest"
./scripts/blood-build.sh \
  evolution-loop/targets/01-realworld-cms/app/manifest.yaml \
  evolution-loop/targets/01-realworld-cms/app \
  target/conduit_cms.wasm

echo "[conformance:01-realworld-cms] running end-to-end HTTP gateway conformance test"
AEGIS_CONDUIT_WASM="$ROOT/target/conduit_cms.wasm" \
  cargo test --locked --test http_gateway blood_compiled_conduit_cms_serves_tags_route_end_to_end -- --exact --nocapture
