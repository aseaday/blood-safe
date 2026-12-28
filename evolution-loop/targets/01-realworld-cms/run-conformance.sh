#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT"

echo "[conformance:01-realworld-cms] building Blood ABI v3 guest"
./scripts/blood-build.sh \
  evolution-loop/targets/01-realworld-cms/app/manifest.yaml \
  evolution-loop/targets/01-realworld-cms/app \
  target/conduit_cms.wasm

echo "[conformance:01-realworld-cms] running embedded HTTP gateway smoke test"
AEGIS_CONDUIT_WASM="$ROOT/target/conduit_cms.wasm" \
  cargo test --locked --test http_gateway blood_compiled_conduit_cms_serves_tags_route_end_to_end -- --exact --nocapture

echo "[conformance:01-realworld-cms] building local conduit_gateway example"
cargo build --locked --example conduit_gateway

DB_FILE="$(mktemp "${TMPDIR:-/tmp}/conduit_conformance_XXXXXX.db")"
GW_LOG="$(mktemp "${TMPDIR:-/tmp}/conduit_gateway_XXXXXX.log")"
GW_PID=""
cleanup() {
  if [ -n "$GW_PID" ]; then
    kill "$GW_PID" 2>/dev/null || true
    wait "$GW_PID" 2>/dev/null || true
  fi
  rm -f "$DB_FILE" "$GW_LOG"
}
trap cleanup EXIT

"$ROOT/target/debug/examples/conduit_gateway" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/app/manifest.yaml" \
  "$ROOT/target/conduit_cms.wasm" \
  "$DB_FILE" >"$GW_LOG" 2>&1 &
GW_PID=$!

HOST=""
for _ in $(seq 1 50); do
  if grep -q "^READY " "$GW_LOG"; then
    HOST="$(awk '/^READY /{print $2; exit}' "$GW_LOG")"
    break
  fi
  sleep 0.1
done

if [ -z "$HOST" ]; then
  echo "[conformance:01-realworld-cms] gateway failed to start:" >&2
  cat "$GW_LOG" >&2
  exit 1
fi

echo "[conformance:01-realworld-cms] running upstream RealWorld Hurl suites against $HOST"
python3 "$ROOT/evolution-loop/scripts/hurl_runner.py" \
  --host "$HOST" \
  --uid "rw$(date +%s)" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/auth.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/errors_auth.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/profiles.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/errors_profiles.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/articles.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/errors_articles.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/pagination.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/feed.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/tags.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/comments.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/errors_comments.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/favorites.hurl" \
  "$ROOT/evolution-loop/targets/01-realworld-cms/upstream/hurl/errors_authorization.hurl"
