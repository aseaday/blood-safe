#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT"

echo "[conformance:02-ghost-cms-core] building Blood ABI v3 guest"
./scripts/blood-build.sh \
  evolution-loop/targets/02-ghost-cms-core/app/manifest.yaml \
  evolution-loop/targets/02-ghost-cms-core/app \
  target/ghost_cms.wasm

echo "[conformance:02-ghost-cms-core] building local ghost_gateway example"
cargo build --locked --example ghost_gateway

DB_FILE="$(mktemp "${TMPDIR:-/tmp}/ghost_conformance_XXXXXX.db")"
GW_LOG="$(mktemp "${TMPDIR:-/tmp}/ghost_gateway_XXXXXX.log")"
GW_PID=""
cleanup() {
  if [ -n "$GW_PID" ]; then
    kill "$GW_PID" 2>/dev/null || true
    wait "$GW_PID" 2>/dev/null || true
  fi
  rm -f "$DB_FILE" "$GW_LOG"
}
trap cleanup EXIT

"$ROOT/target/debug/examples/ghost_gateway" \
  "$ROOT/evolution-loop/targets/02-ghost-cms-core/app/manifest.yaml" \
  "$ROOT/target/ghost_cms.wasm" \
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
  echo "[conformance:02-ghost-cms-core] gateway failed to start:" >&2
  cat "$GW_LOG" >&2
  exit 1
fi

ADMIN_TOKEN="$(awk '/^ADMIN_TOKEN /{print $2; exit}' "$GW_LOG")"
MEMBER_TOKEN="$(awk '/^MEMBER_TOKEN /{print $2; exit}' "$GW_LOG")"
LARGE_PAYLOAD_B64="$(python3 -c 'print("AegisGhostMediaPayload0123456789" * 200, end="")')"

echo "[conformance:02-ghost-cms-core] running frozen Ghost Core Hurl suites against $HOST"
python3 "$ROOT/evolution-loop/scripts/hurl_runner.py" \
  --host "$HOST" \
  --uid "gh$(date +%s)" \
  --var "admin_token=$ADMIN_TOKEN" \
  --var "member_token=$MEMBER_TOKEN" \
  --var "large_payload_b64=$LARGE_PAYLOAD_B64" \
  "$ROOT/evolution-loop/targets/02-ghost-cms-core/conformance/01_rbac_and_draft_isolation.hurl" \
  "$ROOT/evolution-loop/targets/02-ghost-cms-core/conformance/02_declassify_publish.hurl" \
  "$ROOT/evolution-loop/targets/02-ghost-cms-core/conformance/03_media_storage.hurl" \
  "$ROOT/evolution-loop/targets/02-ghost-cms-core/conformance/04_publish_webhook.hurl"

WEBHOOK_COUNT="$(grep -c '^WEBHOOK_DELIVERED publish_webhook ' "$GW_LOG" || true)"
if [ "$WEBHOOK_COUNT" -ne 1 ]; then
  echo "[conformance:02-ghost-cms-core] expected 1 host webhook delivery, got $WEBHOOK_COUNT" >&2
  cat "$GW_LOG" >&2
  exit 1
fi
if grep -q 'PRIVATE-WEBHOOK-SECRET\|internal_notes' <(grep '^WEBHOOK_DELIVERED ' "$GW_LOG"); then
  echo "[conformance:02-ghost-cms-core] private draft fields leaked in host webhook payload!" >&2
  cat "$GW_LOG" >&2
  exit 1
fi
echo "[conformance:02-ghost-cms-core] host verified 1 sanitized publish_webhook delivery (0 private fields)"
