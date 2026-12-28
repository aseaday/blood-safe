#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT"

echo "[conformance:03-erp-inventory-invoice] building Blood ABI v3 guest"
./scripts/blood-build.sh \
  evolution-loop/targets/03-erp-inventory-invoice/app/manifest.yaml \
  evolution-loop/targets/03-erp-inventory-invoice/app \
  target/erp_core.wasm

echo "[conformance:03-erp-inventory-invoice] building local erp_gateway example"
cargo build --locked --example erp_gateway

DB_FILE="$(mktemp "${TMPDIR:-/tmp}/erp_conformance_XXXXXX.db")"
GW_LOG="$(mktemp "${TMPDIR:-/tmp}/erp_gateway_XXXXXX.log")"
GW_PID=""
cleanup() {
  if [ -n "$GW_PID" ]; then
    kill "$GW_PID" 2>/dev/null || true
    wait "$GW_PID" 2>/dev/null || true
  fi
  rm -f "$DB_FILE" "$GW_LOG"
}
trap cleanup EXIT

"$ROOT/target/debug/examples/erp_gateway" \
  "$ROOT/evolution-loop/targets/03-erp-inventory-invoice/app/manifest.yaml" \
  "$ROOT/target/erp_core.wasm" \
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
  echo "[conformance:03-erp-inventory-invoice] gateway failed to start:" >&2
  cat "$GW_LOG" >&2
  exit 1
fi

CLERK_TOKEN="$(awk '/^CLERK_TOKEN /{print $2; exit}' "$GW_LOG")"
APPROVER_TOKEN="$(awk '/^APPROVER_TOKEN /{print $2; exit}' "$GW_LOG")"
ACCOUNTANT_TOKEN="$(awk '/^ACCOUNTANT_TOKEN /{print $2; exit}' "$GW_LOG")"
ADMIN_TOKEN="$(awk '/^ADMIN_TOKEN /{print $2; exit}' "$GW_LOG")"
INVOICE_DOC_PADDING="$(python3 -c 'print("AegisErpInvoiceExportPadding0123" * 200, end="")')"

echo "[conformance:03-erp-inventory-invoice] running frozen ERP Core Hurl suites against $HOST"
python3 "$ROOT/evolution-loop/scripts/hurl_runner.py" \
  --host "$HOST" \
  --uid "erp$(date +%s)" \
  --var "clerk_token=$CLERK_TOKEN" \
  --var "approver_token=$APPROVER_TOKEN" \
  --var "accountant_token=$ACCOUNTANT_TOKEN" \
  --var "admin_token=$ADMIN_TOKEN" \
  --var "invoice_doc_padding=$INVOICE_DOC_PADDING" \
  "$ROOT/evolution-loop/targets/03-erp-inventory-invoice/conformance/01_inventory_stock_ledger.hurl" \
  "$ROOT/evolution-loop/targets/03-erp-inventory-invoice/conformance/02_orders_approval_rbac.hurl" \
  "$ROOT/evolution-loop/targets/03-erp-inventory-invoice/conformance/03_invoicing_payments_audit.hurl" \
  "$ROOT/evolution-loop/targets/03-erp-inventory-invoice/conformance/04_invoice_export_and_tax_webhook.hurl"

WEBHOOK_COUNT="$(grep -c '^WEBHOOK_DELIVERED tax_webhook ' "$GW_LOG" || true)"
if [ "$WEBHOOK_COUNT" -ne 1 ]; then
  echo "[conformance:03-erp-inventory-invoice] expected 1 host tax_webhook delivery, got $WEBHOOK_COUNT" >&2
  cat "$GW_LOG" >&2
  exit 1
fi
if grep -q 'PRIVATE-BANK-ROUTING\|internal_bank_ref' <(grep '^WEBHOOK_DELIVERED ' "$GW_LOG"); then
  echo "[conformance:03-erp-inventory-invoice] private bank reference leaked in host tax_webhook payload!" >&2
  cat "$GW_LOG" >&2
  exit 1
fi
echo "[conformance:03-erp-inventory-invoice] host verified 1 sanitized tax_webhook delivery (0 private fields)"
