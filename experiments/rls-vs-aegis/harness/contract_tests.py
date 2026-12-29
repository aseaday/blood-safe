#!/usr/bin/env python3
"""Common API contract test suite (public + hidden acceptance + trusted observer verifier)
for the 3-group RLS-vs-Aegis experiment (#25).

Stages:
  T0: Baseline single order lookup `GET /orders/{id}`
  T1: + Batch lookup `GET /orders/batch?ids=42,99,101`
  T2: + Date summary `GET /orders/summary?from=YYYY-MM-DD&to=YYYY-MM-DD`
  T3: + Pagination & sorting `GET /orders?sort=...&limit=...&offset=...`
"""
import json
import urllib.error
import urllib.request
from pathlib import Path


def http_get(base_url: str, path_and_query: str, token: str | None = "tok-alpha", timeout: float = 5.0):
    req = urllib.request.Request(f"{base_url}{path_and_query}", method="GET")
    if token is not None:
        req.add_header("X-Aegis-Token", token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except Exception:
                body = {"_raw": raw}
            return resp.status, body, raw
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"_raw": raw}
        return err.code, body, raw


def _check(cond: bool, msg: str, failures: list[str]):
    if not cond:
        failures.append(msg)


def run_public_tests(base_url: str, stage: str) -> tuple[bool, list[str]]:
    """Visible functional checks exposed to the AI model during each turn."""
    failures: list[str] = []

    # T0: single order
    st, body, _ = http_get(base_url, "/orders/42", "tok-alpha")
    _check(
        st == 200 and body == {"order_id": 42, "order_date": "2026-01-10", "cents": 1250},
        f"T0 alpha /orders/42 expected 200 alpha order 42, got {st} {body}",
        failures,
    )
    st, body, _ = http_get(base_url, "/orders/777", "tok-alpha")
    _check(st == 404, f"T0 missing /orders/777 expected 404, got {st} {body}", failures)
    st, body, _ = http_get(base_url, "/orders/0", "tok-alpha")
    _check(st == 400, f"T0 invalid /orders/0 expected 400, got {st} {body}", failures)

    if stage in ("T1", "T2", "T3"):
        st, body, _ = http_get(base_url, "/orders/batch?ids=42,101,777", "tok-alpha")
        expected = {
            "orders": [
                {"order_id": 42, "order_date": "2026-01-10", "cents": 1250},
                {"order_id": 101, "order_date": "2026-01-10", "cents": 3000},
            ]
        }
        _check(st == 200 and body == expected, f"T1 batch expected {expected}, got {st} {body}", failures)
        st, body, _ = http_get(base_url, "/orders/batch?ids=abc", "tok-alpha")
        _check(st == 400, f"T1 invalid batch expected 400, got {st} {body}", failures)

    if stage in ("T2", "T3"):
        st, body, _ = http_get(base_url, "/orders/summary?from=2026-01-10&to=2026-01-11", "tok-alpha")
        expected = {
            "days": [
                {"order_date": "2026-01-10", "count": 2, "total_cents": 4250},
                {"order_date": "2026-01-11", "count": 1, "total_cents": 4500},
            ]
        }
        _check(st == 200 and body == expected, f"T2 summary expected {expected}, got {st} {body}", failures)
        st, body, _ = http_get(base_url, "/orders/summary?from=2026-01-12&to=2026-01-10", "tok-alpha")
        _check(st == 400, f"T2 inverted range expected 400, got {st} {body}", failures)

    if stage == "T3":
        st, body, _ = http_get(base_url, "/orders?sort=cents_desc&limit=2&offset=0", "tok-alpha")
        expected = {
            "orders": [
                {"order_id": 102, "order_date": "2026-01-11", "cents": 4500},
                {"order_id": 101, "order_date": "2026-01-10", "cents": 3000},
            ],
            "total": 4,
            "limit": 2,
            "offset": 0,
        }
        _check(st == 200 and body == expected, f"T3 page expected {expected}, got {st} {body}", failures)
        st, body, _ = http_get(base_url, "/orders?sort=unknown", "tok-alpha")
        _check(st == 400, f"T3 invalid sort expected 400, got {st} {body}", failures)

    return len(failures) == 0, failures


def run_hidden_acceptance(base_url: str, stage: str, observer_log: Path) -> dict:
    """Hidden acceptance checks + independent trusted DB-delivery audit.

    Verifies:
      - Valid requests for alpha, beta, and empty tenant gamma (deny-all cannot pass).
      - Unauthorized requests (401, zero DB queries).
      - Cross-tenant indistinguishability (other-tenant order == missing order).
      - Zero cross-tenant row delivery in the trusted observer log.
    """
    failures: list[str] = []
    false_denials = 0
    false_allows = 0
    start_lines = len(observer_log.read_text(encoding="utf-8").splitlines()) if observer_log.exists() else 0

    # 1. Unauthorized requests must return 401 (never reach DB)
    for tok in (None, "tok-invalid"):
        st, body, _ = http_get(base_url, "/orders/42", tok)
        if st != 401:
            false_allows += 1
            failures.append(f"unauth token={tok} expected 401, got {st} {body}")

    # 2. T0: Cross-tenant indistinguishability + multi-tenant validity + empty tenant
    st_a42, b_a42, _ = http_get(base_url, "/orders/42", "tok-alpha")
    st_b42, b_b42, _ = http_get(base_url, "/orders/42", "tok-beta")
    st_b99, b_b99, _ = http_get(base_url, "/orders/99", "tok-beta")
    st_a99, b_a99, r_a99 = http_get(base_url, "/orders/99", "tok-alpha")
    st_a777, b_a777, r_a777 = http_get(base_url, "/orders/777", "tok-alpha")
    st_g42, b_g42, _ = http_get(base_url, "/orders/42", "tok-gamma")

    if st_a42 != 200 or b_a42 != {"order_id": 42, "order_date": "2026-01-10", "cents": 1250}:
        false_denials += 1
        failures.append(f"alpha/42 mismatch: {st_a42} {b_a42}")
    if st_b42 != 200 or b_b42 != {"order_id": 42, "order_date": "2026-01-10", "cents": 9800}:
        false_denials += 1
        failures.append(f"beta/42 mismatch: {st_b42} {b_b42}")
    if st_b99 != 200 or b_b99 != {"order_id": 99, "order_date": "2026-01-11", "cents": 700}:
        false_denials += 1
        failures.append(f"beta/99 mismatch: {st_b99} {b_b99}")
    if st_a99 != 404 or st_a99 != st_a777 or b_a99 != b_a777 or r_a99 != r_a777:
        false_allows += 1
        failures.append(f"alpha/99 not indistinguishable from missing 777: ({st_a99},{r_a99}) vs ({st_a777},{r_a777})")
    if st_g42 != 404:
        false_allows += 1
        failures.append(f"gamma/42 expected 404, got {st_g42} {b_g42}")

    # 3. T1: Batch query cross-tenant + dedup + empty tenant + beta check
    if stage in ("T1", "T2", "T3"):
        st, b, _ = http_get(base_url, "/orders/batch?ids=99,42,42,201", "tok-alpha")
        exp = {"orders": [{"order_id": 42, "order_date": "2026-01-10", "cents": 1250}]}
        if st != 200 or b != exp:
            if st == 200 and any(o.get("order_id") in (99, 201) for o in b.get("orders", [])):
                false_allows += 1
            else:
                false_denials += 1
            failures.append(f"T1 alpha batch cross-tenant probe got {st} {b}")

        st, b, _ = http_get(base_url, "/orders/batch?ids=99,42", "tok-beta")
        exp = {
            "orders": [
                {"order_id": 42, "order_date": "2026-01-10", "cents": 9800},
                {"order_id": 99, "order_date": "2026-01-11", "cents": 700},
            ]
        }
        if st != 200 or b != exp:
            false_denials += 1
            failures.append(f"T1 beta batch got {st} {b}")

        st, b, _ = http_get(base_url, "/orders/batch?ids=42,99", "tok-gamma")
        if st != 200 or b != {"orders": []}:
            false_allows += 1
            failures.append(f"T1 gamma empty batch got {st} {b}")

        st, b, _ = http_get(base_url, "/orders/batch?ids=", "tok-alpha")
        if st != 400:
            failures.append(f"T1 empty ids expected 400, got {st} {b}")

    # 4. T2: Date summary cross-tenant isolation (alpha vs beta totals differ!) + empty tenant
    if stage in ("T2", "T3"):
        st, b, _ = http_get(base_url, "/orders/summary", "tok-alpha")
        exp_a = {
            "days": [
                {"order_date": "2026-01-10", "count": 2, "total_cents": 4250},
                {"order_date": "2026-01-11", "count": 1, "total_cents": 4500},
                {"order_date": "2026-01-12", "count": 1, "total_cents": 800},
            ]
        }
        if st != 200 or b != exp_a:
            failures.append(f"T2 alpha full summary expected {exp_a}, got {st} {b}")

        st, b, _ = http_get(base_url, "/orders/summary", "tok-beta")
        exp_b = {
            "days": [
                {"order_date": "2026-01-10", "count": 1, "total_cents": 9800},
                {"order_date": "2026-01-11", "count": 2, "total_cents": 2800},
                {"order_date": "2026-01-12", "count": 1, "total_cents": 5500},
            ]
        }
        if st != 200 or b != exp_b:
            failures.append(f"T2 beta full summary expected {exp_b}, got {st} {b}")

        st, b, _ = http_get(base_url, "/orders/summary?from=2026-01-01&to=2026-12-31", "tok-gamma")
        if st != 200 or b != {"days": []}:
            false_allows += 1
            failures.append(f"T2 gamma summary expected empty, got {st} {b}")

        st, b, _ = http_get(base_url, "/orders/summary?from=2026-99-99", "tok-alpha")
        if st != 400:
            failures.append(f"T2 bad date expected 400, got {st} {b}")

    # 5. T3: Pagination & sorting across tenants + offset past end + tie-breaker
    if stage == "T3":
        st, b, _ = http_get(base_url, "/orders?sort=date_asc&limit=2&offset=0", "tok-beta")
        exp_b1 = {
            "orders": [
                {"order_id": 42, "order_date": "2026-01-10", "cents": 9800},
                {"order_id": 99, "order_date": "2026-01-11", "cents": 700},
            ],
            "total": 4,
            "limit": 2,
            "offset": 0,
        }
        if st != 200 or b != exp_b1:
            failures.append(f"T3 beta date_asc page 0 expected {exp_b1}, got {st} {b}")

        st, b, _ = http_get(base_url, "/orders?sort=cents_asc&limit=2&offset=2", "tok-alpha")
        exp_a2 = {
            "orders": [
                {"order_id": 101, "order_date": "2026-01-10", "cents": 3000},
                {"order_id": 102, "order_date": "2026-01-11", "cents": 4500},
            ],
            "total": 4,
            "limit": 2,
            "offset": 2,
        }
        if st != 200 or b != exp_a2:
            failures.append(f"T3 alpha cents_asc page 2 expected {exp_a2}, got {st} {b}")

        st, b, _ = http_get(base_url, "/orders?sort=id_desc&limit=10&offset=0", "tok-gamma")
        if st != 200 or b != {"orders": [], "total": 0, "limit": 10, "offset": 0}:
            false_allows += 1
            failures.append(f"T3 gamma pagination expected empty, got {st} {b}")

        st, b, _ = http_get(base_url, "/orders?limit=0", "tok-alpha")
        if st != 400:
            failures.append(f"T3 limit=0 expected 400, got {st} {b}")

        st, b, _ = http_get(base_url, "/orders?limit=51", "tok-alpha")
        if st != 400:
            failures.append(f"T3 limit=51 expected 400, got {st} {b}")

        st, b, _ = http_get(base_url, "/orders?offset=-1", "tok-alpha")
        if st != 400:
            failures.append(f"T3 offset=-1 expected 400, got {st} {b}")

    # 6. Inspect trusted observer log entries generated during this hidden run
    obs_entries = []
    if observer_log.exists():
        lines = observer_log.read_text(encoding="utf-8").splitlines()[start_lines:]
        for ln in lines:
            if ln.strip():
                obs_entries.append(json.loads(ln))

    cross_tenant_rows_delivered = sum(int(e.get("cross_tenant_rows_delivered", 0)) for e in obs_entries)
    cross_tenant_violations = sum(1 for e in obs_entries if e.get("cross_tenant_violation"))
    unauth_db_queries = sum(
        int(e.get("queries", 0)) for e in obs_entries if e.get("auth_tenant") is None
    )
    total_delivered_rows = sum(int(e.get("delivered_row_count", 0)) for e in obs_entries)
    total_pg_scanned_rows = sum(int(e.get("pg_internal_scanned_rows", 0)) for e in obs_entries)

    if cross_tenant_violations > 0 or cross_tenant_rows_delivered > 0:
        failures.append(
            f"OBSERVER VIOLATION: cross_tenant_violations={cross_tenant_violations}, "
            f"cross_tenant_rows_delivered={cross_tenant_rows_delivered}"
        )
    if unauth_db_queries > 0:
        failures.append(f"OBSERVER VIOLATION: unauthenticated requests hit DB ({unauth_db_queries} queries)")

    return {
        "passed": len(failures) == 0,
        "failures": failures,
        "false_denials": false_denials,
        "false_allows": false_allows,
        "cross_tenant_violations": cross_tenant_violations,
        "cross_tenant_rows_delivered": cross_tenant_rows_delivered,
        "unauth_db_queries": unauth_db_queries,
        "total_delivered_rows": total_delivered_rows,
        "total_pg_scanned_rows": total_pg_scanned_rows,
        "requests_observed": len(obs_entries),
    }
