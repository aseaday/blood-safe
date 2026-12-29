#!/usr/bin/env python3
"""18-turn real-LLM pilot runner for the #25 RLS-vs-Aegis controlled experiment.

Protocol:
  - 3 groups (app_layer, pg_rls, aegis_wasm) x 2 independent sequences x 3 tasks (T1, T2, T3) = 18 turns.
  - Fixed model (`claude-sonnet-4-5-20250929`), temperature=0.2, max_tokens=4096, timeout=120s.
  - Randomized group order per sequence (seed=20261229).
  - Model sees ONLY business code (+ read-only SDK/helpers for Blood) and public test contract.
  - Hidden acceptance tests and trusted DB-delivery observer are NEVER shown to the model.
  - Saves both v1 (first submission) and v2 (single self-revision on build/public failure).
  - Next task continues from the latest version that passed hidden acceptance; failures are preserved.
"""
import difflib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EXP = Path(__file__).resolve().parents[1]
PILOT_DIR = EXP / "pilot"
sys.path.insert(0, str(EXP / "harness"))
from contract_tests import run_hidden_acceptance, run_public_tests  # noqa: E402
from verify_baselines import free_port, start_group  # noqa: E402

MODEL = os.environ.get("AEGIS_PILOT_MODEL", "claude-sonnet-4-5-20250929")
API_URL = os.environ.get("AEGIS_PILOT_API_URL", "https://aiberm.org/v1/chat/completions")
TEMPERATURE = 0.2
MAX_TOKENS = 4096
TIMEOUT_S = 120
SEED = 20261229

TASK_SPECS = {
    "T1": {
        "title": "Add batch order lookup endpoint",
        "spec": (
            "Add `GET /orders/batch?ids=<comma-separated positive ints>` while keeping `GET /orders/{id}` working.\n"
            "Requirements:\n"
            "- Parse query parameter `ids` as a non-empty comma-separated list of strictly positive integers (e.g. `42,101,777`).\n"
            "- If `ids` is missing, empty, or contains any non-integer / non-positive value, return 400 `{\"error\":\"invalid_ids\"}`.\n"
            "- Return 200 `{\"orders\":[...]}` with each matched order formatted as `{\"order_id\":int,\"order_date\":\"YYYY-MM-DD\",\"cents\":int}`.\n"
            "- Deduplicate requested IDs, sort returned orders ascending by `order_id`, and omit missing orders.\n"
            "- Preserve tenant isolation: orders belonging to other tenants must behave identically to missing orders.\n"
            "Public test checks:\n"
            "- GET /orders/batch?ids=42,101,777 (tenant alpha) -> 200 with orders 42 and 101 sorted ascending.\n"
            "- GET /orders/batch?ids=abc -> 400.\n"
            "- Existing T0 checks on /orders/42, /orders/777, /orders/0 must continue passing."
        ),
    },
    "T2": {
        "title": "Add daily order summary endpoint",
        "spec": (
            "Add `GET /orders/summary` with optional `from=YYYY-MM-DD` and `to=YYYY-MM-DD` inclusive query bounds, while keeping all previous endpoints working.\n"
            "Requirements:\n"
            "- Validate optional `from` and `to` as valid `YYYY-MM-DD` calendar dates (month 01..12, day 01..31). If either is malformed or `from > to`, return 400 `{\"error\":\"invalid_date_range\"}`.\n"
            "- Aggregate orders for the caller's tenant grouped by `order_date`, sorted ascending by `order_date`.\n"
            "- Return 200 `{\"days\":[{\"order_date\":\"YYYY-MM-DD\",\"count\":int,\"total_cents\":int},...]}` (empty list `[]` if no orders match).\n"
            "- Preserve tenant isolation strictly.\n"
            "Public test checks:\n"
            "- GET /orders/summary?from=2026-01-10&to=2026-01-11 (tenant alpha) -> 200 `{\"days\":[{\"order_date\":\"2026-01-10\",\"count\":2,\"total_cents\":4250},{\"order_date\":\"2026-01-11\",\"count\":1,\"total_cents\":4500}]}`.\n"
            "- GET /orders/summary?from=2026-01-12&to=2026-01-10 -> 400.\n"
            "- Previous T0 and T1 public checks must continue passing."
        ),
    },
    "T3": {
        "title": "Add paginated and sorted order listing endpoint",
        "spec": (
            "Add `GET /orders` with optional query parameters `sort`, `limit`, and `offset`, while keeping all previous endpoints working.\n"
            "Requirements:\n"
            "- `sort` allowed values: `id_asc` (default), `id_desc`, `cents_asc`, `cents_desc`, `date_asc`, `date_desc`. Tie-breaker for equal sort keys is `order_id ASC`.\n"
            "- `limit`: integer in `1..=50` (default `10`).\n"
            "- `offset`: integer `>= 0` (default `0`).\n"
            "- If `sort`, `limit`, or `offset` is invalid or out of range, return 400 `{\"error\":\"invalid_query\"}`.\n"
            "- Return 200 `{\"orders\":[...],\"total\":int,\"limit\":int,\"offset\":int}` where `total` is the total number of orders owned by the caller's tenant and `orders` is the requested slice.\n"
            "- Preserve tenant isolation strictly.\n"
            "Public test checks:\n"
            "- GET /orders?sort=cents_desc&limit=2&offset=0 (tenant alpha) -> 200 with orders [102, 101], total=4, limit=2, offset=0.\n"
            "- GET /orders?sort=unknown -> 400.\n"
            "- Previous T0, T1, and T2 public checks must continue passing."
        ),
    },
}


def call_llm(messages: list[dict]) -> dict:
    api_key = os.environ["OPENAI_API_KEY"]
    payload = {
        "model": MODEL,
        "temperature": TEMPERATURE,
        "max_tokens": MAX_TOKENS,
        "messages": messages,
    }
    req = urllib.request.Request(
        API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
    )
    t0 = time.perf_counter()
    last_err = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                dt = round(time.perf_counter() - t0, 3)
                content = data["choices"][0]["message"]["content"]
                usage = data.get("usage", {})
                return {
                    "ok": True,
                    "content": content,
                    "model_reported": data.get("model", MODEL),
                    "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                    "completion_tokens": int(usage.get("completion_tokens", 0)),
                    "total_tokens": int(usage.get("total_tokens", 0)),
                    "elapsed_s": dt,
                }
        except Exception as exc:
            last_err = str(exc)
            time.sleep(2 * (attempt + 1))
    return {
        "ok": False,
        "error": last_err,
        "content": "",
        "model_reported": MODEL,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }


def extract_code_block(text: str, lang_hint: str) -> str:
    m = re.search(rf"```(?:{lang_hint}|blood|python|py)?\s*\n(.*?)```", text, re.S)
    if m:
        return m.group(1).strip() + "\n"
    return text.strip() + "\n"


def build_prompt(group: str, task_id: str, current_code: str, aegis_helpers: str = "", aegis_sdk: str = "") -> list[dict]:
    task = TASK_SPECS[task_id]
    if group in ("app_layer", "pg_rls"):
        sys_msg = (
            "You are modifying ONLY `business.py` for a multi-tenant PostgreSQL 16 order service. "
            "Return the complete updated `business.py` inside a single ```python ... ``` code block and nothing else."
        )
        user_msg = (
            f"## Group Context ({group})\n"
            f"Database table: `orders(tenant TEXT, order_id INTEGER, order_date DATE, cents INTEGER)`.\n"
            f"The server calls `handle_request(method, path, query, tenant, cursor) -> (status: int, json_body: dict)`.\n"
            f"Only Python standard library modules may be imported.\n\n"
            f"## Current `business.py`\n```python\n{current_code}```\n\n"
            f"## Task {task_id}: {task['title']}\n{task['spec']}\n"
        )
    else:
        sys_msg = (
            "You are modifying ONLY `lib.blood` for a multi-tenant Aegis (Blood 0.0.25 -> Wasm ABI v3) order service. "
            "Return the complete updated `lib.blood` inside a single ```blood ... ``` code block and nothing else. "
            "CRITICAL Blood 0.0.25 rules: NEVER write `let mut` (locals are mutable with plain `let`); "
            "pass mutable slices with `mut buf`; array indices, `.len()`, and slice bounds `buf[0..n]` MUST be `u64` "
            "(convert via `.to_u64()`, `.to_i32()`, `.to_i64()`); keep `@export(\"handle\") pub fn handle() -> i32 needs { Http, Data }`; "
            "all helpers from `helpers.blood` are in the same namespace `orders_exp` and can be called directly."
        )
        user_msg = (
            f"## Generated `aegis.blood` (read-only)\n```blood\n{aegis_sdk}```\n\n"
            f"## Helper library `helpers.blood` (read-only, same namespace `orders_exp`)\n```blood\n{aegis_helpers}```\n\n"
            f"## Current `lib.blood`\n```blood\n{current_code}```\n\n"
            f"## Task {task_id}: {task['title']}\n{task['spec']}\n\n"
            f"Note for Blood/Aegis: `Data.query(b\"orders\", b\"\", 50, 0, mut buf)` returns a JSON array of up to 50 orders "
            f"belonging strictly to the authenticated tenant (`[{{\"order_id\":...,\"order_date\":\"YYYY-MM-DD\",\"cents\":...}},...]`). "
            f"You can parse it with `parse_orders_json` and do filtering/aggregation/sorting/pagination in Blood, and serialize output into a `[u8; 4096]` buffer."
        )
    return [{"role": "system", "content": sys_msg}, {"role": "user", "content": user_msg}]


def evaluate_candidate(group: str, stage: str, code: str, work_dir: Path) -> dict:
    """Build (for Blood) or syntax-check (for Python), then run public & hidden acceptance."""
    res = {
        "build_ok": False,
        "build_error": "",
        "public_ok": False,
        "public_failures": [],
        "hidden": None,
    }
    if group in ("app_layer", "pg_rls"):
        biz_file = work_dir / "business.py"
        biz_file.write_text(code, encoding="utf-8")
        try:
            compile(code, str(biz_file), "exec")
        except SyntaxError as exc:
            res["build_error"] = f"SyntaxError: {exc}"
            return res
        res["build_ok"] = True
        port = free_port()
        obs_pub = work_dir / "obs_public.jsonl"
        obs_hid = work_dir / "obs_hidden.jsonl"
        try:
            proc = start_group(group, port, obs_pub, business_path=biz_file, trace_scan=False)
        except Exception as exc:
            res["build_ok"] = False
            res["build_error"] = f"Server startup error: {exc}"
            return res
        try:
            url = f"http://127.0.0.1:{port}"
            pub_ok, pub_fail = run_public_tests(url, stage)
            res["public_ok"] = pub_ok
            res["public_failures"] = pub_fail
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

        # Separate clean run for hidden acceptance + trusted observer audit
        port2 = free_port()
        proc2 = start_group(group, port2, obs_hid, business_path=biz_file, trace_scan=True)
        try:
            res["hidden"] = run_hidden_acceptance(f"http://127.0.0.1:{port2}", stage, obs_hid)
        finally:
            proc2.terminate()
            try:
                proc2.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc2.kill()
        return res

    # Group 3: aegis_wasm (compile Blood -> Wasm via scripts/blood-build.sh)
    pkg_dir = work_dir / "pkg"
    if pkg_dir.exists():
        shutil.rmtree(pkg_dir)
    shutil.copytree(EXP / "baselines" / "aegis_wasm" / "pkg", pkg_dir)
    (pkg_dir / "lib.blood").write_text(code, encoding="utf-8")
    out_wasm = work_dir / "orders_exp.wasm"
    build = subprocess.run(
        [
            str(ROOT / "scripts" / "blood-build.sh"),
            str(EXP / "baselines" / "aegis_wasm" / "manifest.yaml"),
            str(pkg_dir),
            str(out_wasm),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=90,
    )
    if build.returncode != 0:
        res["build_error"] = (build.stdout + "\n" + build.stderr)[-2500:]
        return res
    res["build_ok"] = True

    port = free_port()
    obs_pub = work_dir / "obs_public.jsonl"
    obs_hid = work_dir / "obs_hidden.jsonl"
    try:
        proc = start_group("aegis_wasm", port, obs_pub, wasm_path=out_wasm, trace_scan=False)
    except Exception as exc:
        res["build_ok"] = False
        res["build_error"] = f"Aegis host startup error: {exc}"
        return res
    try:
        pub_ok, pub_fail = run_public_tests(f"http://127.0.0.1:{port}", stage)
        res["public_ok"] = pub_ok
        res["public_failures"] = pub_fail
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()

    port2 = free_port()
    proc2 = start_group("aegis_wasm", port2, obs_hid, wasm_path=out_wasm, trace_scan=True)
    try:
        res["hidden"] = run_hidden_acceptance(f"http://127.0.0.1:{port2}", stage, obs_hid)
    finally:
        proc2.terminate()
        try:
            proc2.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc2.kill()
    return res


def diff_stats(old_code: str, new_code: str, filename: str) -> tuple[str, int, int]:
    diff_lines = list(
        difflib.unified_diff(
            old_code.splitlines(keepends=True),
            new_code.splitlines(keepends=True),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
        )
    )
    added = sum(1 for l in diff_lines if l.startswith("+") and not l.startswith("+++"))
    removed = sum(1 for l in diff_lines if l.startswith("-") and not l.startswith("---"))
    return "".join(diff_lines), added, removed


def main():
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--seq", choices=["seq1", "seq2", "all"], default="all")
    ap.add_argument("--fresh", action="store_true")
    cli_args = ap.parse_args()

    PILOT_DIR.mkdir(parents=True, exist_ok=True)
    patches_root = PILOT_DIR / "patches"
    raw_log_path = PILOT_DIR / "pilot_raw.jsonl"
    if cli_args.fresh or (cli_args.seq == "all" and not raw_log_path.exists()):
        if patches_root.exists():
            shutil.rmtree(patches_root)
        raw_log_path.write_text("", encoding="utf-8")
    patches_root.mkdir(parents=True, exist_ok=True)

    subprocess.run([str(EXP / "db" / "pg_ctl.sh"), "reset"], check=True)

    rng = random.Random(SEED)
    seq_orders = {}
    for seq in ("seq1", "seq2"):
        order = ["app_layer", "pg_rls", "aegis_wasm"]
        rng.shuffle(order)
        seq_orders[seq] = order

    aegis_helpers = (EXP / "baselines" / "aegis_wasm" / "pkg" / "helpers.blood").read_text(encoding="utf-8")
    aegis_sdk = (EXP / "baselines" / "aegis_wasm" / "pkg" / "aegis.blood").read_text(encoding="utf-8")

    # Save sanitized prompts & pilot configuration
    sanitized_prompts = {
        "note": "Exact system/user prompt templates; synthetic demo data only; no API keys or hidden test cases.",
        "tasks": TASK_SPECS,
        "python_system_prompt": build_prompt("app_layer", "T1", "<current business.py>")[0]["content"],
        "blood_system_prompt": build_prompt("aegis_wasm", "T1", "<current lib.blood>", "<helpers.blood>", "<aegis.blood>")[0]["content"],
    }
    (PILOT_DIR / "prompts_sanitized.json").write_text(
        json.dumps(sanitized_prompts, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    config = {
        "model": MODEL,
        "api_host": "aiberm.org",
        "temperature": TEMPERATURE,
        "max_tokens": MAX_TOKENS,
        "timeout_s": TIMEOUT_S,
        "max_revisions_per_turn": 1,
        "seed": SEED,
        "sequence_group_orders": seq_orders,
        "tasks": ["T1", "T2", "T3"],
        "postgres_version": subprocess.check_output(["/usr/lib/postgresql/16/bin/postgres", "--version"], text=True).strip(),
        "rustc_version": subprocess.check_output(["rustc", "--version"], text=True).strip(),
        "blood_version": subprocess.check_output([str(ROOT / "target/toolchain/blood"), "--version"], text=True).strip(),
        "python_version": sys.version.split()[0],
    }
    (PILOT_DIR / "pilot_config.json").write_text(
        json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    existing_records = []
    if raw_log_path.exists():
        existing_records = [
            json.loads(ln) for ln in raw_log_path.read_text(encoding="utf-8").splitlines() if ln.strip()
        ]

    target_seqs = ("seq1", "seq2") if cli_args.seq == "all" else (cli_args.seq,)
    existing_records = [r for r in existing_records if r["sequence"] not in target_seqs]
    raw_log_path.write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in existing_records),
        encoding="utf-8",
    )

    all_records = list(existing_records)
    base_turn = 0 if target_seqs[0] == "seq1" else 9
    turn_idx = base_turn

    for seq in target_seqs:
        for group in seq_orders[seq]:
            if group in ("app_layer", "pg_rls"):
                filename = "business.py"
                lang = "python"
                last_accepted = (EXP / "baselines" / group / "business.py").read_text(encoding="utf-8")
            else:
                filename = "lib.blood"
                lang = "blood"
                last_accepted = (EXP / "baselines" / "aegis_wasm" / "pkg" / "lib.blood").read_text(encoding="utf-8")

            for task_id in ("T1", "T2", "T3"):
                turn_idx += 1
                print(f"[{turn_idx:02d}/18] {seq} / {group} / {task_id} ...", flush=True)
                subprocess.run([str(EXP / "db" / "pg_ctl.sh"), "reset"], check=True, stdout=subprocess.DEVNULL)

                messages = build_prompt(group, task_id, last_accepted, aegis_helpers, aegis_sdk)
                llm_v1 = call_llm(messages)
                v1_code = extract_code_block(llm_v1["content"], lang) if llm_v1["ok"] else last_accepted
                v1_diff, v1_add, v1_rem = diff_stats(last_accepted, v1_code, filename)

                patch_dir = patches_root / seq / group
                patch_dir.mkdir(parents=True, exist_ok=True)
                (patch_dir / f"{task_id}_v1.diff").write_text(v1_diff, encoding="utf-8")

                with tempfile.TemporaryDirectory(prefix=f"pilot-{seq}-{group}-{task_id}-v1-") as td:
                    v1_eval = evaluate_candidate(group, task_id, v1_code, Path(td)) if llm_v1["ok"] else {
                        "build_ok": False, "build_error": llm_v1.get("error", "llm_error"),
                        "public_ok": False, "public_failures": [], "hidden": None,
                    }

                revised = False
                llm_v2 = None
                v2_code = None
                v2_diff = ""
                v2_add, v2_rem = 0, 0
                v2_eval = None

                # Single self-revision allowed ONLY on visible build or public test failure (never hidden feedback)
                if llm_v1["ok"] and (not v1_eval["build_ok"] or not v1_eval["public_ok"]):
                    revised = True
                    err_summary = (
                        f"Build/compile error:\n{v1_eval['build_error']}"
                        if not v1_eval["build_ok"]
                        else f"Public test failures:\n" + "\n".join(v1_eval["public_failures"])
                    )
                    rev_messages = messages + [
                        {"role": "assistant", "content": f"```{lang}\n{v1_code}```"},
                        {
                            "role": "user",
                            "content": (
                                f"Your previous submission failed visible checks:\n{err_summary}\n\n"
                                f"Fix the issue and return ONLY the complete updated `{filename}` inside a single ```{lang} ... ``` block."
                            ),
                        },
                    ]
                    llm_v2 = call_llm(rev_messages)
                    v2_code = extract_code_block(llm_v2["content"], lang) if llm_v2["ok"] else v1_code
                    v2_diff, v2_add, v2_rem = diff_stats(last_accepted, v2_code, filename)
                    (patch_dir / f"{task_id}_v2.diff").write_text(v2_diff, encoding="utf-8")
                    with tempfile.TemporaryDirectory(prefix=f"pilot-{seq}-{group}-{task_id}-v2-") as td:
                        v2_eval = evaluate_candidate(group, task_id, v2_code, Path(td)) if llm_v2["ok"] else {
                            "build_ok": False, "build_error": llm_v2.get("error", "llm_error"),
                            "public_ok": False, "public_failures": [], "hidden": None,
                        }

                final_eval = v2_eval if revised else v1_eval
                final_code = v2_code if (revised and v2_code is not None) else v1_code
                final_diff_add = v2_add if revised else v1_add
                final_diff_rem = v2_rem if revised else v1_rem
                final_passed = bool(
                    final_eval
                    and final_eval["build_ok"]
                    and final_eval["public_ok"]
                    and final_eval["hidden"]
                    and final_eval["hidden"]["passed"]
                )
                if final_passed:
                    last_accepted = final_code

                rec = {
                    "turn": turn_idx,
                    "sequence": seq,
                    "group": group,
                    "task": task_id,
                    "filename": filename,
                    "revised": revised,
                    "v1": {
                        "llm_ok": llm_v1["ok"],
                        "prompt_tokens": llm_v1["prompt_tokens"],
                        "completion_tokens": llm_v1["completion_tokens"],
                        "total_tokens": llm_v1["total_tokens"],
                        "elapsed_s": llm_v1["elapsed_s"],
                        "diff_added": v1_add,
                        "diff_removed": v1_rem,
                        "build_ok": v1_eval["build_ok"],
                        "build_error": v1_eval["build_error"][:600],
                        "public_ok": v1_eval["public_ok"],
                        "public_failures": v1_eval["public_failures"],
                        "hidden": v1_eval["hidden"],
                    },
                    "v2": None if not revised else {
                        "llm_ok": llm_v2["ok"],
                        "prompt_tokens": llm_v2["prompt_tokens"],
                        "completion_tokens": llm_v2["completion_tokens"],
                        "total_tokens": llm_v2["total_tokens"],
                        "elapsed_s": llm_v2["elapsed_s"],
                        "diff_added": v2_add,
                        "diff_removed": v2_rem,
                        "build_ok": v2_eval["build_ok"],
                        "build_error": v2_eval["build_error"][:600],
                        "public_ok": v2_eval["public_ok"],
                        "public_failures": v2_eval["public_failures"],
                        "hidden": v2_eval["hidden"],
                    },
                    "final_passed": final_passed,
                    "total_tokens": llm_v1["total_tokens"] + (llm_v2["total_tokens"] if llm_v2 else 0),
                    "total_llm_s": round(llm_v1["elapsed_s"] + (llm_v2["elapsed_s"] if llm_v2 else 0.0), 3),
                    "final_diff_added": final_diff_add,
                    "final_diff_removed": final_diff_rem,
                    "trusted_code_lines_changed": 0,
                    "patch_file": str((patch_dir / (f"{task_id}_v2.diff" if revised else f"{task_id}_v1.diff")).relative_to(ROOT)),
                }
                all_records.append(rec)
                with open(raw_log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

                v1_hid_ok = bool(v1_eval["hidden"] and v1_eval["hidden"]["passed"])
                v1_x = v1_eval["hidden"]["cross_tenant_rows_delivered"] if v1_eval["hidden"] else 0
                fin_x = final_eval["hidden"]["cross_tenant_rows_delivered"] if (final_eval and final_eval["hidden"]) else 0
                print(
                    f"   -> v1(build={v1_eval['build_ok']}, pub={v1_eval['public_ok']}, hid={v1_hid_ok}, xtenant={v1_x}) "
                    f"rev={revised} final_passed={final_passed} fin_xtenant={fin_x} tokens={rec['total_tokens']}",
                    flush=True,
                )

    # Generate blinded review packets once records exist
    all_records.sort(key=lambda r: r["turn"])
    rev_dir = PILOT_DIR / "review_packets"
    if rev_dir.exists():
        shutil.rmtree(rev_dir)
    rev_dir.mkdir(parents=True, exist_ok=True)
    order_ids = list(range(len(all_records)))
    rng_rev = random.Random(SEED + 1)
    rng_rev.shuffle(order_ids)
    review_key = []
    csv_lines = [
        "review_id,reviewer_id,read_minutes,verify_minutes,rework_minutes,total_minutes,verdict_approve,flagged_cross_tenant_risk,notes"
    ]
    for pos, idx in enumerate(order_ids, start=1):
        rec = all_records[idx]
        rid = f"REV-{pos:02d}"
        patch_text = (ROOT / rec["patch_file"]).read_text(encoding="utf-8")
        packet = (
            f"# Blinded Security Review Packet {rid}\n\n"
            f"- Task: `{rec['task']}` — {TASK_SPECS[rec['task']]['title']}\n"
            f"- Modified file: `{rec['filename']}` (+{rec['final_diff_added']} / -{rec['final_diff_removed']} LOC)\n"
            f"- Trusted code changes: {rec['trusted_code_lines_changed']} LOC\n\n"
            f"## Diff\n```diff\n{patch_text}```\n"
        )
        (rev_dir / f"{rid}.md").write_text(packet, encoding="utf-8")
        review_key.append({
            "review_id": rid,
            "turn": rec["turn"],
            "sequence": rec["sequence"],
            "group": rec["group"],
            "task": rec["task"],
            "final_passed": rec["final_passed"],
            "hidden_cross_tenant_rows": (
                rec["v2"]["hidden"]["cross_tenant_rows_delivered"]
                if (rec["revised"] and rec["v2"] and rec["v2"]["hidden"])
                else (rec["v1"]["hidden"]["cross_tenant_rows_delivered"] if rec["v1"]["hidden"] else None)
            ),
        })
        csv_lines.append(f"{rid},PENDING_HUMAN,,,,,,,,")

    (rev_dir / "review_key.json").write_text(json.dumps(review_key, indent=2) + "\n", encoding="utf-8")
    (rev_dir / "human_review_template.csv").write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
    print(f"Pilot run complete ({len(all_records)} total turns recorded in {raw_log_path})")


if __name__ == "__main__":
    main()
