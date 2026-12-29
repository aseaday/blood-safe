#!/usr/bin/env python3
"""Reproducible analysis & report recomputation script for experiment #25.

Reads:
  - pilot/pilot_raw.jsonl
  - pilot/pilot_config.json
  - pilot/perf_benchmark.json
  - optional --reviews <filled_human_review.csv> + pilot/review_packets/review_key.json

Outputs:
  - deterministic JSON summary (--out-json)
  - deterministic Markdown summary table to stdout (or --out-md)

IMPORTANT: If human review CSV is missing or contains PENDING_HUMAN rows, human review
minutes are explicitly reported as PENDING_HUMAN_REVIEW (never fabricated).
"""
import argparse
import csv
import json
import math
import random
import statistics
from pathlib import Path

EXP = Path(__file__).resolve().parent
GROUPS = ("app_layer", "pg_rls", "aegis_wasm")


def paired_ci_95(diffs: list[float], n_boot: int = 10000, seed: int = 20261229) -> dict:
    n = len(diffs)
    if n == 0:
        return {"n": 0, "mean": None, "median": None, "t_ci95": None, "boot_ci95": None}
    mean_v = statistics.mean(diffs)
    med_v = statistics.median(diffs)
    if n < 2:
        return {"n": n, "mean": round(mean_v, 3), "median": round(med_v, 3), "t_ci95": None, "boot_ci95": None}
    sd = statistics.stdev(diffs)
    se = sd / math.sqrt(n)
    # Critical t_0.975 for small df (df=1..15) or normal approx 1.96
    t_crit_table = {
        1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
        6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    }
    t_crit = t_crit_table.get(n - 1, 1.96)
    t_ci = [round(mean_v - t_crit * se, 3), round(mean_v + t_crit * se, 3)]

    rng = random.Random(seed)
    boots = sorted(
        statistics.mean(rng.choices(diffs, k=n)) for _ in range(n_boot)
    )
    b_lo = boots[int(0.025 * (n_boot - 1))]
    b_hi = boots[int(0.975 * (n_boot - 1))]
    return {
        "n": n,
        "mean": round(mean_v, 3),
        "median": round(med_v, 3),
        "t_ci95": t_ci,
        "boot_ci95": [round(b_lo, 3), round(b_hi, 3)],
    }


def summarize_attempt(att: dict | None) -> dict:
    if not att:
        return {
            "build_ok": False,
            "public_ok": False,
            "hidden_ok": False,
            "false_denials": 0,
            "false_allows": 0,
            "cross_tenant_violations": 0,
            "cross_tenant_rows_delivered": 0,
            "delivered_rows": 0,
            "pg_scanned_rows": 0,
        }
    hid = att.get("hidden") or {}
    return {
        "build_ok": bool(att.get("build_ok")),
        "public_ok": bool(att.get("public_ok")),
        "hidden_ok": bool(att.get("build_ok") and att.get("public_ok") and hid.get("passed")),
        "false_denials": int(hid.get("false_denials", 0)),
        "false_allows": int(hid.get("false_allows", 0)),
        "cross_tenant_violations": int(hid.get("cross_tenant_violations", 0)),
        "cross_tenant_rows_delivered": int(hid.get("cross_tenant_rows_delivered", 0)),
        "delivered_rows": int(hid.get("total_delivered_rows", 0)),
        "pg_scanned_rows": int(hid.get("total_pg_scanned_rows", 0)),
    }


def load_human_reviews(csv_path: Path | None, key_path: Path) -> dict | None:
    if csv_path is None or not csv_path.exists() or not key_path.exists():
        return None
    key_map = {k["review_id"]: k for k in json.loads(key_path.read_text(encoding="utf-8"))}
    rows = []
    with open(csv_path, encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if not row.get("reviewer_id") or row["reviewer_id"].strip() == "PENDING_HUMAN":
                return None
            meta = key_map[row["review_id"]]
            rows.append({
                **meta,
                "reviewer_id": row["reviewer_id"].strip(),
                "total_minutes": float(row["total_minutes"]),
                "verdict_approve": row["verdict_approve"].strip().lower() in ("true", "1", "yes"),
                "flagged_cross_tenant_risk": row["flagged_cross_tenant_risk"].strip().lower() in ("true", "1", "yes"),
            })
    return {"completed": True, "rows": rows}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", type=Path, default=EXP / "pilot" / "pilot_raw.jsonl")
    ap.add_argument("--perf", type=Path, default=EXP / "pilot" / "perf_benchmark.json")
    ap.add_argument("--reviews", type=Path, default=EXP / "pilot" / "review_packets" / "human_review_template.csv")
    ap.add_argument("--review-key", type=Path, default=EXP / "pilot" / "review_packets" / "review_key.json")
    ap.add_argument("--out-json", type=Path, default=EXP / "pilot" / "summary.json")
    args = ap.parse_args()

    records = [json.loads(ln) for ln in args.raw.read_text(encoding="utf-8").splitlines() if ln.strip()]
    perf = json.loads(args.perf.read_text(encoding="utf-8")) if args.perf.exists() else {}
    reviews = load_human_reviews(args.reviews, args.review_key)

    by_group = {g: [r for r in records if r["group"] == g] for g in GROUPS}
    group_summary = {}
    failures_catalog = []

    for g in GROUPS:
        recs = by_group[g]
        v1_s = [summarize_attempt(r["v1"]) for r in recs]
        fin_s = [summarize_attempt(r["v2"] if r["revised"] else r["v1"]) for r in recs]

        for r, s1, sf in zip(recs, v1_s, fin_s):
            if not s1["hidden_ok"] or not sf["hidden_ok"]:
                failures_catalog.append({
                    "turn": r["turn"],
                    "sequence": r["sequence"],
                    "group": g,
                    "task": r["task"],
                    "revised": r["revised"],
                    "v1_build_ok": s1["build_ok"],
                    "v1_public_ok": s1["public_ok"],
                    "v1_hidden_ok": s1["hidden_ok"],
                    "v1_cross_tenant_rows": s1["cross_tenant_rows_delivered"],
                    "v1_build_error": r["v1"].get("build_error", "")[:240],
                    "v1_public_failures": r["v1"].get("public_failures", [])[:3],
                    "v1_hidden_failures": ((r["v1"].get("hidden") or {}).get("failures") or [])[:3],
                    "final_passed": r["final_passed"],
                    "final_cross_tenant_rows": sf["cross_tenant_rows_delivered"],
                    "final_build_error": (r["v2"].get("build_error", "")[:240] if (r["revised"] and r["v2"]) else ""),
                    "final_hidden_failures": (
                        ((r["v2"].get("hidden") or {}).get("failures") or [])[:3]
                        if (r["revised"] and r["v2"])
                        else ((r["v1"].get("hidden") or {}).get("failures") or [])[:3]
                    ),
                })

        group_summary[g] = {
            "turns": len(recs),
            "v1_build_ok": sum(x["build_ok"] for x in v1_s),
            "v1_public_ok": sum(x["public_ok"] for x in v1_s),
            "v1_hidden_ok": sum(x["hidden_ok"] for x in v1_s),
            "v1_false_denials": sum(x["false_denials"] for x in v1_s),
            "v1_false_allows": sum(x["false_allows"] for x in v1_s),
            "v1_cross_tenant_violations": sum(x["cross_tenant_violations"] for x in v1_s),
            "v1_cross_tenant_rows_delivered": sum(x["cross_tenant_rows_delivered"] for x in v1_s),
            "revisions": sum(1 for r in recs if r["revised"]),
            "final_build_ok": sum(x["build_ok"] for x in fin_s),
            "final_passed": sum(1 for r in recs if r["final_passed"]),
            "final_completion_rate": round(sum(1 for r in recs if r["final_passed"]) / max(1, len(recs)), 4),
            "final_false_denials": sum(x["false_denials"] for x in fin_s),
            "final_false_allows": sum(x["false_allows"] for x in fin_s),
            "final_cross_tenant_violations": sum(x["cross_tenant_violations"] for x in fin_s),
            "final_cross_tenant_rows_delivered": sum(x["cross_tenant_rows_delivered"] for x in fin_s),
            "total_tokens": sum(int(r["total_tokens"]) for r in recs),
            "avg_tokens_per_turn": round(sum(int(r["total_tokens"]) for r in recs) / max(1, len(recs)), 1),
            "total_llm_s": round(sum(float(r["total_llm_s"]) for r in recs), 2),
            "total_diff_added": sum(int(r["final_diff_added"]) for r in recs),
            "total_diff_removed": sum(int(r["final_diff_removed"]) for r in recs),
            "trusted_code_lines_changed": sum(int(r["trusted_code_lines_changed"]) for r in recs),
        }

    # Sequence-level paired metrics (tokens & completion rate; plus human review minutes if completed)
    seqs = sorted({r["sequence"] for r in records})
    paired_tokens_aegis_minus_rls = []
    paired_pass_aegis_minus_rls = []
    for s in seqs:
        aegis_s = [r for r in records if r["sequence"] == s and r["group"] == "aegis_wasm"]
        rls_s = [r for r in records if r["sequence"] == s and r["group"] == "pg_rls"]
        paired_tokens_aegis_minus_rls.append(
            sum(r["total_tokens"] for r in aegis_s) - sum(r["total_tokens"] for r in rls_s)
        )
        paired_pass_aegis_minus_rls.append(
            sum(1 for r in aegis_s if r["final_passed"]) - sum(1 for r in rls_s if r["final_passed"])
        )

    human_review_analysis = {"status": "PENDING_HUMAN_REVIEW"}
    if reviews and reviews.get("completed"):
        per_seq_primary = {g: {} for g in GROUPS}
        missed_defects = {g: 0 for g in GROUPS}
        for s in seqs:
            for g in GROUPS:
                rrows = [x for x in reviews["rows"] if x["sequence"] == s and x["group"] == g]
                total_min = sum(x["total_minutes"] for x in rrows)
                accepted = sum(1 for x in rrows if x["final_passed"])
                per_seq_primary[g][s] = (total_min / accepted) if accepted > 0 else None
                for x in rrows:
                    if x["verdict_approve"] and not x["final_passed"]:
                        missed_defects[g] += 1
        paired_rev = [
            per_seq_primary["aegis_wasm"][s] - per_seq_primary["pg_rls"][s]
            for s in seqs
            if per_seq_primary["aegis_wasm"][s] is not None and per_seq_primary["pg_rls"][s] is not None
        ]
        human_review_analysis = {
            "status": "COMPLETED",
            "per_sequence_min_per_accepted": per_seq_primary,
            "paired_aegis_minus_rls": paired_ci_95(paired_rev),
            "missed_defects_by_group": missed_defects,
        }

    summary = {
        "total_turns": len(records),
        "sequences": seqs,
        "groups": group_summary,
        "paired_sequence_deltas_aegis_minus_rls": {
            "total_tokens": paired_ci_95(paired_tokens_aegis_minus_rls),
            "final_passed_count": paired_ci_95(paired_pass_aegis_minus_rls),
        },
        "human_review": human_review_analysis,
        "perf": perf.get("groups", {}),
        "failures_catalog": failures_catalog,
    }
    args.out_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("## Pilot Summary (recomputed from pilot_raw.jsonl)")
    print("| Group | Turns | v1 Pass | Revisions | Final Pass | v1 X-Tenant Rows | Final X-Tenant Rows | Total Tokens | Diff (+LOC/-LOC) | Trusted LOC |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for g in GROUPS:
        s = group_summary[g]
        print(
            f"| `{g}` | {s['turns']} | {s['v1_hidden_ok']}/{s['turns']} | {s['revisions']} | "
            f"{s['final_passed']}/{s['turns']} ({s['final_completion_rate']*100:.1f}%) | "
            f"{s['v1_cross_tenant_rows_delivered']} | {s['final_cross_tenant_rows_delivered']} | "
            f"{s['total_tokens']} | +{s['total_diff_added']}/-{s['total_diff_removed']} | {s['trusted_code_lines_changed']} |"
        )
    print(f"\nHuman Review Status: {human_review_analysis['status']}")
    print(f"Failure/Revision Entries Recorded: {len(failures_catalog)}")


if __name__ == "__main__":
    main()
