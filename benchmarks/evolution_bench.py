#!/usr/bin/env python3
"""M6 four-group evolution benchmark & TCB growth collector (see docs/14-benchmarks.md).

Measures:
  - Trusted vs. business source line counts (for R = delta_TCB / delta_business)
  - Native A/B/C comparative suite execution (via `cargo test --locked --test evolution_suite`)
  - Hermit D image metrics from `target/hermit/commerce/plan.json` (when built)
"""
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def count_lines(paths):
    total = 0
    for p in paths:
        if p.is_file():
            total += len(p.read_text(errors="replace").splitlines())
    return total


def main():
    trusted_files = sorted((ROOT / "src").rglob("*.rs"))
    business_files = sorted((ROOT / "examples").rglob("*.blood")) + sorted(
        (ROOT / "examples").rglob("*.wat")
    )
    policy_files = sorted((ROOT / "examples").rglob("*.yaml"))

    t0 = time.perf_counter()
    res = subprocess.run(
        ["cargo", "test", "--locked", "--test", "evolution_suite"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    if res.returncode != 0:
        sys.stderr.write(res.stdout + res.stderr)
        sys.exit(res.returncode)

    hermit_plan = ROOT / "target/hermit/commerce/plan.json"
    group_d = json.loads(hermit_plan.read_text()) if hermit_plan.is_file() else None

    rustc_ver = subprocess.check_output(["rustc", "--version"], text=True).strip()
    report = {
        "rustc": rustc_ver,
        "code_lines": {
            "trusted_rust_src": count_lines(trusted_files),
            "sample_business_blood_and_wat": count_lines(business_files),
            "sample_manifests_yaml": count_lines(policy_files),
        },
        "groups": {
            "A_plain_rust": {
                "enforces_ifc": False,
                "verified_in": "tests/evolution_suite.rs",
            },
            "B_constrained_rust_grant": {
                "enforces_ifc": True,
                "exfil_deliveries": 0,
                "verified_in": "tests/evolution_suite.rs",
            },
            "C_wasm_aegis_native": {
                "enforces_ifc": True,
                "exfil_deliveries": 0,
                "verified_in": "tests/evolution_suite.rs",
                "suite_wall_ms": elapsed_ms,
            },
            "D_wasm_aegis_hermit": group_d,
        },
        "limitations": [
            "Synthetic benchmark tasks; does not measure real LLM generation token cost or human review effort.",
            "R = delta_TCB / delta_business must be computed across multi-version commit series rather than a single snapshot.",
        ],
    }

    out = ROOT / "target/m6-evolution-report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
