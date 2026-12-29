#!/usr/bin/env python3
"""Cold-start, steady-state p50/p95 latency, throughput, and peak RSS benchmark
across Group 1 (app_layer), Group 2 (pg_rls), and Group 3 (aegis_wasm) on the
exact same PostgreSQL 16.16 snapshot and concurrency levels (#25)."""
import concurrent.futures
import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EXP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EXP / "harness"))
from contract_tests import http_get  # noqa: E402
from verify_baselines import free_port, start_group  # noqa: E402


def read_peak_rss_kib(pid: int) -> int | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
    except Exception:
        return None
    return None


def measure_cold_start_ms(group: str, rounds: int = 5) -> dict:
    samples = []
    for _ in range(rounds):
        port = free_port()
        with tempfile.TemporaryDirectory() as td:
            obs = Path(td) / "obs.jsonl"
            t0 = time.perf_counter()
            proc = start_group(group, port, obs, trace_scan=False, no_shadow=True)
            try:
                st, body, _ = http_get(f"http://127.0.0.1:{port}", "/orders/42", "tok-alpha")
                dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                assert st == 200 and body.get("cents") == 1250, f"bad cold start resp {st} {body}"
                samples.append(dt_ms)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
    return {
        "rounds": rounds,
        "samples_ms": samples,
        "median_ms": round(statistics.median(samples), 3),
    }


def measure_steady_state(group: str, concurrency: int, total_requests: int = 200, warmup: int = 20) -> dict:
    port = free_port()
    with tempfile.TemporaryDirectory() as td:
        obs = Path(td) / "obs.jsonl"
        proc = start_group(group, port, obs, trace_scan=False, no_shadow=True)
        try:
            url = f"http://127.0.0.1:{port}"
            # Warmup
            for _ in range(warmup):
                st, _, _ = http_get(url, "/orders/42", "tok-alpha")
                assert st == 200

            def one_req(i: int) -> float:
                path, tok = ("/orders/42", "tok-alpha") if i % 2 == 0 else ("/orders/99", "tok-beta")
                t0 = time.perf_counter()
                st, _, _ = http_get(url, path, tok)
                dt = (time.perf_counter() - t0) * 1000.0
                assert st == 200, f"unexpected status {st}"
                return dt

            t_wall0 = time.perf_counter()
            if concurrency == 1:
                latencies = [one_req(i) for i in range(total_requests)]
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
                    latencies = list(ex.map(one_req, range(total_requests)))
            wall_s = time.perf_counter() - t_wall0
            peak_rss_kib = read_peak_rss_kib(proc.pid)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

    lat_sorted = sorted(latencies)
    p50 = lat_sorted[int(0.50 * (len(lat_sorted) - 1))]
    p95 = lat_sorted[int(0.95 * (len(lat_sorted) - 1))]
    return {
        "concurrency": concurrency,
        "requests": total_requests,
        "warmup": warmup,
        "p50_ms": round(p50, 3),
        "p95_ms": round(p95, 3),
        "throughput_rps": round(total_requests / wall_s, 2),
        "wall_s": round(wall_s, 3),
        "peak_rss_kib": peak_rss_kib,
    }


def main():
    subprocess.run([str(EXP / "db" / "pg_ctl.sh"), "reset"], check=True)
    report = {
        "postgres": subprocess.check_output(["/usr/lib/postgresql/16/bin/postgres", "--version"], text=True).strip(),
        "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip(),
        "python": sys.version.split()[0],
        "groups": {},
    }
    for group in ("app_layer", "pg_rls", "aegis_wasm"):
        cold = measure_cold_start_ms(group, rounds=5)
        c1 = measure_steady_state(group, concurrency=1, total_requests=200, warmup=20)
        c4 = measure_steady_state(group, concurrency=4, total_requests=200, warmup=20)
        report["groups"][group] = {
            "cold_start": cold,
            "steady_c1": c1,
            "steady_c4": c4,
        }

    out = EXP / "pilot" / "perf_benchmark.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
