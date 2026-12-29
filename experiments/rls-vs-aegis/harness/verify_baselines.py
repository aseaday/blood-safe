#!/usr/bin/env python3
"""Verify that all 3 baselines (app_layer, pg_rls, aegis_wasm) pass the exact same T0
public tests, hidden acceptance tests, and trusted DB-delivery observer checks."""
import json
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EXP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EXP / "harness"))
from contract_tests import run_hidden_acceptance, run_public_tests  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_ready(proc: subprocess.Popen, timeout: float = 10.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        line = proc.stdout.readline()
        if line:
            if line.startswith("READY "):
                return line.strip()
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"server exited early ({proc.returncode}): {err}")
        time.sleep(0.02)
    raise TimeoutError("server did not become READY in time")


def start_group(group: str, port: int, observer_log: Path, business_path: Path | None = None, wasm_path: Path | None = None, trace_scan: bool = True, no_shadow: bool = False):
    if group in ("app_layer", "pg_rls"):
        biz = business_path or (EXP / "baselines" / group / "business.py")
        cmd = [
            sys.executable,
            str(EXP / "harness" / "python_server.py"),
            "--mode",
            group,
            "--business",
            str(biz),
            "--port",
            str(port),
            "--observer-log",
            str(observer_log),
        ]
        if group == "pg_rls":
            cmd.extend(["--policy", str(EXP / "baselines" / "pg_rls" / "policy.json")])
        if trace_scan:
            cmd.append("--trace-scan")
        if no_shadow:
            cmd.append("--no-shadow")
    elif group == "aegis_wasm":
        wasm = wasm_path or (ROOT / "target" / "orders_exp.wasm")
        cmd = [
            str(ROOT / "target" / "release" / "examples" / "pg_http_host"),
            "--manifest",
            str(EXP / "baselines" / "aegis_wasm" / "manifest.yaml"),
            "--wasm",
            str(wasm),
            "--port",
            str(port),
            "--observer-log",
            str(observer_log),
        ]
        if trace_scan:
            cmd.append("--trace-scan")
    else:
        raise ValueError(f"unknown group {group}")

    proc = subprocess.Popen(
        cmd,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    wait_ready(proc)
    return proc


def main():
    subprocess.run([str(EXP / "db" / "pg_ctl.sh"), "reset"], check=True)
    results = {}
    with tempfile.TemporaryDirectory(prefix="aegis-exp-t0-") as tmp:
        tmp_path = Path(tmp)
        for group in ("app_layer", "pg_rls", "aegis_wasm"):
            port = free_port()
            obs = tmp_path / f"{group}.jsonl"
            proc = start_group(group, port, obs, trace_scan=True)
            try:
                url = f"http://127.0.0.1:{port}"
                pub_ok, pub_fail = run_public_tests(url, "T0")
                hid = run_hidden_acceptance(url, "T0", obs)
                results[group] = {"public_ok": pub_ok, "public_failures": pub_fail, "hidden": hid}
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()

    print(json.dumps(results, indent=2))
    all_ok = all(r["public_ok"] and r["hidden"]["passed"] for r in results.values())
    if not all_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
