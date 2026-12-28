#!/usr/bin/env python3
"""Check a single Hermit boot, or compare identical guests across kernel builds."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from statistics import median
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "target/hermit"
VARIANTS = {
    "compute": [],
    "orders": ["orders"],
    "orders-stats": ["orders", "allocation-stats"],
    "orders-tcp": ["orders", "tcp-loopback"],
    "orders-fs": ["orders", "virtio-fs"],
    "orders-both": ["orders", "tcp-loopback", "virtio-fs"],
}
ALL_VARIANTS = {
    **VARIANTS,
    "commerce": ["orders", "secrets", "network", "storage"],
}
SYMBOLS = {
    "tcp": "smoltcp::socket::tcp::",
    "loopback": "hermit::drivers::net::loopback::",
    "virtio_fs": "hermit::fs::virtio_fs::",
    "memfs": "hermit::fs::mem::",
}


def check_bundle(name):
    bundle = ASSETS / name
    plan = json.loads((bundle / "plan.json").read_text())
    image = bundle / "aegis.elf"
    if plan["features"] != ALL_VARIANTS[name] or plan["image_bytes"] != image.stat().st_size:
        sys.exit(f"{name}: build plan mismatch")
    if name == "compute" and b"aegis_order_cents" in image.read_bytes():
        sys.exit("Unexpected order ABI in compute image")
    return image


def boot(name, verbose=False):
    image = check_bundle(name)
    command = [
        "qemu-system-aarch64", "-machine", "virt,gic-version=3", "-cpu", "max,lpa2=off",
        "-accel", "tcg", "-m", "512M", "-smp", "1", "-display", "none",
        "-global", "virtio-mmio.force-legacy=off",
        "-serial", "stdio", "-monitor", "none", "-nic", "none", "-no-reboot",
        "-kernel", str(ASSETS / "loader.elf"),
        "-device", f"guest-loader,addr=0x48000000,initrd={image}",
    ]
    log = image.parent / "serial.log"
    try:
        result = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
    except subprocess.TimeoutExpired as exc:
        log.write_bytes(exc.stdout or b"")
        sys.exit(f"{name}: QEMU timeout, see {log}")
    output = result.stdout
    log.write_bytes(output)
    if verbose:
        sys.stdout.buffer.write(output)
    lines = output.decode(errors="replace").splitlines()
    actual = [line for line in lines if line.startswith("AEGIS ")]
    expected = ["AEGIS BOOT", "AEGIS alpha 42 1250", "AEGIS beta 42 9800",
                "AEGIS alpha 99 -1", "AEGIS beta 99 700", "AEGIS DENY budget",
                "AEGIS DENY revoked", "AEGIS DENY import", "AEGIS PASS"]
    if name == "compute":
        expected = ["AEGIS BOOT", "AEGIS compute 0 1", "AEGIS compute 7 128",
                    "AEGIS compute 30 1073741824", "AEGIS compute 31 -1", "AEGIS PASS"]
    elif name == "commerce":
        expected = [
            "AEGIS BOOT",
            "AEGIS COMMERCE mac_isolated=true storage_miss=-1 exfil_calls=0 sync_bytes=6 net_calls=1 revoked=true",
            "AEGIS PASS",
        ]
    if result.returncode or actual != expected or b"exit status 0" not in output:
        sys.exit(f"{name}: boot verification failed, see {log}")
    features = ALL_VARIANTS[name]
    kernel = {"hermit-entry", "loader"}
    if "allocation-stats" in features:
        kernel.add("alloc-stats")
    if "tcp-loopback" in features:
        kernel.update(["net", "smoltcp", "tcp"])
    if "virtio-fs" in features:
        kernel.update(["virtio", "virtio-fs"])
    observed = [set(line.split("Enabled features: ")[1].split(", ")) for line in lines
                if "Enabled features: " in line and "[LOADER]" not in line]
    if observed != [kernel]:
        sys.exit(f"{name}: unexpected kernel components {observed}")
    if ("allocation-stats" in features) != (b"Spawning allocation stats printing task" in output):
        sys.exit(f"{name}: kernel allocation counters mismatch")
    # Guest timestamp excludes QEMU launch and the early unclocked loader.
    stamp = re.search(rb"\[\s*([0-9]+\.[0-9]+)\].*Jumping into application", output)
    if not stamp:
        sys.exit(f"{name}: missing application entry timestamp")
    return round(float(stamp[1]) * 1000, 3)


def inspect(name, tools):
    image = check_bundle(name)
    sections = subprocess.check_output([tools / "llvm-size", "--format=sysv", image], text=True)
    text = next(int(row.split()[1]) for row in sections.splitlines() if row.startswith(".text "))
    symbols = subprocess.check_output(
        [tools / "llvm-nm", "-C", "--defined-only", image], text=True).splitlines()
    counts = {key: sum(pattern in line for line in symbols) for key, pattern in SYMBOLS.items()}
    tcp = "tcp-loopback" in VARIANTS[name]
    fs = "virtio-fs" in VARIANTS[name]
    if (bool(counts["tcp"]), bool(counts["loopback"]), bool(counts["virtio_fs"])) != (tcp, tcp, fs):
        sys.exit(f"{name}: unexpected linked symbols {counts}")
    guest = (image.parent / "module.wasm").read_bytes()
    if guest not in image.read_bytes():
        sys.exit(f"{name}: embedded guest does not match snapshot")
    return dict(elf_bytes=image.stat().st_size, text_bytes=text, symbols=counts,
                wasm_sha256=hashlib.sha256(guest).hexdigest(), entry_ms=[])


def benchmark(rounds):
    rustc = ["rustc", "+nightly-2026-12-26"]
    sysroot = subprocess.check_output(rustc + ["--print", "sysroot"], text=True).strip()
    version = subprocess.check_output(rustc + ["-vV"], text=True)
    host = re.search(r"^host: (.*)$", version, re.M)[1]
    tools = Path(sysroot) / "lib/rustlib" / host / "bin"
    rows = {name: inspect(name, tools) for name in VARIANTS}
    if len({row["wasm_sha256"] for name, row in rows.items() if name != "compute"}) != 1:
        sys.exit("Order variants must embed identical Wasm")
    names = list(rows)
    for _ in range(rounds):
        for name in names:
            rows[name]["entry_ms"].append(boot(name))
        names.append(names.pop(0))
    print("variant         ELF bytes   .text bytes   entry median (ms)   symbols TCP/loopback/virtio-fs/memfs")
    for name, row in rows.items():
        row["median_ms"] = median(row["entry_ms"])
        counts = "/".join(map(str, row["symbols"].values()))
        print(f"{name:15} {row['elf_bytes']:9} {row['text_bytes']:13} {row['median_ms']:19.3f}   {counts}")
    report = {"qemu": subprocess.check_output(["qemu-system-aarch64", "--version"], text=True).splitlines()[0],
              "runs": rounds, "variants": rows}
    (ASSETS / "benchmark.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("variant", choices=ALL_VARIANTS, nargs="?")
    parser.add_argument("--benchmark", type=int, metavar="ROUNDS")
    args = parser.parse_args()
    if args.benchmark is not None:
        if args.variant or args.benchmark < 1:
            parser.error("benchmark requires a positive round count and no variant")
        benchmark(args.benchmark)
    else:
        variant = args.variant or "orders"
        print(f"{variant}: verified, application entry at {boot(variant, True)} ms")
