#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
root="$PWD"

# 1. System packages: qemu-system-aarch64 (for Hermit) and sqlite3 (for service-smoke)
missing_pkgs=()
command -v qemu-system-aarch64 >/dev/null 2>&1 || missing_pkgs+=(qemu-system-arm)
command -v sqlite3 >/dev/null 2>&1 || missing_pkgs+=(sqlite3)
if [ "${#missing_pkgs[@]}" -gt 0 ] && command -v apt-get >/dev/null 2>&1; then
    sudo_cmd=()
    if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
        sudo_cmd=(sudo)
    fi
    "${sudo_cmd[@]}" apt-get update -qq
    "${sudo_cmd[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing_pkgs[@]}"
fi

# 2. Pinned Rust nightly toolchain for Hermit cross-compilation
if ! rustup toolchain list | grep -q '^nightly-2026-12-26'; then
    rustup toolchain install nightly-2026-12-26 --profile minimal --component rust-src,llvm-tools
fi

# 3. Blood 0.0.25 toolchain under target/toolchain
mkdir -p "$root/target/toolchain"
if [ ! -x "$root/target/toolchain/blood" ]; then
    case "$(uname -m)" in
        x86_64) blood_arch="linux-x86_64" ;;
        aarch64|arm64) blood_arch="linux-arm64" ;;
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
    esac
    tarball="blood-0.0.25-${blood_arch}.tar.gz"
    tmpdir="$(mktemp -d)"
    trap 'rm -rf "$tmpdir"' EXIT
    curl -fsSL "https://github.com/anomalyco/blood/releases/download/v0.0.25/${tarball}" -o "$tmpdir/${tarball}"
    curl -fsSL "https://github.com/anomalyco/blood/releases/download/v0.0.25/SHA256SUMS.txt" -o "$tmpdir/SHA256SUMS.txt"
    (cd "$tmpdir" && grep "${tarball}" SHA256SUMS.txt | sha256sum -c -)
    tar -xzf "$tmpdir/${tarball}" -C "$root/target/toolchain"
    rm -rf "$tmpdir"
    trap - EXIT
fi

# 4. Zig 0.14.1 C compiler for Blood wasm32 builds
if [ ! -x "$root/target/toolchain/cc/ziglang/zig" ]; then
    python3 -m pip install --no-input --target "$root/target/toolchain/cc" ziglang==0.14.1
fi

# 5. Pinned Hermit kernel source and loader ELF
hermit_rev="78b970a3856e4d1cc97f1dc89f66ea33e270e5ca"
hermit_assets="$root/target/hermit"
hermit_kernel="$hermit_assets/kernel"
hermit_loader="$hermit_assets/loader.elf"
mkdir -p "$hermit_assets"
if [ ! -d "$hermit_kernel/.git" ]; then
    git init -q "$hermit_kernel"
    git -C "$hermit_kernel" fetch --depth=1 https://github.com/hermit-os/kernel.git "$hermit_rev"
    git -C "$hermit_kernel" checkout --detach FETCH_HEAD
fi
if [ ! -f "$hermit_loader" ]; then
    curl -fsSL https://github.com/hermit-os/loader/releases/download/v0.5.8/hermit-loader-aarch64-elf -o "$hermit_loader.tmp"
    mv "$hermit_loader.tmp" "$hermit_loader"
fi
echo "47f02bcc50a0fa71719400a8bfa40aef62fe7aa1c0962249f77d2f9c60bc68d3  $hermit_loader" | shasum -a 256 -c -

# 6. Warm Cargo dependency cache
cargo fetch --locked
