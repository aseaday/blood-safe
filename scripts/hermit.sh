#!/bin/sh
# Build the pinned Hermit kernel as a library and verify the complete component matrix.
set -eu
cd "$(dirname "$0")/.."
rev=78b970a3856e4d1cc97f1dc89f66ea33e270e5ca
assets=target/hermit
kernel=$assets/kernel
loader=$assets/loader.elf
mkdir -p "$assets"
if [ ! -d "$kernel/.git" ]; then
    git init -q "$kernel"
    git -C "$kernel" fetch --depth=1 https://github.com/hermit-os/kernel.git "$rev"
    git -C "$kernel" checkout --detach FETCH_HEAD
fi
test "$(git -C "$kernel" rev-parse HEAD)" = "$rev"
git -C "$kernel" diff --quiet HEAD --
if [ ! -f "$loader" ]; then
    curl -fsSL https://github.com/hermit-os/loader/releases/download/v0.5.8/hermit-loader-aarch64-elf -o "$loader.tmp"
    mv "$loader.tmp" "$loader"
fi
echo "47f02bcc50a0fa71719400a8bfa40aef62fe7aa1c0962249f77d2f9c60bc68d3  $loader" | shasum -a 256 -c -
./scripts/smoke.sh
./scripts/blood-build.sh compute
for variant in compute orders orders-stats orders-tcp orders-fs orders-both; do
    target/debug/aegis-builder "examples/$variant.yaml" "target/${variant%%-*}.wasm" "$assets/$variant"
done
python3 scripts/hermit-boot.py --benchmark 11
