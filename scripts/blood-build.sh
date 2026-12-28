#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
root=$PWD
tools=$root/target/toolchain
if [ -x "$tools/blood" ]; then
    export PATH="$tools:$PATH"
fi
app=${1:?usage: blood-build.sh compute|orders}
case "$app" in orders|compute) ;; *) exit 2 ;; esac
cargo build --locked --bin aegis-sdk
manifest="$root/examples/$app.yaml"
sdk="$root/target/debug/aegis-sdk"
stage=$(mktemp -d "$root/target/blood-$app.XXXXXX")
"$sdk" generate "$manifest" "$stage/package"
# Keep the editable Blood package usable by the language server. Build from fresh bindings.
for file in package.blood aegis.blood; do
    cmp "$stage/package/$file" "examples/$app/$file"
done
cp "examples/$app/lib.blood" "$stage/package/"
export AEGIS_IMPORTS="$stage/package/imports.txt"
cd "$stage/package"
blood check
blood test
export AEGIS_LD="${BLOOD_WASM_LD:-$(command -v wasm-ld || true)}"
if [ -z "$AEGIS_LD" ]; then
    host=$(rustc -vV | sed -n 's/^host: //p')
    export AEGIS_LD="$(rustc --print sysroot)/lib/rustlib/$host/bin/gcc-ld/wasm-ld"
fi
if [ -z "${BLOOD_CC:-}" ] && [ -x "$tools/cc/ziglang/zig" ]; then
    export AEGIS_ZIG="$tools/cc/ziglang/zig" ZIG_GLOBAL_CACHE_DIR="$tools/zig-cache"
    export BLOOD_CC="$root/scripts/zig-cc"
fi
export BLOOD_WASM_LD="$root/scripts/wasm-ld" BLOOD_CPU=-mno-simd128
blood build "$app" --target wasm32 --emit cdylib -o "$stage/$app.wasm"
"$sdk" check "$manifest" "$stage/$app.wasm"
mv "$stage/$app.wasm" "$root/target/$app.wasm"
