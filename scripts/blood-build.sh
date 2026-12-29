#!/bin/sh
set -eu
script_dir=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$script_dir/.." && pwd)
tools=$root/target/toolchain
if [ -x "$tools/blood" ]; then
    export PATH="$tools:$PATH"
fi

# Usage:
#   scripts/blood-build.sh <orders|compute>
#   scripts/blood-build.sh <manifest.yaml> <package-dir> [output.wasm]
if [ "$#" -eq 1 ]; then
    app=$1
    manifest="$root/examples/$app.yaml"
    pkg_dir="$root/examples/$app"
    out_wasm="$root/target/$app.wasm"
    test -f "$manifest" || { echo "unknown example or missing manifest: $manifest" >&2; exit 2; }
    test -d "$pkg_dir" || { echo "missing package directory: $pkg_dir" >&2; exit 2; }
elif [ "$#" -eq 2 ] || [ "$#" -eq 3 ]; then
    manifest=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
    pkg_dir=$(cd "$2" && pwd)
    app=$(sed -n 's/^application:[[:space:]]*//p' "$manifest" | head -n 1 | tr -d ' \r')
    test -n "$app" || { echo "missing application name in $manifest" >&2; exit 2; }
    if [ "$#" -eq 3 ]; then
        out_dir=$(cd "$(dirname "$3")" && pwd)
        out_wasm="$out_dir/$(basename "$3")"
    else
        out_wasm="$root/target/$app.wasm"
    fi
else
    echo "usage: blood-build.sh <example> | <manifest.yaml> <package-dir> [output.wasm]" >&2
    exit 2
fi

cd "$root"
cargo build --locked --bin aegis-sdk
sdk="$root/target/debug/aegis-sdk"
stage=$(mktemp -d "$root/target/blood-$app.XXXXXX")
trap 'rm -rf "$stage"' EXIT
"$sdk" generate "$manifest" "$stage/package"

# Keep the editable Blood package usable by the language server. Build from fresh bindings.
for file in package.blood aegis.blood; do
    if [ -f "$pkg_dir/$file" ]; then
        cmp "$stage/package/$file" "$pkg_dir/$file"
    fi
done

# Copy all handwritten Blood source files (supporting multi-file packages) except generated bindings.
(
    cd "$pkg_dir"
    find . -type f -name '*.blood' ! -path './package.blood' ! -path './aegis.blood' | while IFS= read -r rel; do
        mkdir -p "$stage/package/$(dirname "$rel")"
        cp "$rel" "$stage/package/$rel"
    done
)

export AEGIS_IMPORTS="$stage/package/imports.txt"
if grep -Eq '"abi":[[:space:]]*[23]' "$stage/package/contract.json"; then
    export AEGIS_EXPORT_MEMORY=1
else
    export AEGIS_EXPORT_MEMORY=0
fi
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
mv "$stage/$app.wasm" "$out_wasm"
