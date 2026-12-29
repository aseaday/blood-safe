#!/bin/sh
set -eu
umask 077
script_dir=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$script_dir/.." && pwd)
tools=$root/target/toolchain
if [ -x "$tools/blood" ]; then
    export PATH="$tools:$PATH"
fi

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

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
mkdir -p "$stage/home" "$stage/tmp"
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

aegis_imports="$stage/package/imports.txt"
if grep -Eq '"abi":[[:space:]]*[23]' "$stage/package/contract.json"; then
    aegis_export_memory=1
else
    aegis_export_memory=0
fi

aegis_ld="${BLOOD_WASM_LD:-$(command -v wasm-ld || true)}"
if [ -z "$aegis_ld" ]; then
    host=$(rustc -vV | sed -n 's/^host: //p')
    aegis_ld="$(rustc --print sysroot)/lib/rustlib/$host/bin/gcc-ld/wasm-ld"
fi

aegis_zig=""
zig_cache=""
blood_cc="${BLOOD_CC:-}"
if [ -z "$blood_cc" ] && [ -x "$tools/cc/ziglang/zig" ]; then
    aegis_zig="$tools/cc/ziglang/zig"
    zig_cache="$tools/zig-cache"
    blood_cc="$root/scripts/zig-cc"
fi

# Restrict network when requested or available via Linux user+network namespaces.
net_restricted=false
use_unshare=0
if [ "${AEGIS_BUILD_ISOLATE_NET:-0}" = "1" ]; then
    if command -v unshare >/dev/null 2>&1 && unshare -r -n true >/dev/null 2>&1; then
        use_unshare=1
        net_restricted=true
    else
        echo "AEGIS_BUILD_ISOLATE_NET=1 requested, but unshare -r -n is unavailable" >&2
        exit 2
    fi
elif command -v unshare >/dev/null 2>&1 && unshare -r -n true >/dev/null 2>&1; then
    use_unshare=1
    net_restricted=true
fi

# Run untrusted Blood check/test/build with sanitized environment:
# - env -i strips host credentials (GH_TOKEN, OPENAI_API_KEY, AWS_*, SSH_AUTH_SOCK, etc.)
# - HOME and TMPDIR are confined to ephemeral $stage subdirectories
# - proxies point to closed loopback port 0; when unshare -r -n is active, network namespace is empty
run_isolated() {
    if [ "$use_unshare" -eq 1 ]; then
        env -i \
            PATH="$PATH" \
            HOME="$stage/home" \
            TMPDIR="$stage/tmp" \
            AEGIS_IMPORTS="$aegis_imports" \
            AEGIS_EXPORT_MEMORY="$aegis_export_memory" \
            HTTP_PROXY="http://127.0.0.1:0" \
            HTTPS_PROXY="http://127.0.0.1:0" \
            http_proxy="http://127.0.0.1:0" \
            https_proxy="http://127.0.0.1:0" \
            unshare -r -n "$@"
    else
        env -i \
            PATH="$PATH" \
            HOME="$stage/home" \
            TMPDIR="$stage/tmp" \
            AEGIS_IMPORTS="$aegis_imports" \
            AEGIS_EXPORT_MEMORY="$aegis_export_memory" \
            HTTP_PROXY="http://127.0.0.1:0" \
            HTTPS_PROXY="http://127.0.0.1:0" \
            http_proxy="http://127.0.0.1:0" \
            https_proxy="http://127.0.0.1:0" \
            "$@"
    fi
}

run_isolated_wasm() {
    if [ "$use_unshare" -eq 1 ]; then
        env -i \
            PATH="$PATH" \
            HOME="$stage/home" \
            TMPDIR="$stage/tmp" \
            AEGIS_IMPORTS="$aegis_imports" \
            AEGIS_EXPORT_MEMORY="$aegis_export_memory" \
            AEGIS_LD="$aegis_ld" \
            AEGIS_ZIG="$aegis_zig" \
            ZIG_GLOBAL_CACHE_DIR="$zig_cache" \
            BLOOD_CC="$blood_cc" \
            BLOOD_WASM_LD="$root/scripts/wasm-ld" \
            BLOOD_CPU="-mno-simd128" \
            HTTP_PROXY="http://127.0.0.1:0" \
            HTTPS_PROXY="http://127.0.0.1:0" \
            http_proxy="http://127.0.0.1:0" \
            https_proxy="http://127.0.0.1:0" \
            unshare -r -n "$@"
    else
        env -i \
            PATH="$PATH" \
            HOME="$stage/home" \
            TMPDIR="$stage/tmp" \
            AEGIS_IMPORTS="$aegis_imports" \
            AEGIS_EXPORT_MEMORY="$aegis_export_memory" \
            AEGIS_LD="$aegis_ld" \
            AEGIS_ZIG="$aegis_zig" \
            ZIG_GLOBAL_CACHE_DIR="$zig_cache" \
            BLOOD_CC="$blood_cc" \
            BLOOD_WASM_LD="$root/scripts/wasm-ld" \
            BLOOD_CPU="-mno-simd128" \
            HTTP_PROXY="http://127.0.0.1:0" \
            HTTPS_PROXY="http://127.0.0.1:0" \
            http_proxy="http://127.0.0.1:0" \
            https_proxy="http://127.0.0.1:0" \
            "$@"
    fi
}

cd "$stage/package"
run_isolated blood check
run_isolated blood test
run_isolated_wasm blood build "$app" --target wasm32 --emit cdylib -o "$stage/$app.wasm"
"$sdk" check "$manifest" "$stage/$app.wasm"
mv "$stage/$app.wasm" "$out_wasm"

# Record verifiable build provenance metadata (source rev, manifest/wasm/lockfile digests, toolchain versions).
prov_out="${AEGIS_PROVENANCE_OUT:-${out_wasm}.provenance.json}"
source_rev=$(git -C "$root" rev-parse HEAD 2>/dev/null || echo "unknown")
if [ "$source_rev" != "unknown" ] && [ -z "$(git -C "$root" status --porcelain 2>/dev/null || true)" ]; then
    source_dirty=false
else
    source_dirty=true
fi
manifest_sha=$(sha256_file "$manifest")
wasm_sha=$(sha256_file "$out_wasm")
lock_sha=$(sha256_file "$root/Cargo.lock")
rustc_ver=$(rustc --version 2>/dev/null || echo "unknown")
cargo_ver=$(cargo --version 2>/dev/null || echo "unknown")
blood_ver=$(blood --version 2>/dev/null || echo "unknown")

cat >"$prov_out" <<EOF
{
  "schema_version": 1,
  "application": "$(json_escape "$app")",
  "source_rev": "$(json_escape "$source_rev")",
  "source_dirty": $source_dirty,
  "manifest_sha256": "$manifest_sha",
  "wasm_sha256": "$wasm_sha",
  "toolchain": {
    "rustc_version": "$(json_escape "$rustc_ver")",
    "cargo_version": "$(json_escape "$cargo_ver")",
    "blood_version": "$(json_escape "$blood_ver")",
    "cargo_lock_sha256": "$lock_sha"
  },
  "isolation": {
    "env_sanitized": true,
    "credentials_stripped": true,
    "writable_dir_isolated": true,
    "network_restricted": $net_restricted
  }
}
EOF

