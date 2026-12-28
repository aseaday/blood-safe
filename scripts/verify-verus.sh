#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
root="$PWD"
verus_ver="0.2026.12.27.fb52791"
verus_sha256="5ba9497f2f90cf652b3aced4b5cb259cac6345b69f47c4c704c6a8702e78ac75"
verus_dir="$root/target/toolchain/verus"

if [ ! -x "$verus_dir/verus" ]; then
    mkdir -p "$root/target/toolchain"
    tmpdir="$(mktemp -d)"
    trap 'rm -rf "$tmpdir"' EXIT
    zip="verus-${verus_ver}-x86-linux.zip"
    curl -fsSL "https://github.com/verus-lang/verus/releases/download/release/${verus_ver}/${zip}" -o "$tmpdir/${zip}"
    echo "${verus_sha256}  $tmpdir/${zip}" | sha256sum -c -
    unzip -q "$tmpdir/${zip}" -d "$tmpdir"
    mv "$tmpdir/verus-x86-linux" "$verus_dir"
    rm -rf "$tmpdir"
    trap - EXIT
fi

if ! rustup toolchain list | grep -q '^1\.100\.1-x86_64-unknown-linux-gnu'; then
    rustup toolchain install 1.100.1-x86_64-unknown-linux-gnu --profile minimal
fi

"$verus_dir/verus" --version
"$verus_dir/verus" "$root/verification/verus/grant_core.rs"
