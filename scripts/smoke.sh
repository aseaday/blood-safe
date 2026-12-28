#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --locked
./scripts/blood-build.sh orders
check_query() {
    actual=$(target/debug/aegis examples/orders.yaml target/orders.wasm "$1" "$2")
    echo "$1 order $2 -> $actual"
    test "$actual" = "$3"
}
check_query alpha 42 1250
check_query beta 42 9800
check_query alpha 99 -1
check_query beta 99 700
