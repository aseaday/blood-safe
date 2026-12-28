#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077
test -f target/orders.wasm || { echo 'Run ./scripts/smoke.sh first' >&2; exit 1; }
cargo build --locked
dir=$(mktemp -d target/service.XXXXXX)
db=$dir/orders.db
socket=$dir/api.sock
echo "Database: $db"
sqlite3 -bail "$db" < examples/schema.sql
sqlite3 -bail "$db" "INSERT INTO principals VALUES($(id -u),'alpha');
    INSERT INTO orders VALUES('alpha',42,1250),('beta',42,9800),('beta',99,700);"
cp examples/orders.yaml "$dir/policy.yaml"
echo '    isolate: true' >> "$dir/policy.yaml"
run_query() {
    target/debug/aegis serve "$dir/policy.yaml" target/orders.wasm "$db" "$socket" --once &
    server=$!
    trap 'kill "$server" 2>/dev/null || true' EXIT
    n=0
    while [ ! -S "$socket" ]; do
        n=$((n+1))
        [ "$n" -lt 200 ] || exit 1
        sleep 0.02
    done
    actual=$(target/debug/aegis query "$socket" "$1")
    wait "$server"
    trap - EXIT
    echo "order $1 -> $actual"
    test "$actual" = "$2"
}
run_query 42 1250
run_query 99 -1
test "$(sqlite3 "$db" "SELECT count(*) FROM audit WHERE event='query' AND outcome='ok'")" = 2
sqlite3 -header -column "$db" "SELECT seq,uid,tenant,event,outcome FROM audit ORDER BY seq"
