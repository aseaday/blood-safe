#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
PG_BIN="/usr/lib/postgresql/16/bin"
PGDATA="${AEGIS_EXP_PGDATA:-$ROOT/target/pg-rls-vs-aegis}"
PGPORT="${AEGIS_EXP_PGPORT:-55432}"
PGLOG="$PGDATA/postgres.log"
PGUSER="${USER:-$(id -un)}"

cmd="${1:-status}"

ensure_init() {
    if [ ! -f "$PGDATA/PG_VERSION" ]; then
        mkdir -p "$PGDATA"
        chmod 700 "$PGDATA"
        "$PG_BIN/initdb" -D "$PGDATA" --auth=trust --encoding=UTF8 --no-locale -U "$PGUSER" >/dev/null
        cat >>"$PGDATA/postgresql.conf" <<EOF
listen_addresses = '127.0.0.1'
port = $PGPORT
unix_socket_directories = '$PGDATA'
track_counts = on
log_min_messages = warning
EOF
    fi
}

case "$cmd" in
    start)
        ensure_init
        if "$PG_BIN/pg_ctl" -D "$PGDATA" status >/dev/null 2>&1; then
            echo "PostgreSQL 16 already running on 127.0.0.1:$PGPORT"
        else
            "$PG_BIN/pg_ctl" -D "$PGDATA" -l "$PGLOG" -w start >/dev/null
            echo "Started PostgreSQL 16 on 127.0.0.1:$PGPORT (PGDATA=$PGDATA)"
        fi
        ;;
    reset)
        ensure_init
        if ! "$PG_BIN/pg_ctl" -D "$PGDATA" status >/dev/null 2>&1; then
            "$PG_BIN/pg_ctl" -D "$PGDATA" -l "$PGLOG" -w start >/dev/null
        fi
        psql -h 127.0.0.1 -p "$PGPORT" -U "$PGUSER" -d postgres -v ON_ERROR_STOP=1 -f "$SCRIPT_DIR/schema.sql" >/dev/null
        echo "Reset orders_app_layer, orders_pg_rls, and orders_aegis on 127.0.0.1:$PGPORT"
        ;;
    stop)
        if [ -f "$PGDATA/postmaster.pid" ]; then
            "$PG_BIN/pg_ctl" -D "$PGDATA" -m fast stop >/dev/null || true
            echo "Stopped PostgreSQL 16"
        else
            echo "PostgreSQL 16 is not running"
        fi
        ;;
    status)
        "$PG_BIN/pg_ctl" -D "$PGDATA" status
        ;;
    *)
        echo "usage: $0 <start|reset|stop|status>" >&2
        exit 2
        ;;
esac
