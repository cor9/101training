#!/usr/bin/env bash
# Starts a throwaway local Postgres 16 cluster (port 54329) with the Supabase role shim and applies all migrations.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PGBIN=/usr/lib/postgresql/16/bin
DATA=${CA101_PGDATA:-/tmp/ca101-pgdata}
PORT=${CA101_PGPORT:-54329}
if [ -d "$DATA" ]; then runuser -u postgres -- $PGBIN/pg_ctl -D "$DATA" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$DATA"; fi
mkdir -p "$DATA" && chown postgres "$DATA"
runuser -u postgres -- $PGBIN/initdb -D "$DATA" -A trust -U supabase_admin >/dev/null
runuser -u postgres -- $PGBIN/pg_ctl -D "$DATA" -o "-p $PORT -c listen_addresses=127.0.0.1 -c unix_socket_directories=/tmp" -l "$DATA/log" -w start >/dev/null
export PGHOST=127.0.0.1 PGPORT=$PORT
psql -qX -U supabase_admin -d postgres -v ON_ERROR_STOP=1 -c "create database ca101_test" >/dev/null
psql -qX -U supabase_admin -d ca101_test -v ON_ERROR_STOP=1 -f "$ROOT/supabase/tests/shim.sql" >/dev/null
psql -qX -U supabase_admin -d postgres -c "alter database ca101_test owner to postgres" >/dev/null
for f in "$ROOT"/supabase/migrations/*.sql; do
  PGPASSWORD=postgres psql -qX -U postgres -h 127.0.0.1 -d ca101_test -v ON_ERROR_STOP=1 -f "$f" >/dev/null
done
echo "local db ready: postgresql://postgres:postgres@127.0.0.1:$PORT/ca101_test"
