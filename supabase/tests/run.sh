#!/usr/bin/env bash
# Full local security + integration suite. Requires: postgresql-16 server binaries, psql, deno (npm i -g deno), node+playwright (UI tests).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DENO=${DENO:-deno}
export PGPASSWORD=postgres
"$ROOT/supabase/tests/start-db.sh"
psql -X -q -U postgres -h 127.0.0.1 -p 54329 -d ca101_test -f "$ROOT/supabase/tests/security.sql" > /tmp/ca101-sql.out 2>&1 || { grep -E "FAIL|ERROR" /tmp/ca101-sql.out; exit 1; }
echo "   $(grep -c 'PASS:' /tmp/ca101-sql.out) assertions passed"
psql -X -q -U supabase_admin -h 127.0.0.1 -p 54329 -d ca101_test -f "$ROOT/supabase/tests/tamper.sql" 2>&1 | grep -E "PASS|FAIL" | sed 's/^psql:[^ ]* //'
echo "== Edge Function integration tests"
cd "$ROOT/supabase/functions" && $DENO test -A --no-lock tests/api.test.ts
