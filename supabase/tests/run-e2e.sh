#!/usr/bin/env bash
# Browser E2E: static site + real Edge Function handlers + local Postgres + fake auth. Needs playwright (global) and deno.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; DENO=${DENO:-deno}
"$ROOT/supabase/tests/start-db.sh" >/dev/null
(cd "$ROOT" && python3 -m http.server 8123 >/dev/null 2>&1 & echo $! > /tmp/ca101-http.pid)
(cd "$ROOT/supabase/functions" && $DENO run -A --no-lock tests/e2e-server.ts > /tmp/ca101-e2e.log 2>&1 & echo $! > /tmp/ca101-e2e.pid)
trap 'kill $(cat /tmp/ca101-http.pid /tmp/ca101-e2e.pid) 2>/dev/null || true' EXIT
for i in $(seq 1 40); do grep -q "e2e server ready" /tmp/ca101-e2e.log 2>/dev/null && break; sleep 0.5; done
grep -q "e2e server ready" /tmp/ca101-e2e.log || { cat /tmp/ca101-e2e.log; exit 1; }
cd /tmp && node "$ROOT/supabase/tests/e2e-ui.mjs"
