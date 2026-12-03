#!/usr/bin/env bash
# Local HTTP benchmark for zasdoor. Run: bash scripts/bench-http.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export ZIG_GLOBAL_CACHE_DIR="$ROOT/.zig-global-cache"
export ZIG_LOCAL_CACHE_DIR="$ROOT/.zig-cache"
PORT="${PORT:-18080}"
DURATION="${DURATION:-5s}"
CONN="${CONN:-50}"
THREADS="${THREADS:-4}"
BIN="$ROOT/zig-out/bin/zasdoor"

echo "building ReleaseSafe..."
zig build -Doptimize=ReleaseSafe >/dev/null

echo "starting zasdoor on :$PORT..."
ZASDOOR_HTTP_PORT="$PORT" ZASDOOR_ENV=development ZASDOOR_JWT_SECRET="bench-secret-change-me-123" ZASDOOR_SQLITE_PATH=":memory:" "$BIN" >/tmp/zasdoor-bench.log 2>&1 &
PID=$!
trap "kill $PID 2>/dev/null || true" EXIT
for i in $(seq 1 40); do
  curl -sf "http://127.0.0.1:$PORT/health/live" >/dev/null && break
  sleep 0.25
done
echo "benchmarking (threads=$THREADS conn=$CONN duration=$DURATION)..."
echo
for path in health/live api/v1/health/live metrics; do
  echo "=== /$path ==="
  wrk -t"$THREADS" -c"$CONN" -d"$DURATION" "http://127.0.0.1:$PORT/$path" | grep -E "requests/sec|Latency|Req/Sec" | head -4
  echo
done
