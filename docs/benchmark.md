# HTTP performance baseline

Measured locally with `scripts/bench-http.sh` (wrk 4 threads, 50 connections,
5s per endpoint, ReleaseSafe build, Zig 0.17.1, Apple M5 Max 18-core).

Latest run on 2026-12-28 (in-memory SQLite, development config):

| Endpoint | Throughput | Latency (avg) | p50 | p99 | Max |
| --- | --- | --- | --- | --- | --- |
| `/health/live` (root) | ~54.3k req/s | 1.80 ms | 0.59 ms | 14.60 ms | 49.50 ms |
| `/api/v1/health/live` | ~60.2k req/s | 1.41 ms | 0.53 ms | 8.67 ms | 24.16 ms |
| `/metrics` | ~59.7k req/s | 1.43 ms | 0.54 ms | 9.13 ms | 37.29 ms |

Notes:
- These numbers include the global tracing, OTLP, metrics, security-header,
  access-log and CORS middleware chain. The health probes and `/metrics` skip
  the database-backed shared rate limiter; regular API routes still enforce it.
- `/metrics` renders Prometheus text (~1.7 KB) on every request.
- wrk reports ~3k client-side read errors per run because the server recycles
  keep-alive connections every 100 requests (`max_requests_per_conn`); every
  completed response was HTTP 200 and connect/write/timeout errors were zero.
- Environment-specific: rerun on your target hardware with `bash scripts/bench-http.sh`.
- The server is a single process; multi-replica throughput scales linearly behind
  a load balancer when using Postgres as the shared store.

## Reproducing

```bash
bash scripts/bench-http.sh                 # defaults: 4 threads, 50 conn, 5s
THREADS=8 CONN=200 DURATION=15s bash scripts/bench-http.sh  # custom load
```

The script builds ReleaseSafe, starts the server on a scratch port with an
in-memory SQLite DB, waits for the health probe, runs wrk, and tears it down.
Set `PORT=...` if the default port is unavailable. Use `wrk --latency` manually
to see the p50/p99 distribution.
