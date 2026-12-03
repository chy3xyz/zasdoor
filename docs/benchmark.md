# HTTP performance baseline

Measured locally with `scripts/bench-http.sh` (wrk 4 threads, 50 connections,
5s per endpoint, ReleaseSafe build, Zig 0.17.1, Apple Silicon).

| Endpoint | Throughput | Latency (avg) | p99-ish |
| --- | --- | --- | --- |
| `/health/live` (root) | ~3.6k req/s | 4.35 ms | 142 ms |
| `/api/v1/health/live` | ~4.3k req/s | 3.29 ms | 42 ms |
| `/metrics` | ~2.2k req/s | 29.8 ms | 774 ms |

Notes:
- These numbers include the global tracing, metrics, security-header, access-log,
  CORS and **database-backed shared rate-limit** middleware chain.
- `/metrics` renders Prometheus text and is intentionally heavier.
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
