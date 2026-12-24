# Bounded append allocation profile

Scope: synthetic local Linux/WSL fixture only. This is not a router benchmark,
production mount or external authority proof. No user files. Three independent
8 MiB uploads, 1 MiB chunks, direct guarded server Store.Append (no HTTP client),
GOMAXPROCS=2. The deterministic data SHA-256 for each complete readback is
8e7468bab13c7466d7b6ffdf061e71eb3335914dd6bb2fec1684457feb25886f.

2026-12-24, same fixture before and after the operation-local exact-size buffer:

| Metric | Baseline | Exact buffer |
|---|---:|---:|
| Per-round cumulative allocations, bytes (median) | 19,566,584 | 10,196,368 |
| Per-round append wall (median) | 408.679 ms | 404.145 ms |
| Per-round throughput (median) | 19.58 MiB/s | 19.79 MiB/s |
| Sampled pprof alloc_space total | 65.11 MiB | 38.99 MiB |
| Sampled body buffer allocation at Append | 50.77 MiB | 24.19 MiB |

Allocation reduction ~47.9% median actual cumulative bytes; pprof sampled total
~40.1% lower. Timing ranges overlap; no throughput improvement claim, no peak
RAM/RSS claim. The remaining small metadata reads, guard checks, fsync and SHA
passes are intentional and were not altered.

The exact buffer is bounded to configured MaxChunkBytes + one overlength
sentinel, hard ceiling 8 MiB + one byte; at most one body buffer inside the
exclusive Store operation. No pool or retained buffer, so no cross-owner reuse.
Go allocation size classes may round above nominal capacity. EOF with exactly
the declared bytes is accepted; short/long/extra zero-length requests fail
closed, non-EOF reader errors retain their identity, 100 consecutive
zero-progress reads fail instead of looping forever. HTTP socket deadline,
checksum before any payload write, durable offset metadata and fsync, late
publication grant and full SHA remain unchanged. A lying reader committing
oversized content can't advance the offset. The exact allocation is made only
after current owner/offset/length checks; it is bounded even when body is short.

Reproduce from server with disposable default test temp dirs:
```sh
export GOMAXPROCS=2
out=$(mktemp -d)
go test -p 2 -v -count=1 -timeout=60s -run '^TestProfileGuardedAppendAlloc$' \
  -memprofilerate=65536 -memprofile "$out/alloc.pprof" \
  -o "$out/resumable.test" ./internal/resumable
go tool pprof -top -alloc_space "$out/resumable.test" "$out/alloc.pprof"
go tool pprof -list='Store\).Append' -alloc_space "$out/resumable.test" "$out/alloc.pprof"
go test -p 2 -race -v -count=1 -timeout=120s \
  -skip '^TestProfileGuardedAppendAlloc$' ./internal/resumable
go vet ./internal/resumable
```
