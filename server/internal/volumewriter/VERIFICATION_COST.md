# Writer verification cost and safe batching notes

## Bounded synthetic measurement

Measured on the development WSL Linux amd64 machine (Intel i9-10900 @
2.80 GHz), not on Keenetic/router hardware. Disposable private fixture
directories only, no real guarded mounts, network probes, external service
actions or real authority. The FileAuthority test performs actual local
receipt/lock inode/directory checks, while its mount verification and external
isolation authority are **test-only injected fixtures**. The proc-only test
uses a disposable directory FD and actual Linux fdinfo, namespace and boot-ID
reads; it does not read a physical ext4 superblock.

Command (serial, deliberately short fixed iteration count):

```sh
GOMAXPROCS=2 go test -run '^$' -bench '^BenchmarkWriter' \
  -benchmem -benchtime=100x -count=3 -cpu=1 ./internal/volumewriter
```

| Path | Median of three runs | Run range | Bytes/op | Allocations/op |
| --- | ---: | ---: | ---: | ---: |
| FeatureClaim with memory-only fixture authority | 0.759 µs | 0.712–2.087 µs | 48 | 2 |
| FileAuthority via FeatureClaim, local fixture state + fake mount/fence | 109.615 µs | 98.254–138.280 µs | 10,000 | 91 |
| MountInstance helper, procfs + directory FD only | 39.332 µs | 38.686–42.707 µs | 2,043 | 20 |

The short runs are rough component measurements, not sustained throughput,
tail latency, or whole upload latency. The real mount verifier independently
checks the pinned original and reopens the currently configured guarded
ext4 volume; `volumeguard.Open` checks mountinfo, raw block UUID, and marker.
Real external isolation proof latency and stalled filesystem/syscall behavior
are **unmeasured**. Do not extrapolate these values to router speed or infer
physical I/O latency from tmpdir tests. The external fence must still be live
and authoritative on every required check; no cross-operation TTL cache.

## Static cross-feature review

Reviewed R3 grant head `0a24fbd2`, R4 generation head `675190b`, R7
`ed442f4`, R8 `b40d3ff` and writer coordinator/file authority/feature
claim `67b0e425`. Subsequent feature-bound constructor follow-ups may shift
line numbers; inspect exact current source before making a change.

### R3 resumable upload

- Route preflight rejects malformed path and checks current principal/ACL.
  In the reviewed route, the expensive lease check precedes preflight. Pure
  path/auth/lifecycle rejection can precede the live lease check to avoid
  expensive filesystem/authority work for unauthenticated or malformed
  requests. Keep the remaining stage and final publication checks unchanged.
- `UploadRoot.Lstat` checks `u.Verify()` immediately before splitting public
  and private paths. Private paths then call `privateParent`, which performs
  its own later `u.Verify()` before obtaining the pinned descriptor. Only
  pure classification occurs between these two checks. A small safe candidate
  is to retain the explicit first check in the public/`.` branch and let
  the existing later privateParent check cover private paths. Invalid private
  paths can fail without opening descriptors. Do not cache the result or
  remove the final verification nearer to the actual descriptor operation.
- Keep per-operation stage checks, reserve/free-space checks, content
  verification and stable ACL/config publication grant held through link and
  durable receipt. No collapse across request/body/hash/commit boundaries.

### R4 guest / R7 peer

- R4 `withTarget` verifies the active lease, opens the guarded root, and
  validates current ACL and target stamp. `WithWriteGrant` verifies again
  immediately before publication and after publication. The body is staged
  between distinct calls. **These checks are not duplicates**: do not reuse
  an earlier proof after streaming, mount/ACL/consent checks or publication.
- R7 authentication/selection and later OpenDestination are separate phases;
  recheck before staging, including exact pair/manifest/target binding.
  Retain fresh pre/post publication checks. Do not use a previous pairing
  decision as a writer-fence grant.

### R8 trash

- `TrashRoot.Lstat` and `TrashRoot.OpenFile` verify before pure public/private
  classification, then private `parent` verifies again before the pinned
  descriptor. The same small candidate as R3 applies: keep explicit check
  for public/marker access, private path uses the existing later parent
  check; no cross-operation cache.
- Keep separate revalidation around staging/rename/restore transitions and
  durable journal writes; a source/destination pair may need distinct
  descriptor checks and a current fence immediately before mutation.
  Never collapse publication/restore pre/post uncertainty checks.

### FileAuthority itself

Current Proof checks the protected state receipt/lock inode, calls the trusted
external Proof, re-verifies current mount and checks state again before
returning. It never writes on the Verify path. Do not substitute cached
state/epoch, last-known external health, timeout grace or a memory-only flag.
A future profiled optimization may consolidate purely duplicate local reads
inside a single already-fenced proof call **only** if the final protected
receipt/lock identity and exact current mount remain checked after the live
external proof, with unchanged corruption/remount/revocation tests. Keep
the current implementation until measured need and review; no production
changes were made for this benchmark.

Before enabling a dedicated writer, measure actual read-only verification
latency on the real router under an explicitly authorized fixture/maintenance
window, including mountinfo/block/marker and genuine external isolation
authority behavior. No benchmark on the real SHARE or production services
is implied by these results.
