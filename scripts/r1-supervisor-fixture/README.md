# R1 independent wire fixture (synthetic only)

This fixture models the **supervisor side of the existing child wire** at
Mounvix commit `7830cceff9d7aaf39c444c17986c931edc2fe63b`;
it is not a trusted external supervisor or device authority. It uses Python
standard library only and is outside the product and packaging paths.
No privileged operation, mount, device access, process signalling, listener,
dial, VM lifecycle, deployment or release is implemented. No real credentials
are accepted or printed in the tests.

The exact child `server/internal/dedicatedrunner/lease_linux.go` computes a
SHA-256 binding from ordered state/content identities and HMAC-SHA256 of the
ordered wire message using Go JSON's compact encoding and HTML escaping.
This implementation independently validates and encodes that shape. Binding
only attests mount-point path, UUID and marker strings, not real boot/mount
IDs, raw device identity, namespace or process-tree proof.

Only explicit synthetic mode with a supplied nonzero test key, known binding,
monotonic clock and synthetic observation callback is accepted. Strict exact
scalar fields, canonical lower-case hex, no duplicate/unknown fields, a
4096-byte maximum packet, 4096 unique nonces/messages per fixture, ordered
sequence, 750-ms independent processing/send budget, and fixed 3000-ms TTL
are enforced. Each acquisition/renewal/drain observes the synthetic fence
again and rechecks the previous lease and independent deadline before reply.
Expiry, malformed frames, replay, mismatch, downgrade, unknown observations,
bad/late transport or relevant clock regression become sticky uncertainty,
never a new grant. The socket helper accepts only an already-connected local
Unix SOCK_SEQPACKET fixture endpoint, with truncation/ancillary rejection.
The fixture uses a conservative 750-ms idle receive bound too; this is not
production liveness tuning. The synthetic observation callback must return
promptly: elapsed time is checked after return, not asynchronously preempted.
An independent hard watchdog for stuck observers/children is future work.

The model always keeps its fence held. A clean signed drain ACK is only an
application receipt; an uncertain ACK carries the uncertainty. Neither ACK,
EOF, failure, expiry nor a late/failed send releases anything. There is no
release/provisioner API. A future real supervisor must independently prove
current exact immutable RO block presentations, namespace/UID/capability and
cgroup/process/FD identity; retain the fence until the whole tree is reaped,
and use independent host reconciliation on uncertainty. Approval and design
review of a disposable QA VM are separate. A modern-kernel VM test would not
prove Perovo/Linux4.9 authority or enable guarded writes.

## Run tests (unprivileged, offline)

From this directory:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_supervisor.py
```

Optional compatibility test against the actual Go child wire. Use a fresh,
independently verified source snapshot of the exact source revision above,
NOT the product checkout. Copy `interop_child_test.go.txt` as a new
`server/internal/dedicatedrunner/independent_python_fixture_test.go` in that
snapshot only, never overwrite a file. Build the disposable package's test
binary with the existing offline Go toolchain/cache, only if available:

```sh
# In the fresh exact snapshot's server/:
GOMAXPROCS=2 GOPROXY=off GOSUMDB=off go test -buildvcs=false -c \
  -o /absolute/private/scratch/child.test ./internal/dedicatedrunner
# Back in this fixture directory:
MOUNVIX_R1_TEST_CHILD=/absolute/private/scratch/child.test \
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_child_interop.py
```

The Python parent creates only a local socketpair and spawns the explicitly
supplied local test binary. The shim uses the existing **unprivileged test
constructor** and verifies the actual inherited peer PID/UID/type as the
child normally does, with the expected UID of this unprivileged fixture. The
root-only production constructor is unchanged. The fixed public key vector
and escaped path are synthetic, never production inputs. Actual Go acquire,
verify, normal/uncertain drain and disconnected transport are exercised.
No physical mounts or production root/authority claim.

Do not run the hosted-only privileged mount fixture locally.

## Synthetic ownership/reconciliation observation model

`fence.py` is an additional pure independent receipt/ownership model, not a
kernel collector. Its frozen capture includes boot, supervisor and child
PID+start ticks, private/outer namespace and cgroup device/inode identity,
expected credentials and listener/lease endpoint, and exactly ordered state
and content volume mount/device/UUID/root+marker inode, raw node identity and
path, plus baseline full raw and tree digest receipts. Each synthetic fresh
observation must establish exact retained owner/volume identities, RO mount
and superblock/raw device, one known mount/raw node with no aliases or nested
mounts, optionally an independently resolved exact UUID mapping, complete
FD/listener/cgroup inventory, no delegation/migration and exact device
permissions, and nonroot expected child credentials with all capability sets
zero, no supplementary groups and no-new-privileges. A known extra process
stops serving and must be reaped; unknown/reused/changed identity remains
quarantined. Reaped process identities cannot disappear or become live
again in a later observation.

One exact existing wire fixture can be constructed against the captured
binding and its typed observation callback. The owner consumes its terminal
state only as an advisory receipt (no unrelated/late ACK can change the
fence); revocation stops collecting through the wire callback. Normal,
failed or uncertain wire state does not establish physical drain.

A separate reconciliation requires complete retained owner/mount identity,
known empty non-migratable cgroup, every known tracked PID+start identity
independently reaped, no remaining child/foreign FD holders or listener, and
exact ordered raw size/hash and full-tree receipt matching baseline. Only
two consecutive complete fresh matching observations yield an immutable
`EligibilityReceipt`. It includes the capture, both sample sequences and
timestamps, exact reaped set and exact final content receipts. Unknown,
contradictory or changed observations quarantine; known lingering process,
FD/listener or unreaped identity prevents eligibility until proven drained.
The receipt expires within the model's conservative 250-ms freshness
window; a later contradiction invalidates current eligibility. A historical
receipt alone is not authority. The model **always retains its fence** and
has no provisioner, collector, release or cleanup method.

The 64-process/8192-observation bounds and 250-ms freshness are deterministic
fixture policies, not production throughput or collection-duration claims.
A future independently reviewed collector must prove complete non-migratable
tracking, exact FD/namespace/device holds and immutable disk authority, and
compute raw SHA-256 + deterministic full-tree content/metadata digest receipts
without unbounded live I/O. Any intentionally retained supervisor fence handles
must be independently identified; the FD inventory excludes only those exact
handles, not unexpected holders. The guest/host watcher and actual whole-tree
reap/kill/VM stop-discard fallback remain unimplemented; no release or native
Perovo/Linux4.9 authority is proved. The input observations/digests here are
synthetic, never collected from a real process or filesystem.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_fence.py test_supervisor.py
```
