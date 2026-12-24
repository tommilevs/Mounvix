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

## Linux observation adapter (supplied bytes, not a host collector)

`linux_observation.py` provides bounded struct/byte parsers to bridge a
future independently fenced disposable Linux guest collector to the synthetic
`Capture`/`Observation` model. It deliberately does not open `/proc`, device
nodes, cgroups or any filesystem, call ioctl, create a VM/process, use a real
network, signal or release anything.

- `parse_mountinfo` enforces exact bounded mount records, escape decoding,
  private propagation, independent mount/device identity, no duplicate IDs.
  `volume_views` derives ordered exact volume identities from supplied
  mountinfo, root/marker/node stat receipts, raw 128-byte ext4 primary
  superblock at offset 1024 (magic and UUID), raw marker bytes, the
  independently obtained BLKROGET result and the complete private block-node
  inventory. It refuses RW mount/superblock/device, nested/alias mounts,
  changed or duplicate raw paths/device identity, incorrect UUID mapping,
  unknown inventory, non-RO raw node permissions or incorrect dedicated state
  root ownership. A UUID mapping string of "" means independently verified
  absent, not a failed read; if present its actual resolved stat must match
  the exact node. No raw device path is ever accessed here.
- `parse_proc_stat` reads field22 after the final comm delimiter, returns
  `PidStamp(pid,start_ticks)`; `parse_status` returns the exact four UID/GID
  values, groups, five capability masks and NNP. `Status.credentials()`
  checks the existing nonroot/cap0 contract. Namespace links accept only
  the exact mnt/net/pid/user inode shape; ID maps are bounded nonoverlapping
  ranges. Relevant child/supervisor must use the initial full ID map and
  same approved user/PID namespace. `parse_cgroup_procs`,
  `parse_cgroup_events` (populated, frozen tuple), and
  `parse_cgroup_membership` require exact v2 shapes. Frozen is not reaped.
- `parse_fdinfo` checks unique required pos/flags/mnt_id/ino fields, and
  `tcp_listeners` parses Linux amd64 little-endian TCP4/TCP6 listener rows;
  `unix_socket_types` parses the Unix socket table for the exact expected
  connected SOCK_SEQPACKET child inode. These do not replace the child wire's
  actual peer UID/PID authentication.
- `assemble_observation(capture, SnapshotBundle)` consumes independently
  acquired before/after process inventory, PID stat/status/ns/user-map/
  cgroup and per-FD target/info/stat receipts, retained mount/volume/raw
  node inventory, exact cgroup2 domain stat/procs/events and known empty
  child-cgroup tree, and TCP/Unix listener/socket tables. A complete guest
  process inventory is required; all supplied PIDs and FD numbers agree
  before/after. Only exact immutable supervisor root/marker/raw-node pin
  handles supplied as `PinFD` can be excluded. FD metadata/aliases/owners
  and expected physical endpoint are derived; missing or changed records
  reject, and a known extra holder is presented to the existing fence to
  deny use. Never substitute absent rows for failed reads. Actual no-
  delegation/no-migration and exact device access policy, complete namespace
  and device/FD scanning, tracked/reaped process evidence, and ownership of
  the indicated mountinfo and socket tables are independent collector
  prerequisites, not facts created by this parser. The root launcher's
  disposable guest identity/nonce and outer watchdog remain separate.

These parsers bound each file plus aggregate 256 processes, 256 FDs/process,
4096 FDs total, 16 MiB aggregate process/FD bytes, 256 KiB mountinfo and
512 socket table rows. Oversized, unknown, truncated, changing or incomplete
snapshots fail closed. Complete scans may be infeasible within 250ms on an
actual guest (transient PIDs/FDs, kernel threads or unreadable namespace
links); this is a blocker for real authority, not a reason to silently omit
processes or inflate a safe timing claim. Measure actual fresh collection
latency under the existing fixed fence; a separately reviewed collector
must prove any safe exclusions rather than assume them.

`ContentReceipt` inputs are separately collected while the independently
immutable RO fence remains held, not hashed during each lease RPC here:
full exact device size/raw SHA-256, canonical complete tree content +
metadata receipt SHA-256 (algorithm and scope must be defined and verified
by actual collector). Capture baseline and post-reap comparison on the exact
same retained presentations; timestamp a fresh proof only after its complete
collection, never reuse stale identity observations because a digest took
long. This module does not compute actual disk/tree hashes or change disks,
does not establish trusted completeness, and cannot authorize physical
release. On unknown or mismatch retain/quarantine the exact disposable VM
and its disks for independent reconciliation; no automatic deletion.

### Explicit owner-marked graceful stop

Real Go Shutdown closes the listener before `CloseAfterDrain` sends its
signed drain request. The synthetic owner must call
`begin_graceful_stop(fresh_live_observation)` while the wire lease is still
active/unexpired and the full exact listener/lease/child/RO fence is proven,
**before** requesting shutdown through a separately authorized real
supervisor. This fixture has no process signalling action. A kind-aware
observation callback receives the authenticated wire request kind only after
the existing schema/HMAC/sequence/binding/lease checks. Ordinary serving
permits acquire/verify only and always requires exact listening endpoint
and actual independent lease inode/owner. Only the explicit draining phase
admits a signed drain, requiring the same known child, credentials,
namespaces/cgroup, complete retained RO volume and FD identity, exact
connected child lease inode/owner, and known absent listener. The parser
represents listener and lease ownership independently; an absent listener
in ordinary serving is still denied.

No acquire or verify/renew after the owner's stop. Go's verify ticker may
race a slow Shutdown; denial intentionally produces uncertainty rather
than claiming clean drain. Do not retry or reopen serving. Unsolicited
drain, duplicate post-drain request, malformed/late wire receipt or unknown
physical observation cannot become a clean receipt. The owner consumes
`note_wire(lease)` only as application-level advisory state. Actual
cgroup/process/FD/lease/listener absence, exact content evidence and fresh
reconciliation remain mandatory; the modeled fence stays held forever.
No real authority, process signals, physical drain or VM actions are
implemented here. Existing no-argument synthetic wire-only callback remains
supported for protocol fixtures; it must not be used to claim graceful
owner authority.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_drain_phase.py test_linux_observation.py test_fence.py test_supervisor.py
```

## Explicit disposable-guest read-only runtime reader (source, not executed)

`guest_observation_reader.py` adds `GuestReadSpec`, `RuntimeProof` and
`SnapshotCollector`; `guest_linux_readonly.py` contains an explicit
`LinuxGuestReader(spec)`. Construction is inert. There is no CLI, automatic
reader selection, discovery, normal-host fallback, mount/device modification,
process signalling/creation or release/VM lifecycle API. Tests use synthetic
byte helpers and a fake Reader only; **no actual live reader has been run**.

The only intended real caller is the independently reviewed root supervisor
inside the exact authorized disposable amd64 QEMU guest. It must own the
captured PID/start, independently reviewed plan SHA/nonce/DMI product
UUID/boot identity, private mount/net/cgroup and device policy, and supply
`RuntimeProof` explicitly each sample: exact owner/plan binding, recent
independent host admission, nondelegated/migration-disabled cgroup and exact
device ACL proof, raw-child read approval, tracked/reaped process identities,
exact independently identified supervisor pin handles, and optional separate
content receipts. These are stipulated external inputs; the reader neither
manufactures nor attests them. The real supervisor must not treat a caller
boolean or a synthetic test pass as authority. Retain the provisioned VM and
its exact disks on uncertainty; no automatic deletion.

The fixed gate rejects nonroot/non-amd64/wrong supervisor PID before runtime
reads; the only initial reads are canonical QEMU DMI vendor/product UUID,
NoCloud `mounvix-r1-plan-<nonce>-dedicated-r1`, distinct new boot UUID (independently verified prior bootstrap UUID differs) and the exact loopback-only
interface/link/type772. It then verifies the current captured supervisor
PID/start and namespaces, repeats gate at end, and compares independent
evidence freshness. Guest lo-only does not attest hypervisor noNIC; that
remains host proof.

Under the gate, the reader uses fixed nofollow ancestor traversal and
bounded context-owned open descriptors only. No `/proc` argv/environment,
arbitrary paths, host namespaces or production disks. It collects exact
before/after PIDs, each pinned proc directory's stat/status/user map,
namespace links, cgroup membership and FD set/target/info/stat; direct
bounded Linux amd64 getdents64 on the already owned directory FD avoids
an enumeration-induced transient own FD. Metadata-only stat of the exact
kernel proc FD links is needed for complete guest holders; there is no
reading of linked arbitrary file content. Missing/unreadable/transient
PID/FD/ns, including kernel-thread namespace read failure, rejects the
whole sample. It snapshots exact cgroup2/procs/events/children, supervisor
mountinfo/direct loopback socket tables and exact role volumes before and
after; the pure parser supplies the final typed Observation. Aggregate
256 PIDs/4096 FDs/16 MiB parser bounds remain, and the sample is monotonic
250ms end-to-end including parsing. This is measured in fake tests only,
not an actual guest timing result.

Before any raw open, exact private `/dev` tmpfs (non-nodev, no submounts),
captured mount IDs/devices/source/root/ext4 RO,nosuid,nodev,noexec and no
aliases/children are rechecked. Only the approved root:20001 0440 synthetic
`/dev/mounvix-r1-state` and `/dev/mounvix-r1-content` nodes in the exact
private /dev inventory are eligible. Optional fixed minimal character
devices/exact proc-links/UUID mapping are validated; unknown entries or
extra directories are refused, not traversed. The block node is opened
O_PATH/nofollow and exact inode/rdev/owner/mode verified before reopening
only that held kernel FD link O_RDONLY; BLKROGET must prove RO before and
after exactly 128 bytes pread at offset1024 (ext4 magic/UUID). No actual
raw node access occurred in tests. Exact state root0700/marker0600 and
content root0500/marker0400 belong to UID/GID20001. The actual independent
provisioner must establish and retain these exact immutable presentations.

Synchronous syscall durations are checked before/after, not preempted;
a blocked kernel/D-state operation requires the separately owned watchdog.
The 250ms budget may prove infeasible for complete guest process scanning
in actual tests; fail closed, do not omit data or silently relax bounds.
Raw/tree content receipt computation is separately owned under immutable
fence and must precede fresh current final proof; this read-only adapter
does not hash full devices or traverse file data. No wire ACK, read-only
snapshot or eligibility receipt releases anything or establishes native
Perovo authority. Real guest provision/launch/lifecycle/collector and
whole-tree reconciliation still require combined review and actual isolated
verification.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_guest_observation_reader.py test_drain_phase.py test_linux_observation.py test_fence.py test_supervisor.py
```

### Additional pre-raw gate

Live reader must obtain independent current RuntimeProof with all of
namespace_policy_exact, task_inventory_complete and raw_alias_inventory_complete
explicitly verified (no defaults); this is additional to host admission,
cgroup nondelegation, migration block and device ACL. These conditions cover
all relevant tasks/threads, user namespace policy and raw alias inventory
outside the fixed reader view. The reader does not establish those facts
from a leader process or PID listing alone.

Before opening either raw node and again afterwards, the fixed PID1 and
supervisor process identities, root status, mount/net/pid/user namespace
links and initial UID/GID maps are read and compared with exact capture.
Outer PID1 mount table must not contain either dedicated device or its
expected mount path/raw source aliases. Own mount table must be private
(nonpropagating) and both exact mounts must be RO. Both private raw node
lstat identities and bounded UUID maps are checked before either O_PATH,
then pinned source read verifies BLKROGET and exact identity. Any read error,
unknown, changed maps/inventory, or time budget expiry refuses raw admission.
These checks do not prove continuous exclusion of concurrent mount changes;
external retained fencing/watchdog and per-task completeness remain mandatory.
No actual guest collector test was performed, nor is D-state explicitly
rejected by the stat parser. Multiple bounded reads may exceed the fixed
250ms budget on actual guest; that is an honest HOLD, never a relaxed bound.

### Historical digest eligibility (explicit held mode)

The retained root supervisor must derive HeldGeneration from exact prior
HeldBaseline (hold ID, Owner, ordered Volumes and ContentReceipt, original
baseline start/completion times). HoldWitness is independently supplied
current proof: exact generation, observed and valid-until timestamps within
250ms, continuous hold since baseline start, explicit continuous exclusive
RO / no writer / keeper current / watchdog current evidence. These are
required assertions from a trusted external source, not generated from a
PID listing, ACK, file path or boolean default. No actual producer exists
in this fixture, and a sampled topology cannot prove continuity by itself.

Configure SyntheticFence(fixture=True,capture=...,hold_generation=...)
explicitly. Legacy synthetic mode is retained only for old unit fixtures;
it is not a fallback for actual supervisor. ReceiptAdmission now requires
a HoldWitness instead of a bare hold ID. collect_receipts returns immutable
HistoricalContentProof with Capture, generation, original bounded slow
start/end, ordered per-volume DigestVolumeWindow with original before/after
HeldTopology (Observation + witness + checked timestamp) and exact digest.
A historical mismatch is evidence, not acceptance. RuntimeProof.content and
Observation.content are empty during this phase and its final topology
samples. No relabeling historical content as current observation.

After quiescence collect the four consecutive topology observations around
the two slow digests without separately feeding them to the fence. Call
admit_historical_content once with the proof and a fresh independent current
HoldWitness. It checks exact same capture, baseline digest equality, all
known members tracked/reaped, absence of FD/listener/lease ownership, strict
consecutive sequence and original timestamps; old observations are consumed
as history, never passed to the live freshness gate. Thereafter reconcile
two subsequent content-empty topology observations within the existing
250ms window, each with a fresh current same-generation HoldWitness.
Missing/contradictory/expired current witness or replayed evidence
quarantines the model; an expired first topology sample requires two new
fresh samples. Topology alone without a digest yields HOLD. EligibilityReceipt retains
historical proof and current witness separately, and expires with current
proof. A stale historical proof cannot create current eligibility. The
model's fence_held remains true in every state, and it has no release,
unmount or destructive operation. Actual keeper/watchdog/continuous
exclusive mount+block authority and baseline capture are still unproven;
a real controller must explicitly supply the new mode and witness, not
fabricate proof or bypass actual runtime gate.
