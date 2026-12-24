# Guest launcher component (NOT an executable lab harness)

This isolated fixture implements Linux launch/lifecycle primitives only. It
has no entrypoint, no mount/namespace/device provisioning, no production
registration and no release/delete operation. No real privileged execution was
performed in its tests. The host must independently verify the exact owned
QEMU guest, its UUID, NoCloud instance, boot and approved synthetic-only disk
plan (no NIC, passthrough, real devices, SHARE, or shared host mount), plus an
external hard deadline. Otherwise HOLD; retain/quarantine the exact VM/disk.

Fixed private guest paths: /run/mounvix-r1-lab/<nonce> on tmpfs, both parent
and run root:20001 mode0710, meta root:root0700, exact executable
mounvix-dedicated root:20001 mode0550, independently retained separate exact
private file mount, mount+superblock RO, nosuid,nodev, exec-enabled (no
noexec), no writers and no file capability xattr. An inode/0550 alone cannot
establish immutability. ExecutableProof binds exact mount ID/device/inode,
size/SHA and independent no-writer authority; local descriptor checks and
full byte hash are repeated before releasing GO and immediately before exec.
If separate RO executable presentation is absent, HOLD; meta/{plan.json,tls-cert.pem,tls-key.pem}
root-private. State and content RO mounts and private raw nodes
/dev/mounvix-r1-state and /dev/mounvix-r1-content (root:20001 0440) only.
Raw read is required by the actual Go ext4 UUID check; no raw write, no extra
aliases, independently enforced block/mount/superblock RO. The fixed cgroup
v2 /sys/fs/cgroup/mounvix-r1-<nonce> must already be empty and nondelegated.

A reviewed independent provisioner/collector must furnish a fresh Preflight,
including actual ownership, identities, volume views, content receipts, and
independently verified host admission. Boolean claims alone are NOT evidence.
Construct LinuxGuest only in that accepted disposable guest. Refresh proof
after bounded TLS/binary pinning, then launch_blocked, attach_and_wait_drop,
collect the independent Capture, exec_after_capture. The child FD3 anonymous
manifest pipe, FD4 root-created Unix seqpacket lease, FD5 prebound loopback
listener are fixed. The parent socket is SO_PASSCRED-enabled before fork; the serial controller
validates each kernel record's exact child PID/UID/GID, permits no ancillary
rights and requires terminal HUP/RDHUP with true EOF (zero-length record
carries credentials, never EOF). Child access is checked as actual UID/GID20001 after
credential drop; cap0, no supplementary groups, NNP before exec. State root
0700 and config/users/shares0600; content root0500 and exact file.txt0400
(with approved fixture bytes), both markers0400 and no newline; all these
files owner UID/GID20001, regular nlink1 and same exact RO mount.

Still required: exact trusted collector, policy/content provider and
independent host watchdog integration with the serial source-only controller;
its authenticated lease loop marks fence.begin_graceful_stop(fresh_live_observation)
before graceful TERM and requires independent drain/reap reconciliation. A slow drain may lose lease
and is uncertain; a clean ACK never releases the fence. The supervisor must
retain quarantine on unsupported proof, process D-state, descendant or
identity uncertainty, timeout or SSH loss. PIDFD/cgroup2 APIs are guest-only
requirements, not router/Linux4.9 compatibility claims. No entire process-tree
or independent kernel isolation proof is established by mock tests.

## Independent capture gate (source-only)

The controller now requires the exact typed `CaptureAdapter`, matching the
backend's complete plan, owner and current Preflight. It calls `prepare()`
before fork; arbitrary capture callbacks cannot start the lab. HeldBaseline
contains original independently hashed raw/tree receipts, exact volume and
executable identities, original start/completion monotonic times and the
immutable hold generation id. A subsequent fresh CapturePolicy/WatchdogWindow
must prove the same retained hold; the old digest is **not** retimestamped as
fresh. Baseline receipt collection before the child is a separate slow phase,
not implemented by this contract.

After the blocked fork/drop, a reviewed independent provider must supply
BlockedSnapshot: exact raw before/after root and child ProcSnapshot,
single-task blocked child, namespaces and initial ID maps, exact cgroup
membership and all nine FD identities. FD0–2 are the same approved /dev/null,
3 the anonymous manifest read pipe, 4 the exact child UNIX seqpacket whose
SO_PEERCRED creator is root and parent SO_PASSCRED is armed, 5 the exact
loopback listener. Three high CLOEXEC handles are pinned executable, gate
read, ready write. Exact root counterparts and full special-inode FD owners
must be independently observed. No received child SCM_CREDENTIALS is claimed
before child exec; the controller checks each actual record later.

Live/drain collector must return PostExecSample (existing Observation plus
exact corresponding full raw child ProcSnapshot, task inventory, exact proc
mount identity and current retained proof). Only source-justified quiescent
roles admitted: stdio; exact lease/listener; same-volume RO pinned roots,
markers and approved state/content files; exact raw UUID nodes; Go runtime
netpoll eventpoll/eventfd from installed Go1.27.4 runtime/netpoll_epoll.go;
own proc mountinfo/fdinfo reads from VolumeGuard. The runner closes inherited
manifest/lease/listener originals before runtime (runner_linux.go:159/167/175).
Unknown/transient descriptors, including TLS accepted sockets lacking a
reviewed exact connection proof, refuse. Thus this is **not** a functional
live traffic acceptance yet. Final reconcile requires no postexec inventory
and separate complete reaped/FD/content evidence as before.

No actual raw prelaunch reader/provider, independent task/namespace/migration/
device policy, baseline receipt generator, or host watchdog is implemented by
this adapter. None may be fabricated from the fixture booleans. Missing or
unsupported actual evidence means HOLD, retain the exact owned lab VM/disks.

## Historical held-generation reconciliation (mandatory actual-lab path)

GuestController derives one immutable HeldGeneration from the original
HeldBaseline (exact owner, volumes and receipts, original digest start/end,
same external hold identifier). It requires independent HoldWitness before
fork and before GO, then current witnesses for every live/drain sample.
No current witness is manufactured by the controller. A changed/expired
baseline, owner, generation, keeper, writer exclusion or watchdog is HOLD.

The actual-lab SyntheticFence is constructed explicitly in historical mode.
There is no legacy obs.content fallback. A distinct independent overall
watchdog policy must be predeclared before fork: the original wire/run/drain
window stays unchanged, and a separately bounded historical budget <=180s
is fixed with an overall stop time. No wire renewal is permitted after ACK/
peer closure. Only after exact known whole-tree reap, empty cgroup and one
fresh independent quiescent topology (no FD/listener/lease/member, current
held witness) may the external historical watchdog attest activation, bound
to that exact observation sequence/time. Its fixed phase start/deadline and
overall deadline cannot be extended. The wire/run 55s and drain 12s authority
are NOT extended; the separate fence clock is enabled only with terminal
drained lease and closed peer. Host keeper/overall watchdog is external and
not implemented by this source.

The explicitly supplied historical content producer returns one original
HistoricalContentProof, four contiguous before/after topology windows for
the two volumes under the same retained hold. Their digest/observation times
are never refreshed. It runs only in the independently bounded historical
phase; missing, expired or changed proof means HOLD. The fence consumes the
original window sequences, then requires two later fresh topology samples
with obs.content empty and independently current HoldWitness for each.
The historical eligibility receipt remains advisory, expires without
retimestamping, and never releases physical storage or destroys the guest.

Only fake evidence and the approved nonprivileged local AF_UNIX fixture are
tested. No actual historical digest producer/keeper/watchdog, live guest
observation, root/VM/device operation or independent authority is claimed.

## Distinct dedicated phase

Plan JSON requires exact actual host-attested `prior_boot_id` and current
`boot_id`, both nonzero UUIDs and distinct, and the fixed NoCloud instance
`mounvix-r1-plan-<nonce>-dedicated-r1`. The first-bootstrap instance
`mounvix-r1-plan-<nonce>` is never an accepted dedicated phase. Preflight
and CaptureAdapter require the same prior identity and independently
verified `boot_transition_verified`. Actual local boot/IID are checked
before runtime path opening or child launch. An arbitrary prior UUID in
a JSON object is not proof: the actual host's retained first-bootstrap
receipt and fresh distinct dedicated boot/NoCloud evidence are mandatory.
No actual seed, VM, prior boot receipt or live transition is produced here.

## Mandatory original/blocked observer wiring

The exact actual LinuxGuest constructor now requires a BlockedObserverBinding
with exact inert LinuxBlockedReader and explicit independently supplied
policy, watchdog, current volume/exec and HoldWitness providers. Missing or
mismatched type/plan/owner/preflight refuses before local identity/read gates.
No live mock/legacy callback fallback. The actual GuestController and
CaptureAdapter must share this exact binding and the same provider objects,
original immutable baseline/held generation. Pure mocked backends remain
fixture-only; they cannot obtain a LinuxGuest or its GO permission.

The original socketpair witness is read on the exact new endpoints after
parent PASSCRED and before listener creation, subreaper or fork. Failure
closes owned local handles and refuses. After listener creation, the original
witness remains the same object/timestamp; exact pair inodes, current
external policy/hold/watchdog/volumes and fresh preflight are rechecked
before fork. No extra privilege or child descriptor import is added.

After drop, the same binding supplies the actual read-only BlockedSnapshot
and complete FDOwners to CaptureAdapter. Only its full checked exact Capture
object and exact accepted snapshot/origin can authorize one GO. The launcher
rehashes the executable first, then demands independently current held proof,
current volume/executable witness, same immutable origin and snapshot within
250ms and original start/wire deadline immediately before the exact GO byte.
A copied/unaccepted Capture, replaced snapshot/origin, missing or stale proof,
or repeat attempt is HOLD, never a fallback or physical release. Fresh
preflight can update only its observation timestamp before any origin; the
inert reader spec tracks the same baseline/owner/plan unchanged.

Actual external providers, whole guest keeper/watchdog/ownership policy and
real isolated guest execution remain absent/unverified. All tests are mock
metadata or the previously approved harmless local AF_UNIX fixture only.
