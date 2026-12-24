# Read-only blocked guest observer (source-only)

`guest_blocked_readonly.py` is a fixed metadata observer for the **dedicated**
disposable lab phase. Its constructor is inert. It does not construct sockets,
fork, signal, mount, alter cgroups/devices, read raw devices, ioctl or execute
commands. No actual guest/host invocation is performed by tests.

Before any process/FD inventory, require exact typed BlockedReadSpec matching
Plan/Owner/current Preflight/prior actual boot/HeldBaseline and independently
supplied current CapturePolicy, WatchdogWindow, BlockedVolumeWitness. These
are necessary external evidence, not booleans inferred from successful local
reads. Current local root QEMU/DMI/new boot/dedicated NoCloud IID, loopback-only,
supervisor PID/start/root UID/GID, outer PID1 and exact private mount/net/pid/user
namespace identities and initial ID maps are verified on actual source.
The same current proofs and local gate are rechecked at sample end. No old
bootstrap IID, prior boot reuse, alternate local path or fake Capture fallback.

`observe_socket_origin(parent,child,policy=...,watchdog=...,volumes=...)` is an
explicit pre-fork read-only original witness of the two already held anonymous
root-created UNIX seqpacket endpoints. It queries both actual inode/type/domain
and SO_PEERCRED values, parent PASSCRED=1 and child PASSCRED=0, stores original
completion time. No send/recv/setopt/dup/close, no child actual sender claim.
This helper is **not wired into the launcher yet**. A reviewed actual launcher
must supply the original witness, never invent/retimestamp it after drop.

`collect(leader,endpoint,policy=...,watchdog=...,volumes=...,origin=...)` then
reads actual exact nondelegated cgroup2 membership (one child, no nested
cgroups), root and blocked child raw before/after ProcSnapshot, both exact
single tasks, exact FD tables, initial maps and namespace metadata. It scans
ALL numeric guest PIDs and ALL their task/TID FD metadata for the seven special
descriptor inode keys; no kernel/task omission, no target content opens.
Nonleader holders of a special inode are found. Inaccessible/dead/unstable
task/FD inventory is HOLD. A second global PID/task stamp census, root/child
special FD re-observation and same exact local owner set are required.
Parent existing socket metadata uses direct read-only Linux getsockopt on
the exact held root FD with fstat before/after, no duplicate, constructor or
option mutation; parent SO_PEERCRED is never substituted for child-side
original proof. Exact private loopback TCP LISTEN and Unix type/state are
observed repeatedly, no extra TCP listeners. Private /dev/null metadata only.

Bounds: 250ms monotonic sample, at most 256 PIDs, 512 TIDs, 256 FDs/task and
4096 total FD records. Sequential metadata snapshots are observational, not
an atomic kernel fence; task/FD churn, namespace unreadability, blocked kernel
syscalls or exceeded budget cannot be treated as absence. External hard
watchdog and actual continuous namespace/device/migration/no-writer policy
remain mandatory, and full current volume/executable witness must come from
the independently reviewed volume/hold producer, not cached baseline views.
No actual task completeness, host reservation, keeper or physical isolation
is manufactured. The actual reader may safely HOLD on a real ordinary guest
where the complete bounded sample cannot be established.

Tests use fake raw process/FD metadata and mocked kernel calls, including a
foreign nonleader TID holder, unavailable task FD/churn, stale/current proof
mismatch and original creator/passcred. No privilege, root path, kernel
inventory, mount, raw/device or VM operation was executed. Missing trusted
sources/launcher wiring => HOLD, retain the exact owned lab VM/disks.
