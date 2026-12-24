# Historical full-census candidate, separate quick checks (not admitted)

Measured worker-scale fake 128 PID / 256 TID / 1993 logical FD rows exceeded
the existing 250ms window even without real syscalls. Reported full scan
wall 898.289ms before, 781.415ms after exact mountinfo parse memo, analyzer
71.238ms to 25.547ms. The real-clock gate still HOLD at 250.418ms. These
are synthetic measurements, not real guest timing. Do not silently relax
the existing MetadataCensus.checked() budget or re-label an old scan.

This independent pure review contract retains original complete immutable
TaskInventory before/after rows (all PIDs/TIDs/FDs, flags, namespaces, mappings,
mountinfo and credentials), exact equality and a bounded canonical digest.
A distinct predeclared candidate historical window has a proposed 10s cap;
this does not change any existing gate or imply real feasibility. Prelaunch
is inside existing BaselineKeeperWindow, and a separate blocked-before-GO
candidate is inside original START_NS and immutable external wire watchdog;
it cannot extend either. A fresh historical scan would be needed after a
fork/drop, authorized topology/FD changes, or any task-set/hold generation
change. One scan is not reused across phases.

Required independently enforced policy must prevent every relevant new,
closed/reused, duplicated/transferred or changed FD, task birth/exit/reuse,
mapping or credential change, namespace/mount/alias/device change,
membership migration/delegation, and writer from the beginning of the full
census through final operation. Exact same continuous hold generation and
predeclared hard watchdog are mandatory. Two equal snapshots only detect
some changes; they are not enforcement. The collector's own temporary
proc/FD reads, Go runtime changes and any authorized raw-open/GO transition
can contradict such a policy. No blanket exception is admitted: real
architecture must establish and independently observe exact narrowly
allowed inspection and operation transitions without permitting hidden
writers/FD transfers; otherwise HOLD, even if it is infeasible.

A separate keeper-inclusive full analyzer would have to prove actual
complete topology under exact trusted keeper PID/starttime/namespace/maps,
seven approved separate RO pin identities and modes, no extra keeper
descriptors, no foreign protected FDs/maps/aliases, and exact endpoint
policy. Existing prelaunch analyzer expects supervisor-only pins and
rejects this extra holder. No bypass, copying/relabeling of MetadataCensus,
or actual new analyzer policy is provided. PolicyCandidate is an inert
proposal, not verified evidence.

After the historical scan, collect two distinct fresh quick metadata
snapshots, each within 250ms and both still valid at the second check.
Every original task stamp, namespace, parent, credentials and cgroup
membership must match (no omissions); exact complete FD rows for reviewed
supervisor/keeper/blocked child and current exact RO volume identities must
match. Full FD/map rows are not recollected in the quick stage; their
continuity must instead be independently enforced, not inferred from task
identity. A reviewed full analyzer and authenticated continuity receipts
are prerequisites. No actual quick collector exists; even this limited
all-task identity scan might exceed the deadline. The model rejects stale,
missing, changed or repeated candidates and never refreshes historical
timestamps. The resulting review remains admissible=False.

No actual independent host reservation/watchdog authority, keeper,
authenticated transport or continuous exclusion enforcement, revised
keeper-aware full analyzer or quick collector exists. Existing strict
250ms local census remains mandatory for actual raw/GO. This module has
no live operation path, no release, and no authority minting. HOLD.
