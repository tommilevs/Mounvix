# Ordinary inline runtime pieces (source-only HOLD)

The read-only gate and typed recipe are separate from an executable guest runner.
No code here creates/chowns/mounts a directory, opens raw block nodes, signals,
executes the artifact, or emits a live success. Tests use synthetic metadata.
The fixed HTTP adapter is a source implementation for later admitted guest use
only; tests substitute fake responses and never open sockets.

Host expectation: predeclare 64 MiB exact sector-padded CIDATA media (or another
explicit bounded multiple before payload generation), exact stopped VM baseline
and fixed phase inputs. Its digest must exclude generated user-data/ISO hashes
to avoid self-reference. Independently validate final exact ISO hash, label,
three seed file hashes and actual QEMU metadata before start/resume. No custom
optical mount/open by guest script. Optical serial absent is explicitly reported
as unavailable, only with exact one RO sr* metadata, expected size, CIDATA label
and host attestation; a present wrong serial refuses. Unknown devices still refuse. Only exact virtual loopN metadata with zero sectors,
major7, no partition/backing file/holders/mount and no alias is admitted,
count and metadata bound into receipt. No block node is opened.

Ordinary gate checks exact new phase iid/boot/DMI/QEMU/lo before sysfs, precise
boot/state/content serials and sizes, no fixture partitions or mounts, ext4 RW
exec root on boot disk, no temp ancestor/nested mount. RootPin opens exact
root/var/tmp via dirfd nofollow, confirms device and mount-id and root ownership,
sticky temp parent, unique leaf absence, rereads topology. This is observation
plus pinned parent descriptors, not admission to a later privileged write adapter.

Fixed recipe: root:20001 mode0710 owned traversal, root-owned binary0550
and config0440, empty source root0550, state/private dirs UID/GID20001 mode0700.
Run native setpriv numeric UID/GID with no groups, all capabilities/bounding
dropped and NNP, then GNU timeout group hard deadline24+3, nice19 and exact
ordinary candidate. Current source-only command vector is NOT invoked. Require
actual trusted native tool path/ownership/no file cap and option/GLIBC proof,
finite child ignoring TERM test with exact PID/starttick and hard-kill expiry.
Require no ambient UID20001 processes, no arbitrary environment or inherited
fds except fixed stdin/stdout/stderr, ulimit core0/log limit, exact exe inode/digest,
direct native timeout child identity and pidfd. Verify actual all four UID/GID
values, empty supplementary groups, all cap sets zero, NNP before HTTP.

The HTTP implementation only fixed literal loopback port49283; no proxy or
redirect following. Exact source auth uses 43 URL-safe base64 password chars+
LF and mvx 48 lowercase hex cookie. Credentials stay in memory, no argv/log.
Fixed health, login get/post303, admin stats disabled capacity, diag unavailable
and history absent. Candidate identity proved before/after each request by
future runtime adapter. HTTP timeout alone is not hard wall bound; require
native and independent host supervisor deadlines.

Cleanup typed census requires exact root mount id/device, root-owned traversal,
bounded depth/entry count, allowed top names, regular files or directories only,
no symlink/cross-mount/hardlink/unknown inode. Return typed deepest-first order,
never delete. Future adapter must verify independent zero candidate/descendants/
listener and no writers, revalidate every pinned dirfd/inode immediately before
exact unlink/rmdir, refuse and preserve evidence on mismatch. No broad deletion.
Host guest shutdown remains separate. Parser accepts canonical WORKLOAD_ONLY
shape, new boot, exact digest/steps/metrics/optical serial observation, but
returns requires_live_adapter_and_independent_host_verification.

Remaining HOLD: actual live boot-root creation/readback, native tool/loader and
timeout hard-kill proof, process identity/pidfd/lifetime/listener ownership,
unprivileged candidate execution/cleanup and seed embedding. Do not claim real
workload or R1 protection yet. No actual large artifact seed/ISO or VM operations.
