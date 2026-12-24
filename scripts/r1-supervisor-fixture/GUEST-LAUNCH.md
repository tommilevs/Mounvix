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
