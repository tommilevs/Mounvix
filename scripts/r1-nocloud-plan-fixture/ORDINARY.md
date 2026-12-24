# Ordinary amd64 comparison (HOLD: no live adapter)

This is an inert plan generator and receipt parser, not a bootable seed or guest executor.
Use an independently completed exact BOOTSTRAP_ONLY capture to build the phase plan.
The new per-instance NoCloud iid intentionally reruns per-instance cloud-init modules;
verify the exact stopped retained VM before swapping any seed. No cloud-init clean,
manual cache edits, credentials, network config changes, disk setup or fstab edits.
The later dedicated phase needs separate identity and review.

The artifact is the existing exact source-attested 7830 amd64 binary (20,563,309 bytes,
dynamic glibc >= 2.34), reused only after non-test source equality. The router ARM64
binary was static stripped. Same semantic workload, not equivalent throughput or size.
Guest candidate elapsed duration + CLK_TCK are needed; router ticks were raw and
the host wrapper duration included preparation. Do not compare CPU rates from them.
The receipts are observations, not proof of protection or external authority.

Required missing live adapter and independent host proof:
- immutable host attestation binds exact stopped VM baseline, no NIC, exact boot 8GiB
  and two 1GiB synthetic disks, and exact read-only CIDATA optical source, size, serial,
  ISO checksum and four file receipts. Detached host digest avoids recursive ISO hashing.
- identity and lo-only before any block observation; exact new boot ID differs from
  prior successful bootstrap; reject unknown devices, unverified CD serial/identity,
  nested or preexisting mount, symlink/alias, wrong root backing, unverified exec mount.
  Never open fixture block nodes, mount them, or access SHARE.
- Mount only exact verified owned CD RO,nosuid,nodev,noexec, copy exact binary into
  fresh root-private exec-enabled owned boot-root directory, verify hash/size and
  unmount only owned optical mount before candidate. No package install.
- Verify native loader/libc and timeout hard-kill finite child receipt before launch.
  Native 24+3 second hard group deadline, exact process starttick/exe and listener
  inode, private empty environment and paths, GOMAXPROCS1/nice19. Password file only,
  never credential output; same prior router v3 bounded HTTP requests and predicates.
- Verify no history before/during/after graceful exit0, no exact candidate/children/
  listener, and exact owned directory cleanup with no new mounts or unknown inode.
  On uncertainty preserve evidence and HOLD, no generic recursive deletion or pid kill.
- Guest recheck identity, emit canonical unique serial line; host complete natural
  EOF/collector success plus exact stopped VM/seed cleanup. Parser alone does not
  validate these independent facts. No executable payload or ISO generated here.

Tests fake only. No live reader, mount, signal, network, process launch, raw block
operation or VM action is implemented. No claim that adapter or real runtime passed.
