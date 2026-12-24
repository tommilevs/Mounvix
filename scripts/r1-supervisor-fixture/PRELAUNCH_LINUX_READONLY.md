# Prelaunch Linux reader (source only, never executed here)

PrelaunchLinuxReceiptReader(spec,final) is inert and uses only the
independently reviewed BaselineSpec/ProvisionFinal and fresh BaselineAdmission.
It does not create Capture, child PID, endpoint, guest, mount, process, device,
namespace, cgroup, write, release or fallback. Do not execute on .101, PVE,
router, normal OS or a real data disk. No actual reader was run in tests.

Before any raw O_PATH:
- exact QEMU vendor/DMI, new current boot distinct independently verified
  prior boot, new dedicated-r1 NoCloud instance, root UID/GID and exact
  supervisor PID, loopback-only guest interfaces; independent hypervisor
  admission still required.
- fixed PID1 and own exact mnt/net/pid/user namespace, initial UID/GID maps,
  original process identity, root status; own mnt/net distinct, outer mount
  table no exact target device/path/source alias, own private nonpropagating
  mounts exact RO/superblock RO, device mount/source/no nested mounts.
- exact own cgroup2 domain mount/root-owned inode, empty procs AND threads,
  no subgroups, populated/frozen false, root supervisor outside target group
  and exact single root task. TCP4/6 and Unix tables empty; other protocol/
  all endpoint completeness is independently required, not inferred here.
- only allowed private /dev names and actual expected lstat device/inode/
  rdev/root:20001 mode0440, nlink1 and known optional UUID mappings (never
  follow arbitrary aliases). Both raw nodes verified before either raw open.
- both exact root/marker mount/inode/UID/GID, marker regular0400, O_PATH pin
  then own kernel FD read only exact ASCII marker/EOF without LF. No symlink.
- executable exact private RO exec-enabled mount and root:20001 regular0550
  inode/size, O_PATH+own O_RDONLY FD metadata and empty xattr-name enumeration;
  exact executable digest/no writer remains independently verified.
- exact expected protected supervisor FDInfo+metadata; this is NOT complete
  all-process/task/FD/alias inventory. The caller must independently verify it.

A separate typed local PrelaunchCensusReceipt is mandatory on BaselineAdmission
(see PRELAUNCH_CENSUS.md); it does not replace independent host evidence.
Two identical bounded samples plus repeated exact guest identity and current
admission precede the raw API; any error/unknown/drift/stale proof refuses.
Raw O_PATH followed by expected own O_RDONLY FD, actual exact BLKROGET and
BLKGETSIZE64 (1GiB), ext4 UUID, mount ID/inode and RO rechecks. Reuses
reviewed _Opened tree and raw reader, not a fake final Capture. Slow pre/post
topology admissions are separate, no rehash in 250ms. The 250ms gate may be
too expensive in real guest; that is honest HOLD, never a weakened bound.

BaselineWitness now requires BaselineKeeperWindow from independent authority:
exact hold/spec, nonzero authority ID, fixed prelaunch-baseline phase, original
armed time, immutable stop > now and ≤ armed+180s, fresh observation, continuous
exclusive RO/no writers/hard stop armed. No local PID or boolean is an actual
keeper. No default, authentication or real producer provided. Same bound
authority/generation/deadline and fresh keeper observations in all four samples;
changed/replayed/expired is refusal. The local DigestBudget is shortened to
strictly before the keeper stop deadline, never extended. An actual external
hard stop must still cover a blocked kernel syscall and retained VM; the
Python clock cannot preempt it.

Source tests use fake primitive/admission/KernelView values only and a fake raw
sentinel, proving mismatch branches never enter raw API, not actual Linux
behavior. Actual independent keeper/watchdog, prelaunch complete inventory
producer, provisioning/exclusive RO, real mount/block/namespace and live reader
test remain unverified. Retain/quarantine on uncertainty.
