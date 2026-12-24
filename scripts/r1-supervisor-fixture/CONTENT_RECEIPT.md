# R1 full content receipt: source-only, final/quiescent

This module does **not** release a fence. It is not a wire renewal, a 250ms
observation, a privileged provisioning recipe, or proof of host authority.
No live kernel/device reader executed in the tests.

Use only the exact independently admitted disposable QEMU guest with a trusted
root supervisor holding both 1GiB synthetic block devices and their exact
private ext4 mounts read-only. Independent host/no-NIC and retained fence
generation, complete root-owned process/FD/tree cleanup, cgroup nondelegation,
migration/device ACL/user-namespace and watchdog evidence are prerequisites.
Do not use the reader on a development workstation, PVE hypervisor, router,
SHARE, or a real data disk. Unknown or timeout means retain/quarantine the VM.

The plan has two ordered volumes, exact 1GiB each. Approved files:
- state: root 0700, marker 0400 (exact marker ASCII without LF),
  config.json/users.json/shares.json 0600; UID/GID 20001.
- content: root 0500, marker 0400, file.txt 0400 with exact reviewed bytes;
  UID/GID 20001.
- both: standard lost+found exact empty root:root 0700; no deletion.

The independent provisioning/launcher plan must supply exact state JSON file
size/SHA256 from its approved plan, not from an untrusted runtime tree.
The ReceiptPlan validates expected filenames/modes/digests and the exact
captured identities; it does not verify a hypervisor plan signature or derive
those JSON bytes from the plan hash. Baseline capture must be independent
before launching a child. The existing GuestReadSpec contains Capture and
ContentReceipt, so this adapter is **final only**. See BASELINE_RECEIPT.md for the
separate typed prelaunch baseline contract and PRELAUNCH_LINUX_READONLY.md
source reader; actual independent evidence and live invocation remain required. Never fabricate baseline
hashes, a hold generation or an independent observation.

Each slow window is bounded to 180 seconds, 1MiB raw reads at exact offsets,
EOF at 1GiB; completed historical proof returned only after fresh, consecutive
per-volume pre/post admissions, same externally retained hold generation,
same independently reaped set and empty members/FDs/listener/lease. No
full disk hash in the 250ms live observation. Gate samples cannot prove the
absence of a transient write/mount change between samples: only independent
continuous block/mount fencing can establish that guarantee. Synchronous
kernel reads cannot be preempted by a Python monotonic check; actual hard
watchdog and stop/quarantine are separate. No retry or release.

Canonical tree SHA256 = SHA256 of ASCII
"mounvix-r1-tree-v1\\n" + compact JSON row array in ascending ASCII relative
path order + LF. Each row is [path,kind,mode,uid,gid,size,mtime_ns,nlink,sha256].
Root relative path is empty; directory sha256 is empty, actual directory size
and mtime are included, regular file size and SHA exact. Mode is permission
bits integer; the tree permits only the known root, lost+found and ordinary
files, no arbitrary names, symlink, hardlinked regular files, nested mount,
special inode, extra file, xattr/ACL or unreadable item. Directory root nlink
3, empty lost+found nlink2. Live adapter uses exact O_PATH raw/file pin before
O_RDONLY content FD, own kernel fd link, raw BLKROGET and BLKGETSIZE64,
ext4 UUID, root/marker/device/inode/mount ID, nofollow ancestors, before/after
identity, complete directory enumeration and stat/xattr recheck. All
unknowns fail closed. The separate 250ms live collector checks both markers mode0400, no LF, and
pins the exact expected marker inode before opening content.

Returned HistoricalContentProof retains the original timestamps and digest
ContentReceipt values. Explicit held-mode SyntheticFence must compare with
the exact independent baseline and consume proof separately before two new
content-empty topology samples with current independent HoldWitness. No
historical content may be relabeled as fresh, clear sticky wire uncertainty,
or authorize unmount, release, write, redeploy or cleanup.
