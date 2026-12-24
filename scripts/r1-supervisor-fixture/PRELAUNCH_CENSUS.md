# Prelaunch local census (source only)

The shared guest_task_census metadata traversal is used by the blocked
observer's existing _scan_owners API (ownership-only mode) and the prelaunch
full mode. Ownership-only mode retains the existing all-PID/all-TID FD
target/stat metadata walk, exact holder keys and second global task-stamp
census; it does not pretend to be a full namespace/FDInfo proof.

Full mode collects every visible PID and TID, exact leader/task start ticks,
TGID/PID/status and parent PID, mount/net/pid/user namespace, initial UID/GID
maps, cgroup membership, mountinfo, numeric file-backed mapping metadata and
every FD number, readlink/stat and FDInfo flags/mount ID/inode. No mapped
pathname is retained or opened. No descriptor target is opened, read for
content, or modified. Direct getdents on owned metadata directories avoids
a listdir-created transient FD; in full mode the owned fdinfo directory is
opened before FD enumeration. Two complete immutable censuses must agree;
unreadable kernel tasks, namespaces, mappings, FDInfo, churn or unknown state
is HOLD, never omitted. Bounds 256 PIDs, 512 TIDs, 256FD/TID, 4096 total FDs,
16MiB per scan and bounded mapping rows. See CENSUS_SCALE.md: actual fake
128 PID/256 TID/1,993 FD pure scan already exceeds strict 250ms before
real syscalls; actual guest feasibility unverified and current gate HOLD.

PrelaunchCensusCollector requires a fresh PrelaunchCensusAuthority from the
independently verified external keeper/auth lease *before* fixed guest
identity and proc metadata. It binds exact BaselineHold/spec/new boot and
prior boot, immutable BaselineKeeperWindow, host admission/no NIC, namespace/
migration/device policy, complete proc visibility and unopened raw alias
policy, physical exclusive RO/no writers and provision/exec proof. No prior
task/FD scan success flags are required to start the walk. No actual producer
of this external identity/authorization exists here. The local 250ms budget
also stops strictly before keeper deadline/external authority expiry.

The source gate reads exact new dedicated instance identity, actual procfs
magic; full local census accepts only the expected private root supervisor
task and exact outer namespace/initial maps, no child or target cgroup member.
All task mount tables compared within each observed namespace; outer target
device/path/source or executable mount aliases refuse. Protected FD detection
uses raw block rdev regardless of node inode/path, target filesystem dev,
exact raw-node/executable inode and target mount ID/path. Only exact approved
supervisor pins with matching FDInfo flags, inode, mount ID and expected path
are allowed. Foreign read-only descriptors also refuse. File-backed target
mappings refuse even without a remaining FD; conservative raw-node-filesystem
mappings refuse because mmap metadata cannot determine raw alias rdev.

After census exact own/outer tables are rechecked around both private /dev
metadata lstat/UUID map checks; no raw O_PATH/O_RDONLY, ioctl or target content
read in this collector. Open raw aliases in other tasks are detected by rdev,
mount aliases by mountinfo. Unopened raw aliases outside the known private
/dev and arbitrary mknod locations are NOT inferred from this census; the
independent unopened_raw_alias_policy_exact/device ACL/namespace visibility/
physical keeper proof is mandatory. A local census cannot prove host-level
writer exclusion or all unseen aliases/endpoints by itself.

PrelaunchCensusReceipt retains original detailed snapshots, exact hold,
authority/current timestamps, same sequence and private raw metadata. The
existing BaselineAdmission now requires this exact typed local receipt
matching its topology/pins and external keeper binding, plus the separate
fresh BaselineWitness with independently supplied all-task/FD/alias/
endpoint/host/no-writer evidence. No boolean-only fallback, no fresh content
receipt minted. Existing PrelaunchLinuxReceiptReader consumes that admission
before its separate raw gate. No actual privileged scanner, target-device
operation, VM action, host proof or independent keeper was run in tests.

Test fixtures explicitly synthetic: guard ownership-only API regression,
full fake task walk including nonleader raw alias, unreadable FDInfo/churn,
closed-FD mapped writer, outer mount alias, foreign pin, extra namespace,
missing/changed local receipt or external admission. Never release based on
this evidence; retain/quarantine if any required proof is absent.
