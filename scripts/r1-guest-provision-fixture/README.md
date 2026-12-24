# R1 disposable guest provisioning contract  PLAN ONLY

Pure Python standard library. No kernel/device/file/network/process operations,
no subprocess, no privileged executor, no shell command construction. All input
is **synthetic caller-supplied evidence**; it cannot establish real hypervisor,
guest, device, namespace, or lifetime authority. Never invoke privileged
operations from this fixture. Do not treat mock receipts as observations.

The immutable expected identity binds the reviewed canonical nonzero 32-hex
nonce, DMI UUID, boot ID, derived NoCloud instance, root whole disk and root
device, exact QEMU disk serials/device numbers/partition-free 1 GiB sizes,
optional exact read-only CIDATA seed, and private synthetic users/shares
payload digests. The complete ordered observed whole-disk set must match the
reviewed boot, state, content and optionally CIDATA; no extra disks. Boot and
CIDATA are never mutation targets. A fixture disk must be writable and fully
blank (all 1 GiB independently read as zeros on the pinned same device, no
errors, current proof), no signatures, partitions, holders, mounts, open
writers or raw aliases. Unknown or partially observed evidence refuses. A
nonempty prior fixture, prior run directory/cgroup, stale/reused proof or
unknown mount/writer status does **not** permit reformatting. The zero-proof
token is an opaque synthetic pin binding, not a Linux descriptor. A future real
adapter must actually hold exclusive pinned block access and recheck all facts
under the lifetime fence immediately before the one-time format.

Admitted plans describe typed enum steps only: root-only runtime reservation,
private mount/net namespace, private execute-only traversal, fixed nondelegated
cgroup; both independently pinned/rechecked zero devices before any initial
ext4; exact per-volume UUID and marker bound to nonce, fixed configuration,
synthetic file and authentication/share digest receipts, exact readback;
remount and block read-only, private raw-node identity and final verification.
The plan never gives arbitrary command strings or arbitrary file names.
Private metadata /run/mounvix-r1-lab/<nonce>/private is root:root 0700.
The required traversal parent/run path is root:20001 0710 (execute-only to
the group) **inside the private mount namespace only**, distinct from sensitive
metadata; no broad chmod. The child UID/GID20001 must independently prove it
can access exactly the needed read-only volume files/raw nodes but not list
private traversal directories or read sensitive metadata. Actual permission
and identity checks, namespace pinning, mountinfo, block read-only enforcement,
fence supervisor, cgroup nondelegation and child access remain unimplemented.
No live child is launched.

`RecordingMock` accepts exact typed synthetic receipts bound to the plan and
individual step digest and index, reruns admission against the current
observation, stops on any failed/changed/missing receipt and is single-use even
on refusal. It records only the attempted in-memory steps: **no rollback,
release, format, mount or real device action**. On uncertainty retain/quarantine,
never auto-retry or infer success. Fabricated `synthetic_receipts` is a test
helper only. A real executor (if separately reviewed) must persist one-time
allocation/fence receipts, independently verify all same-device and
postcondition proofs, fail on unexpected topology or writing, and never retry
format from mock or stale plan data. The fixed paths are synthetic guest paths,
not instructions to act on the development host, hypervisor or live router.

Run only inert tests:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_provision.py
```
