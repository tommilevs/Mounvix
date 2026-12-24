# R1 disposable guest provisioning contract  PLAN ONLY

Pure Python standard library. No kernel/device/file/network/process operations,
no subprocess, no privileged executor, no shell command construction. All input
is **synthetic caller-supplied evidence**; it cannot establish real hypervisor,
guest, device, namespace, or lifetime authority. Never invoke privileged
operations from this fixture. Do not treat mock receipts as observations.

The immutable expected identity binds the reviewed canonical nonzero 32-hex
nonce, DMI UUID, boot ID, derived NoCloud instance, root whole disk and root
device, exact nonce-bound QEMU boot/state/content serials, exact 8 GiB boot and
partition-free 1 GiB synthetic state/content device numbers/sizes,
optional exact read-only uppercase CIDATA seed (at most 128 MiB), and private synthetic users/shares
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
ext4; create exact minimal root-only private raw nodes (root:root0600)
before formatting/mounting, use **those exact paths as mountinfo sources**
and independently verify them (never mount via an ambient /dev/sdX and
later hide it). Exact per-volume UUID and marker bound to nonce, fixed
configuration, synthetic file and authentication/share digest receipts,
exact readback. A standard ext4 lost+found is retained only if independently
proven exact empty root:root0700, included in canonical full tree receipts;
unexpected content or absence is uncertainty, no recursive removal.
Remount and block read-only, independently verify mount+superblock+block RO
and exact source/identity before final raw ACL root:20001 mode0440; final
verification after that ACL. No aliases or real nodes exposed.
The plan never gives arbitrary command strings or arbitrary file names.
Private metadata /run/mounvix-r1-lab/<nonce>/meta is root:root 0700.
The required traversal parent/run path is root:20001 0710 (execute-only to
the group) **inside the private mount namespace only**, distinct from sensitive
metadata; no broad chmod. State directory UID/GID20001 mode0700, state config.json/users.json/shares.json
UID/GID20001 mode0600 with one link (exact Go StateNamespace stateOwner
requirement, not 0400). Content directory mode0500, content file0400, marker
0400 child-readable regular same mount/inode/content (separate VerifyMarker).
Mount and block RO remain mandatory: state file mode0600 must not permit
actual writes. Before any launch, also require independently verified
private read-only EXEC-enabled mount of exact source-attested executable
at <nonce>/mounvix-dedicated, no writers, no file capability xattr, and
pinned digest/identity (same inode alone is not immutable). The child UID/GID20001 must independently prove it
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


## Read-only guest inventory receipt  separate pre-admission evidence

`inventory.py` adds a bounded metadata probe, not a formatter or executor.
`probe_inventory(manifest, fake_reader)` marks the receipt provenance as
`supplied_metadata_not_live`; only the separate `probe_live(manifest)`
entrypoint labels its fixed Linux metadata capture. There is no CLI or
automatic call. The actual live entrypoint must be called only after separately
authorized/verified disposable VM boot, with a host-owned deadline and isolated
serial collector. Do **not** call it on the development host, hypervisor or
router. Tests use an in-memory fake only.

The immutable expected manifest binds nonzero nonce, exact QEMU DMI UUID,
derived cloud instance-id, nonce-bound boot/state/content serials, exact 8 GiB
boot and 1 GiB fixture sizes, optionally exact uppercase CIDATA read-only
optical media <=128 MiB. Guest boot ID and major:minor are observed on first
boot; if independently reviewed in the manifest, they must match exactly.
Guest identity (QEMU vendor, DMI, boot ID, exact cloud instance) and guest
loopback-only interface metadata are checked before any block inventory.
The Linux adapter only reads bounded fixed sysfs/proc/cloud metadata and
readlinks known device-label metadata, never opens a /dev block node or
reads filesystem signatures or block contents. It parses complete bounded
whole-disk/partition parent, serial, size, read-only, holder, and mountinfo
metadata, rejects unknown/extra/duplicate devices, verifies the root ext4
mount is on the reviewed boot disk, requires fixture disks unpartitioned,
unmounted, writable and without holders, and optionally verifies CIDATA
read-only label link and RO mount state. A second bounded read checks that
observable identity, topology, and mountinfo have not changed. Any
incomplete/ambiguous observation is refusal, not a partial success.

The bounded canonical `MOUNVIX_R1_GUEST_INVENTORY_V1` line carries a manifest
and receipt SHA-256, explicitly unkeyed integrity only. Its status is
`INVENTORY_ONLY`, authority unavailable. The guest loopback view is not a
hypervisor no-NIC proof; raw aliases and open writers remain unproven; full
zero scanning and exclusive block pins are not performed. It cannot be
promoted to the full `Observation`/provisioning plan without separate
independent evidence. No actor, capability, mount, raw-node permission,
format, lease or process operation occurs. The real exclusive pinned device
adapter and lifetime authority remain missing. Preserve uncertainty and
never use this inventory to automatically reformat a previously used disk.

Run only fake/synthetic tests:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_provision.py test_inventory.py
```
