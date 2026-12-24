# Prelaunch baseline receipt (source-only contract)

This is the pre-child complement to CONTENT_RECEIPT.md. It does not import or
construct Capture, a leader PID, endpoint, lease, or fabricated prior content
receipt. See PRELAUNCH_LINUX_READONLY.md for the guest-only source reader; it has never been run. Do **not** substitute the
final-phase LinuxReceiptReader using a fake Capture. No actual guest,
kernel, block device, privileged operation or VM action occurred in tests.

Before admission use build_baseline_spec with exact reviewed launcher plan raw
bytes/expected SHA, actual inert provision.Plan/independently expected digest,
exact observed root Owner, ordered VolumeView, ExecutableProof and independently
approved protected supervisor pins. The bridge imports the actual reviewed
guest_launch and provision modules explicitly; both must be on PYTHONPATH.
It checks exact nonce/DMI/new boot/prior boot/instance (only dedicated-r1 iid), both 1GiB volume device/path/UUID/marker,
nonce-derived approved UUID/marker, expected config bytes and supplied immutable
users/shares digests, exact final layout and required plan postcondition steps.
A plan is inert, not proof that provisioning actually happened.

ProvisionFinal must be independently supplied real final postconditions:
exact same private block+mount RO VolumeViews, raw metadata root:20001 mode0440,
verified exact root/marker identities, final canonical file/tree readback,
empty standard lost+found and no xattrs/file caps, retained private RO executable
identity. It does not infer a real readback from plan hashes. The reader and
independent policy must verify actual postconditions and current guest identity.
The typed contract only validates supplied evidence. No mock may be passed
as actual authority.

BaselineHold is the external retained generation (hold_id, exact spec, original
held-since timestamp). BaselineWitness has no defaults: host admission/no-NIC,
nondelegation, migration block, device ACL, approved raw read, all namespace,
task/thread, raw-alias, protected FD and endpoint completeness, continuous
exclusive RO/no writers, keeper/watchdog current, provision-final proof and
executable no writers and actual dedicated boot transition must independently be verified.
Previously used bootstrap iid and the prior boot UUID are not acceptable. Validity at most 250ms.
BaselineAdmission also requires the exact typed local PrelaunchCensusReceipt
(see PRELAUNCH_CENSUS.md), same hold/keeper/sequence, no boolean-only fallback.
BaselineTopology includes exact current sole private namespace member (root
supervisor), empty child/cgroup/listeners/lease/foreign protected FD owners,
and exact pre-approved RO/CLOEXEC protected pin tuple (empty only if independently
proven exact). Unknown, changed, incomplete or stale evidence is refusal.

collect_baseline_receipts(spec,final,reader,fresh_admission,clock=...)
uses the same bounded raw SHA256 and canonical tree algorithm as final phase:
2 exact 1GiB streams, 1MiB chunks, exact EOF, full fixed file SHA/mode/UID/GID/
size/mtime/nlink tree. It requires a supplied reader that independently gates
raw O_PATH/O_RDONLY after exact current guest policy; the source-only adapter exists (never run). A synthetic reader is tested only with memory. Four consecutive
fresh topology/witness samples before/after each volume, original checked times,
same retained generation and exact complete tree compared to independently
verified ProvisionFinal; slow phase ≤180s, no partial result or automatic retry.
A synchronous blocked read needs a real external watchdog, not the Python
clock. Snapshot samples do not establish continuous writer exclusion.

BaselineProof retains original start/end, hold generation and exact per-volume
before/after samples and receipt. to_held_baseline validates both actual source
plans again and returns the genuine guest_capture.HeldBaseline with original
timestamps and digests, not a new Preflight or freshness claim. CaptureAdapter
must still obtain a separate fresh policy/watchdog/preflight before fork.
The later HeldGeneration uses original baseline start/completion; keeper's
proof must cover continuously from before that start. Original earlier
hold start remains in BaselineProof; do not relabel any timestamp.

Source-only tests: test_baseline_receipt (fake memory 2GiB logical SHA streams,
negative pre-open gates) and test_baseline_plan_bridge (actual reviewed fixture
modules, fake provision/launch plans and synthetic typed handoff; requires
explicit supervisor-fixture and guest-provision-fixture paths). No actual prelaunch reader invocation, provision executor, keeper, watchdog,
policy/task/FD/alias evidence producer, or continuous physical fence is proven.
Never release or unmount based on this evidence; retain/quarantine the VM.
