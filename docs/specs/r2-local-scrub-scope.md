# R2 local workload scope boundary

**Status: source contract only, guarded mode remains disabled.** Reviewed PR39 base
`efe2152713df2243bb1be40beb1f3df83b558e9e` and the opt-in app adapter. No existing
durable JobManager executor can prove single-volume local-only I/O from its
current request contract.

| Existing path | Why it is not eligible |
| --- | --- |
| `plugins.JobManager` plugin | `plugin.runJob` invokes a native configured runtime with arbitrary plugin-controlled params; the safe admission record hides payload. No enforced mount or local-only networking scope. |
| rclone sync | A confirmed source beneath a configured root and known remote are not proof of the remote backend, mounts, logs, network, or single-volume I/O. |
| package install/update/remove | Native package tooling may inspect archives, install files and metadata across system/data volumes, resolve sources, and invoke external processes. |
| legacy `backup.Manager.Run` | Separate manager, not a durable JobManager kind. Supports local and WebDAV targets, walks ambient paths, writes backup job/report journals independently; local target type is not proof of no mount crossing. |
| existing bounded scrub / verified-copy orchestration | Promising pure-Go foundations, but callback-provided openers/parents/checkpoints require trusted path, manifest and volume enforcement; not currently registered as JobManager executors. |

## Smallest candidate

A future dedicated `local.scrub / local.scrub.step / step` executor uses the
existing read-only `backup.ScrubPlan.Step` with a conservative bounded
`backup.ScrubBudget`. No generic plugin, rclone, package, subprocess, URL, or
network capability. It does not repair or restore data. The reserved kind
is intentionally not accepted by current `normalizeJobRequest` or registered
in `NewJobManager`.

`plugins.ValidateLocalScrubScope` checks the **full trusted internal durable
queued record**, not the public safe record. It requires the exact canonical
typed payload (ignores only whitespace added by the journal's MarshalIndent),
recomputed existing job request digest, independently approved run/digest,
current server-config digest, authenticated immutable scrub plan and actual
current authenticated cursor digest. The same proof is available for a
re-read durable running record at future executor entry.

The current data, authenticated manifest, cursor/checkpoint, job journal
and outcome/receipt roots must all match the same verified volume identity,
exact current mount ID/device/filesystem/mountpoint and expected root IDs.
Each proof is fresh, pinned and enforces no mount crossing. The derived
observation time is the earliest of all five. Do not substitute path prefixes,
device names or filesystem-capacity rows for volume identity.

## Remaining integration gates

- Classifier input is a trusted internal authority attestation. Implement
  actual server-side ACL/config/run binding and durable independent approval;
  a checksum in the mutable job journal alone is not authentication.
- Implement dedicated read-only pinned-root opener with per-descendant
  same-mount checks (including same-device binds), no symlink/special-file or
  ambient path fallback. Hold the root/authorization binding through the
  bounded unit and checkpoint. Authenticate manifest and cursor from those roots.
- Register a dedicated built-in only after proving journal, outcome hooks,
  cursor and report writes stay on the same verified volume. Do not map the
  candidate to an existing generic native executor. Revalidate at entry.
- Wire verified cached mount/CPU/RAM/capacity/busy observations, explicit
  local scope with no WAN/VPN requirements, and retain-pending admission
  before Start. Unknown scope remains deferred; no active cancellation by
  pressure. Existing app constructor and routes remain unchanged.

Synthetic tests prove the classifier contract, durable JSON roundtrip,
tamper/mismatch rejection and bounded inputs. They do not prove an actual
root opener, trusted approval source, active local executor, or runtime
installation.
