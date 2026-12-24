# R2/R9 bounded read-only verification integration status

Test-only composition on the unified source proves the real pressure gate
and real OperatorScrubSession operate together: a 512-byte bounded tick,
unknown disk busy mid-tick, exclusive lease held through fixture checkpoint
sync/rename/parent sync, no further I/O during unknown pressure, reconstructed
gate and authenticated session/cursor from disk, hysteresis recovery, exact
remaining-byte resume, no early complete/verified result or concurrent heavy
slot. The temporary file opener and observation clock are fixture-only, not a
real mount/ACL/scheduler authority. No production registration, router traffic
or deployed performance is claimed.

## Blocking registration path

1. Actual JobManager normalizeJobRequest (plugins/jobs.go:185) explicitly
   rejects local.scrub; app/job_pressure.go supportedPressureKey also rejects
   it. Keep both disabled until a trusted dedicated built-in exists.
2. Current JobStore (plugins/jobs.go:158-159) marks running records interrupted
   on process restart, even in retain-pending mode; execute generally maps nil
   executor error to terminal success (lines 918-934). Implement a typed
   checkpointed-step outcome with distinct deferred/partial, interrupted,
   complete and disagreement/unknown states, not success on a partial tick.
3. Re-read independent durable run approval and exact current actor/config/
   manifest/cursor binding at admission and executor entry. The existing
   LocalScrubScope contract requires all five data/manifest/cursor/journal/
   outcome roots on the same verified volume/mount; do not infer this from the
   mutable job journal or path prefixes. Existing PinnedRoot.OpenFile supplies
   same-mount no-follow descriptor walking; enforce fixed read-only flags
   and hold actual mount/fence through the bounded step and checkpoint commit.
4. Production needs a bounded authenticated checkpoint transaction (CAS
   current cursor digest, private state/receipt, fsync, atomic publish and
   crash reconciliation with the JobStore outcome) and trusted immutable
   manifest generation; no generic plugin/rclone/package, network, or
   ambient journal writes. The existing OperatorScrubSession authenticates
   cursor/manifest but its caller must supply actual durable authority.
5. Wire real independently fresh host/capacity/exact mount disk-busy metrics;
   never use stale healthy samples or require network for purely local scrub.
   Keep the single heavy lease until the step and durable checkpoint drain.
   No active termination. Actual verified session recovery and restart
   reconciliation must pass hosted disposable-mount tests before opt-in.

No provider currently establishes the above production guarantees. Existing
ordinary App and job behavior remain unchanged.
