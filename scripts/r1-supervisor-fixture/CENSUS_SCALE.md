# Bounded fake census scale / feasibility note (2026-12-24)

This is a **negative feasibility observation**, not a live 2vCPU VM benchmark.
The fixture has 128 fake TGIDs, 256 TIDs, 1,993 FD rows in each of two
complete immutable censuses. All metadata is precomputed in Python memory;
there are no actual /proc, FD targets, network, guest, raw disk or privileged
operations. Timing is actual wall/per-process CPU on the development WSL
executor, not measured 2vCPU guest performance. It excludes real syscalls,
scheduler contention in guest, and the remaining physical authority checks.

Run test_task_census_scale.py for one full pure pass under deterministic
synthetic clock (measurement only), one separate unchanged real-clock
250ms gate, or the unit test for exact representative counts/analysis.
The real-clock gate uses the existing Budget; it asserts a failure was from
the budget check rather than relabeling arbitrary validation as expiry.
Use a bounded process timeout. No benchmark setting is used by actual
collector code.

Actual local single measurements, milliseconds:

| stage | before wall | before CPU | after wall | after CPU |
|---|---:|---:|---:|---:|
| complete two-pass fake census | 898.289 | 939.827 | 781.415 | 820.668 |
| independent local analyzer | 71.238 | 74.852 | 25.547 | 26.867 |
| real-clock gate | HOLD at 250.238 | 262.904 | HOLD at 250.418 | 262.530 |

Before exact 8ea42f3 source: first preliminary complete pure scan additionally
1076.513 wall /1122.282 CPU and analyzer66.406/69.748; real gate HOLD at250.676.
Optional profile yielded no result and the exact owned benchmark command was
stopped; no profile evidence is claimed. Subsequent bounded unprofiled before
and after runs exit0. Single runs vary; the apparent reductions are not a
guaranteed performance claim. The actual unchanged 250ms gate still refuses.

Optimization: within one complete validation, memoize only successful
parse_mountinfo of identical immutable raw bytes, with bounded local set and
aggregate bytes. Every actual raw mount table observation is still read,
stored and compared, all task/FD/identity/alias/mapping/completeness checks
remain; distinct bytes always parsed, malformed bytes never admitted, no
global/cross-observation cache or false freshness. Deterministic regression
RED parsed two exact repeated mount tables four times; GREEN parses each
once and still rejects different malformed bytes. All test-only fake checks
remain required. No runtime gate threshold, task/FD count or freshness
contract changed.

## Architecture option requiring separate independent proof (not implemented)

Current full live census still has a strict 250ms budget and fails closed.
Do not use the synthetic clock or leave out tasks, namespaces, mappings,
FDInfo/alias checks, or claim success simply because historical data exists.

If an independently enforced continuous exclusion authority can be proven,
consider a distinct bounded, predeclared slow full census phase under
retained exact RO volumes, same keeper/hold generation, immutable hard stop,
and independently complete task/FD/mount namespace visibility. Preserve
all original start/end times, task identities, maps/mount/FD/raw alias data
and the exact before/after complete census; no timestamp relabel or
partial/unknown scan acceptance.

To use that historical proof before raw read or GO, require a **separate
actual independent continuous no-new-members/no-new-protected-FD/no
migration/no new mount/user namespace/device alias/writer capability
witness**, covering from before the slow scan through both subsequent
fresh quick samples and the requested operation. A local PID list, cached
mountinfo, keeper ACK or Boolean does not enforce this. The policy must
actually prevent an unreviewed task or privileged actor obtaining a
protected FD or changing namespace/mount/device policy, not just observe
no change at two instants. Physical block+mount RO and external no-writer
enforcement remain necessary; unopened raw alias/endpoint visibility
outside observed metadata remains independent.

Only with that proof could two distinct subsequent quick <=250ms identity
and topology checks bind exact guest/boot, owner and keeper identity,
namespace maps, exact RO mount/block/raw alias pins, cgroup no new members,
endpoint/FD state allowed by the continuously enforced policy, and same
current keeper generation and deadline. Do not waive completeness: the
full historical census and its original times remain mandatory. A guest
keeper holding protected handles needs an explicit separately reviewed
exact trusted identity and exact pins in the policy; no blanket exception
for foreign FDs. Guard/worker must agree before any actual conversion.
This prelaunch proposal is not an allowance for arbitrary serving-time
FD changes. No such independent kernel/keeper authority or actual guest
feasibility has been established. Missing/expired/changed/contradictory
evidence remains HOLD, retain/quarantine the VM; no release or GO.
