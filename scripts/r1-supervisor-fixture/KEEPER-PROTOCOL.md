# Independent keeper protocol candidate (not admitted)

The host and guest are different authorities and have different monotonic
clock epochs. This module is an inert structural review of candidate
receipts; even a matching review has admissible=False. It cannot create
BaselineKeeperWindow or HoldWitness and cannot authorize launch, formatting,
release, or cleanup.

## Required independent sources (not implemented)

* Persistent host one-shot reservation, keyed to exact owned VM/config,
  distinct prior/current dedicated boot and fixed NoCloud phase, exact
  synthetic storage allocation/serial/size, excluded boot/seed, QEMU
  PID/starttime/host boot, reservation ID and durable journal digest.
  Independent host proof must establish allocation ownership and no other
  host writers, NIC/passthrough, migration/snapshot/hotplug. Guest block RO
  alone does not establish host backing-store exclusion.
* Native independent host hard-stop watchdog, with exact same immutable
  reservation/config/VMID/QEMU identity and fixed nonextendable deadline.
  Actual stop action must quarantine retained VM; never destroy/release.
  The candidate envelope digest is not a signature. A separately reviewed
  authenticated challenge-response transport and independent trust anchor
  are required; no NIC or external service added here. Root-owned guest
  metadata supplied by the launcher alone cannot establish host authority.
* Independent guest keeper with exact PID/starttime and outer mount/net,
  initial user namespace/ID-map and same PID namespace. It holds the seven
  exact RO protected FD identities (roots, markers, raw nodes, executable)
  with its own distinct FD integers, no unknown descriptors, no writer,
  delegation or migration ability. Local sources must independently establish
  its continuous retained same-generation claim and exact live volumes.
  Existing ProtectedPin mode/flags validators are reused, not replaced.
  A candidate immutable ID or repeated sample is not physical exclusion.

## Deliberate incompatibility, no silent fallback

Current BaselineTopology requires only the supervisor in the private
namespace and no foreign FD holders; later census/fence similarly excludes
unknown owners. An outer keeper holding private mount/device references
still appears as another process's protected FD holder. Do not ignore it.
Before any actual keeper is allowed, an independently reviewed explicit
trusted-keeper inclusion policy must bind the exact separate PID/starttick,
namespace/maps, approved RO FD identities/modes, exact known topology and
absence of other holders/tasks; propagate consistently through baseline,
blocked, running, draining and final census/fence. If kernel inventory is
unavailable, churns, or cannot complete within bounds, retain/HOLD. Existing
strict default is unchanged. No source path converts this candidate into
the existing BaselineKeeperWindow or HoldWitness.

Challenge, sequence and sample freshness are checked separately in the host
and guest clock domains, with host deadline fixed in the admitted candidate.
The local estimated review window conservatively uses remaining host time
minus guest round-trip/processing time, not subtraction between epochs. A
live implementation additionally needs authenticated challenge binding,
bounded clock-rate/drift and native hard deadline evidence; the estimate is
not an enforcing clock. The 480s structural host cap is not a new permitted
wire/run/drain or digest deadline: existing tighter phase limits hold.
Historical generation can only match the exact original checked
BaselineProof, timestamps, hold, volume identities and content receipts, including the original exact
baseline keeper authority ID and nonextendable guest-domain baseline window;
it cannot refresh digest time or make a current external witness.

Any inconsistent, expired, repeated, incomplete or changed candidate leaves
sticky quarantine. No resume, release or authority on uncertainty. Actual
independent host reservation/watchdog, authenticated transport, guest keeper,
keeper-aware census policy and real proof producer are absent: HOLD.
