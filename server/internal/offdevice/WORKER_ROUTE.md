# Explicit isolated dedicated worker control route
No automatic route/listener/dial, no public proxy, no local fallback or execution.
One pre-enrolled direct LAN mutual TLS worker, exact pinned remote/local
identity and endpoint, typed capability/lease; no cookies, query tokens or
header-supplied identity. Worker request body remains bounded JSON; only opaque
immutable input/result IDs and independent digest/length/ACL verification,
never actual file bytes or paths. Mandatory trusted policy serializes current
ACL grant through one synchronous queue transition. Socket reads and buffered
small response writes occur outside the policy grant. Local owner operations
are authenticated typed calls only, not HTTP endpoints. Private state root
must be dedicated to this route; Linux nofollow exclusive process file lock
prevents two route owners. Do not separately open another raw Queue writer.
Caller retains state root while route drains; uncertain close is sticky.
Deployment requires proven direct-LAN enrollment, external immutable object
ACL provider, verified state isolation, logging redaction and bounded TLS
server header/write deadlines. Fixture only: real loopback TLS with
independent synthetic endpoint mapping; production socket auth rejects that
mapping. No OCR, face, AI or video computation, no real media transfer.
## Explicit object transfer gate (not enabled by default)

Optional WorkerRouteOptions.Objects enables only authenticated GET /input and
PUT /output. Headers X-Mounvix-Job, X-Mounvix-Lease, X-Mounvix-Capability bind
the current pinned worker and exact live job attempt. Do not log these headers;
never allow query tokens, proxy auth, forwarding identities, public listeners
or non-TLS traffic. No caller path/object ref/hash is accepted by payload
routes. Descriptor and immutable version originate from trusted local object
authority. Existing result control verifies independently committed result for
the same job attempt before a success receipt. Without Objects, payload routes
fail closed and existing control-only route remains available.

Each stream has one 64 KiB buffer, maximum 16 MiB per object, fixed 15-second
maximum deadline (existing route option), one active route request and existing
rate limit. Recheck current worker enrollment, ACL, lease digest, expiry and
attempt before every chunk and commit; no lease renewal. An explicit local
owner Cancel may enter while object transfer waits for data; other transitions
remain serialized. Socket IO occurs outside authorization locks. Revocation
cannot recall previously transmitted authenticated bytes; final digest detects
invalid/truncated streams, and receiver must never accept partial input or
retry uncertain publication automatically. Close denies new operations and
waits for the transfer/cancel to drain.

The ObjectAuthority remains an explicit trusted integration contract, not a
production implementation. It must provision per-attempt immutable
descriptor/handle, enforce current ACL, authoritative byte/count reserve,
private anchored staging, no-overwrite publication, independent digest/length
verification, cancellation/deadline, durable uncertainty reconciliation and
safe abort. No ambient path fallback. A result descriptor must remain private
until the corresponding accepted receipt; cleanup after an expired/cancelled
attempt belongs to the owner, never an arbitrary worker request. Tests use
only disposable byte fixtures and fixed temporary result/staging files, real
loopback mTLS with test-only endpoint mapping, and hard-link create-only
publication. No external transfer, actual processing or default registration.

## Explicit synthetic worker client fixture

NewWorkerClient is independently opt-in and requires SyntheticFixture, one
exact WorkerEnrollment and pinned peertransport.Pair, a trusted caller-owned
direct WorkerDial provider and WorkerFixtureAuthority. The provider receives
only the registered private LAN endpoint; the client establishes mutual TLS
itself and requires exact local source and remote destination IP:port before
sending anything. No default dial function, proxy, DNS, external endpoint,
redirect, persistent connection, retry transport, registration or listener.
The trusted provider and authority must be prompt and cancellation-aware.

Only an independently provisioned immutable disposable WorkerManifest is
accepted, with exact job ID/capability/input and output descriptors. The
client checks claim identity/ref and opaque lease, verifies current authority
on every operation, and rejects expired or malformed replies before further
action. It streams input with a 64 KiB buffer and exact digest, size and
content type; no input is stored or returned. The only possible output is
the bounded deterministic SHA-256 and length report, with the expected result
digest and length verified before PUT. Version is checked in the independent
local manifest authority; wire binding uses exact opaque ref/digest/length and
the server's per-attempt immutable-object authority. No OCR/AI/face/video
execution or router fallback.

An explicit heartbeat sequence retry is idempotent and never renews twice.
A lost claim response never triggers automatic reissue; expired unused leases
can be explicitly reclaimed with a new claim key after server backoff. Each
lease permits at most one PUT attempt, including a failed/uncertain socket
response. Never retry PUT after uncertainty; the owner must reconcile private
published output before provisioning a new attempt/client. Only a known
accepted PUT enables the exact same success receipt retry. No raw bearer
secret is returned, persisted or formatted; Close clears the active token.
All calls use bounded deadlines and cancellation, and network error detail
is deliberately suppressed. Tests exercise actual pinned mutual TLS loopback
with test-only socket mapping, disposable bytes, actual private no-overwrite
publication and dropped response after publication. Real worker enrollment,
object authority, direct transport admission and deployment remain separate
integration gates.

### Object cleanup and crash fence

Before any authenticated object authority admission, the route exclusively
creates a tiny nonsecret pending marker in its already-private anchored queue
root, syncs file and directory, and retains exact marker identity. A failed
or interrupted create/cleanup leaves the route quarantined; any existing
marker (including unexpected type or symlink) blocks route startup. Successful
source Close or result staging Abort, and exact marker removal plus directory
sync, are required before the last input bytes or output 201 can be returned.
A failed pre-commit operation with proven successful cleanup may continue.

If Commit was entered but did not complete successfully under the trusted
grant, publication is uncertain: do not Abort, retry, overwrite or delete
unknown private state. Preserve the stage and marker for explicit operator
reconciliation. If Commit succeeded but post-commit private cleanup failed,
preserve the committed object and any residual stage, return unavailable
rather than 201, and require reconciliation. A failed input Close also
quarantines the route. No raw job ID, token, object reference or endpoint is
written to the marker or exposed in errors.

Quarantine denies further worker and owner transitions, retains the dedicated
process flock after drain and returns sticky ErrObjectCleanupUncertain on
Close. A process exit releases the OS lock but never clears the durable
marker. No automatic marker removal, recovery, deletion or redrive is
implemented. The trusted object authority must guarantee failed Open/Begin
with a nil handle acquired no resource; otherwise return the handle. Real
durable reserve, stage and publication reconciliation are still integration
gates. Disposable loopback fixtures prove clean completion/reopen, Abort
failure before and after commit, a commit that actually publishes then returns
error, input Close failure, no duplicate cleanup, no destructive retry, and
restart refusal with untouched residual files. This adds bounded private
metadata sync per object for safety; actual router storage cost unmeasured.
