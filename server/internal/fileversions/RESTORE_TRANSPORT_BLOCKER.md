# R8 restore transport: deliberately unregistered

The actual mounted dual-ext4 restore core has acceptance coverage. This
package-private HTTP fixture exercises the exact trusted Index and actual restore
executor, not an interchangeable backend. It is not a public App route and is
never instantiated by normal App.New. Request owner comes from injected current
session/origin/CSRF auth, not JSON; explicit confirmation, owner-scoped receipt,
version ID, original, target and opaque request key are required. The actual
executor rechecks its immutable object, exact current stable ConfirmGrant,
metadata policy, no-replace destination and durable receipt. Historical index
lookup is metadata-only: a successful retry cannot call PrepareRestore because
its target is now occupied, and an exclusive restore claim cannot coexist with
the snapshot provider's claim. No automatic restore, purge or overwrite.

Production composition is blocked, not enabled by these tests:

* The current volumewriter coordinator has single-volume DAV/resumable/guest/
  peer/trash/background feature claiming only. No actual dual-volume
  VersionRestore external fencing provider or one-use joint verified mount
  claim exists. A real authority must fence every conflicting writer on both
  UUID+live mount instances, reject alias/stale generations and keep the fence
  on uncertain drain. The synthetic authority is test-only.
* No App version HTTP route currently exists. A future isolated route must
  verify exact configured target and independent version storage UUIDs,
  state/config isolation, and reject normal startup DAV/background/legacy
  writers. Actual current native/browser cookie identity, origin, CSRF, exact
  original/read and target/write ACL plus explicit version/target confirmation
  are mandatory. The stable grant must hold config/account scope through
  intent/copy/rename/readback/receipt without recursive index/provider lock
  acquisition. Index receipt lookup must be under exact current owner/path
  scope, append-only/private isolation and revalidate the already-confirmed
  server metadata; the executor verifies the sealed source independently.
* An actual hosted mount fixture is not a production external fencing proof.
  Do not expose this handler or claim production readiness until these
  composition and lifecycle/current-grant tests exist.

The disabled transport admits at most one request before any lock/auth/body or
executor work. Only a request rejected at that pre-admission gate receives a
retry hint; generic unavailable, expired callback and unknown/uncertain state
never do. Authenticate/authorize/index callbacks must cooperate with the short
control context (no detached goroutines); late callback success is discarded.
Restore uses its own bounded work context through the stable current grant.
