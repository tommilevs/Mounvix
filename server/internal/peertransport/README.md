# Pinned direct TLS foundation
One explicitly pre-enrolled pair; same explicitly approved RFC1918/ULA subnet. TLS 1.3 only, ALPN http/1.1, exact self-signed certificate trust root plus SPKI and canonical peer ID / advertised IP:port SAN, mutual certificate verification, no resumption. Server validates local actual listener IP:port and remote actual source IP; a client's ephemeral source port is NOT its enrolled listener port. Independent enrollment must already prove advertised listener control. Client validates exact remote destination and local source IP after handshake before sending. Standard direct net/http TLS only; proxies and middleware altering socket identity prohibited. Local recipient consent and actor/destination selection callback mandatory each request. Callback must revalidate current registry; certificate/registration renewal and revocation lifecycle, secure credential storage, actual endpoint proof, production server/client setup, socket binding and no-WAN firewall remain separate integration gates. No listener/dial/route implementation here. Only test certificates and fixture-only unexported constructor run loopback. Never log cert private keys, auth/grant headers, or secrets.
### Optional local enrollment preview (no default route)

EnrollmentRegistry is an isolated in-memory trust configuration foundation.
Explicitly enabled only with trusted EnrollmentAuthority, one locally
provisioned self-signed certificate and RFC1918/ULA subnet allowlist. It
requires separate authenticated Issue and Accept consent for the exact
independently proven peer certificate/key possession and advertised endpoint.
The QR is a non-URL opaque versioned payload carrying only a 256-bit one-use
invitation token. DisplayPayload must be used only by the authenticated
local QR rendering UI; ordinary formatting/JSON excludes raw payload. Peer ID,
endpoint, fingerprint and expiry are separate preview details for comparison.
Scanning cannot register a previously unknown certificate or establish trust.

The registry stores only token digests, bounded accepted and pending records
(maximum 32 each), rate admissions and expiry (scan up to five minutes, trust
up to 30 days and never beyond either certificate). It rejects mismatched
certificate/identity/port/subnet, replay, collision, expired and revoked trust,
wrong credentials, duplicate callback and absent consent. Restart deliberately
clears all records. Revoke removes a matching accepted record or pending token.

WithPair constructs existing strict mutual TLS configuration only during
a synchronous current-trust callback. The caller must not retain the Pair
or configs beyond that scope, and every live peerpair/transport/receiver
operation must additionally recheck its authoritative bindings. An actual
enrollment authority proving endpoint/key possession, durable securely
provisioned trust if required, admin authorization, QR UI and explicit
transport enablement remain integration gates. This code generates no
certificate, performs no discovery/dial/listen, and enables no public or
private route. Disposable test keys are the only generated certs.

### Isolated local administration surface

App.NewPeerEnrollmentRoutes is intentionally not registered in App.New or
a default mux. The caller must explicitly enable both route and registry,
supply a trusted independent local CandidateSource and EnrollmentAuthority,
and arrange an authenticated direct HTTPS admin environment. The origin must
be a literal approved private LAN IP or loopback; actual local socket address
and port must equal that origin, with a remote socket in the same explicitly
approved CIDR (or same-family loopback). No public origin, DNS, forwarded
identity, proxy fallback, listener, dial or key generation is introduced.

Every action uses the existing browser session and live admin role. POST
create/confirm/revoke/list requires exact Origin and session-derived CSRF,
unique strict JSON fields and bounded body. The session/store ACL is held
through the local registry and authority operation, never through socket IO.
CandidateSource must authenticate the opaque local registry ID and independently
prove key and endpoint possession; callbacks may not reenter App locks.
An explicit local checkbox is not a substitute for authority consent.
EnrollmentViewAction authorizes redacted listing; RevokeID resolves only the
exact pinned record and does not consult the vanished remote candidate source.

The local HTML/JS uses no external QR renderer. It displays the opaque one-time
code only after explicit create, with an explicit copy button and no URL,
query, logging, browser storage or automatic transfer. Copy and visibility
changes clear the displayed code; status and list responses never include
raw token or certificate DER. Confirmation uses POST body only. Existing
CSP/no-cache/no-referrer protections apply. The actual browser panel link and
trusted independently proven candidate/consent implementation still require
integration; no production enablement, actual external enrollment or live
key generation is claimed.

### Optional witnessed durable peer trust

NewDurableEnrollmentRegistry is a separate, explicitly enabled wrapper over
the existing in-memory registry; the browser route remains unchanged and is
not wired to it. Caller provides a privately owned, pinned 0700 administrative
root, independently verified current EnrollmentAuthority and
DurableConsentAuthority, and an independent durable monotonic TrustWitness
bound to this registry/device. The witness cannot be rolled back together
with the local root and must implement exact compare-and-swap; local checksum
alone is not anti-rollback. No default witness, no local-only fallback.

The Linux implementation locks the directory itself without creating a lock
file. Only explicit accepted enrollment with an independently issued public
nonsecret consent receipt, or explicit authenticated revocation, writes a
bounded canonical state file (version, generation, public peer ID, exact
IP:port/SPKI fingerprint, local/remote certificate DER digest, expiration,
receipt ID/digest/acceptance time). Raw certificate DER, credentials, private
keys, invitation tokens and pending invitations are never persisted. Read,
startup, preview/Issue and Restore do not write state or advance the witness.
Expired durable entries are not silently pruned/replaced; explicit revoke is
required before re-enrollment.

Each update verifies the exact current witness and disk state, creates an
exclusive nofollow private pending file, syncs file and directory, advances
the independent witness atomically, then renames and syncs the directory.
Canonical byte comparison/checksum, nofollow/single-link/owner/mode checks,
bounded schema and exact witness reject malformed, tampered, missing,
rolled-back or uncertain state. An existing pending entry always blocks
startup; unknown state is never repaired, removed or replayed automatically.
Uncertain write/advance/rename quarantines the wrapper, clears active trust,
and keeps the process lock until explicit operator reconciliation.

All stored records start dormant after restart. Explicit Restore requires
exact independently supplied candidate certificate, fingerprint/endpoint,
current local+remote proof and matching historical receipt checked by the
durable authority, and rechecks witness and expiry. A receipt is evidence,
not authorization. WithPair independently checks current core authority and
witness on each scoped local use; no stored stale trust or retained Pair.
The two authorities must share authoritative current trust, not stale cache.
Revoke may authorize local administrator even after peer loss without
requiring remote DER. No listener, dial, browser registration, private-key
generation or auto-restore is introduced. Non-Linux implementation fails
closed. Tests use disposable state directories, ephemeral certificates and a
synthetic independent witness retained across reopen/rollback simulations;
production durable witness and actual endpoint/key-possession proof are
mandatory integration gates, not supplied by these fixtures.

### External-anchored file witness

FileTrustWitness implements the existing TrustWitness contract only when
explicitly enabled with two separately pinned private roots, distinct observed
kernel devices/inodes, different attested administrative/rollback domains,
current WitnessAuthority, and an independent durable monotonic WitnessAnchor.
ObserveWitnessBinding reports local kernel observations for external
provisioning; it does not prove physical device identity or independent
rollback protection. The authority must independently attest that. An
external anchor outside BOTH rollback domains is mandatory: two local
partitions or files on one host alone do not protect against joint rollback.
No external service, default provider, local-only fallback or networking is
implemented here.

Explicit genesis provisioning requires an independently issued verified zero
receipt and fresh provisioning authorization. Ordinary open never creates
state, resets a missing file or auto-recovers a pending update. The Linux
adapter locks the private witness directory itself, validates owner/mode and
nofollow single-link files, and binds exact registry and witness identities.
The durable registry checks RegistryBoundTrustWitness against its actual
pinned root, preventing accidental cross-root use.

Each exact generation+1 CAS writes and fsyncs a bounded planned pending record
before external anchor Advance. The returned receipt binds exact stamp,
binding digest and hash of the complete prior receipt, plus a nonsecret
proof digest and fresh ID. The adapter verifies the current external receipt,
writes only the exclusive owned pending handle, syncs, then atomically renames
and syncs the directory after the authority grant succeeds. Canonical schema,
checksum, exact root and receipt verification reject stale/corrupt/missing
state. Any pending/uncertain write, grant, anchor or publication is fail-closed;
no reset, deletion, automatic redrive or same-root substitution. Close holds
the witness lock on uncertainty. Non-Linux runtime is fail-closed.

Tests use disposable tmpfs and separate local filesystem roots and a synthetic
independent in-memory anchor held across restart simulations. They verify
exact root/domain rejection, fresh-only genesis, concurrent single-winner CAS,
restart without hidden state writes, corruption/pending/missing state, no
reset, uncertain external advance/grant, and joint rollback of both valid
local registry and witness files rejected against the unchanged external
anchor. This proves the adapter contract and local state mechanics, NOT a
production independent authority or physical host-wide rollback protection.
Real separately managed anchor, currently authorized storage-device/domain
proof, enrollment and deployment remain integration gates.
