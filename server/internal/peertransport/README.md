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
