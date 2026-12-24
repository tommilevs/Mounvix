# R7 local peer pairing foundation (no network listener)

This package implements only a bounded in-memory capability lifecycle. No LAN
discovery, socket, public relay, external service, route, transfer, storage
write or production configuration is created. Process restart clears all
capabilities. Expired state is reclaimed opportunistically; no background
scanner. Approved task requires a later distinct phone/PC or phone/phone test
with direct payload, no Mounvix disk duplication or WAN exposure.

## Trust and human interaction

The required Policy must derive Peer bindings from a verified local session
(authenticated device identity, pinned SHA-256 public-key fingerprint and exact
listener IP:port), and prove that the registered endpoint is controlled by that
same peer. WithTrustedBindings must hold the trust registry lock through the
one synchronous state transition and refuse stale/revoked/changed bindings.
It MUST NOT dial or trust IP, port, fingerprint, actor ID, forwarded addresses or
hostnames supplied by an unauthenticated requester. The caller must enforce
authentication, trusted LAN interface, firewall, request timeouts and pre-auth
rate limits. This package cannot prove a physical tap: the future UI must call
Accept and Confirm with approved=true only following an explicit human choice.
Never auto accept because QR scan/discovery succeeded.

1. Sender creates an offer with exact bounded file count, total bytes and
   SHA-256 digest of the canonical agreed manifest (paths/sizes/content hashes).
   The 256-bit bearer is returned once and only its digest is held in memory.
   QR should carry the invitation token plus exact Details (sender binding,
   manifest summary, expiry), not put bearer in URL path/query/referrers.
2. Receiver verifies sender peer/key/endpoint and exact metadata/expiry from
   the trusted preview, then explicitly accepts. Token is consumed on first
   valid acceptance, including under race. This does not grant transfer.
   Both peers compare the same random eight-hex code.
3. Only original verified sender can see pending recipient details, and must
   explicitly confirm exact receiver endpoint/key and code. Confirmation
   returns a new independent 256-bit one-use grant token to sender only.
4. Send that grant only over the already authenticated direct LAN channel to
   the intended recipient. Only exact recipient can consume it while
   revalidating sender and agreed metadata. The permit is a local admission
   result, not a persisted credential or socket. The real transfer engine must
   bind the actual peer connection to the exact approved endpoint and key,
   validate the canonical signed/hashed manifest, content integrity, path
   safety, no overwrite, limits, and continue checking permission/cancellation
   and LAN state during payload. No DNS/redirect/rebinding/public fallback.
   No automatic retry of consumed/ambiguous capabilities.

Either exact participant may revoke before atomic publication, including an
active consumed permit. CheckPermit revalidates the private process-local
witness at streaming checkpoints; PublishPermit holds trusted bindings through
one terminal, synchronous publication callback; AbortPermit finalizes failures.
No automatic reissue, rollback or deletion is authorized. The direct transport
must still enforce cancellation and trusted connection binding. No raw bearer,
actor/session handle or filename is retained in records, and no logs/URL
generation in this package. The comparison code is a human cross-check, not an
authentication substitute for trusted device key proof.

## Conservative resource and network boundaries

Explicit canonical RFC1918 IPv4 and/or ULA IPv6 prefixes are mandatory (max
16); sender/receiver must be on the same approved prefix. Reject same device,
key or IP, loopback, public, link-local, CGNAT, IPv4 mapped aliases, zone IDs
and unapproved endpoints. Default listener port range 49152..65535, configurable
only with unprivileged ports >=1024. This is a conservative local policy,
not proof that an arbitrary private route is a physical LAN; actual interface
and no-WAN exposure remain integration gates. No hostname resolution exists.

TTL explicit <=10 minutes (monotonic deadline in production), never extended by
accept/confirm. Metadata 1..10000 files, 0..16 TiB total, nonzero 32-byte
manifest SHA-256. Defaults max 128 total records including tombstones until TTL
(max 512), four active pairs/device fingerprint; no durable grants. Bounded
fixed-window admission per verified IP and per fingerprint (30/min each,
configurable, <=2048 entries/table; full table fails closed, no fresh-key
eviction). Invalid authentication is filtered by the outer policy. Previous
token replay, mismatched preview, peer/key changes, expiry/revocation and
concurrent acceptance/consumption fail closed. No auto accept.

Tests use synthetic local addresses, deterministic clock and fixture-only RNG;
New always uses crypto/rand in production. Actual endpoint proof, Android
consent and local UI/QR, direct TLS handshake transport, per-file metadata
validation, transfer cancellation, real devices and signed release QA remain.
