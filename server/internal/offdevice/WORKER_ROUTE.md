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