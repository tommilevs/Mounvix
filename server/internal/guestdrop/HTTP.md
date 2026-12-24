# Guest File Drop HTTP/browser foundation (not routed)

NewHTTP requires both the tested Manager (which itself requires the creator ACL
and pinned mounted-volume Policy) and a mandatory CreatorAuth adapter. That
adapter must use the existing authenticated user/admin, disabled-user, origin,
session CSRF and write-ACL checks. No request field can set creator identity.
No production routes, host exposure, QR or panel wiring are added.

Exact POST-only paths (relative to a future verified application base path):

- /guestdrop/create: authenticated JSON root, directory, ttl_seconds,
  max_bytes, max_files, optional password. Returns once: id, token,
  expires_at. No list or bearer lookup.
- /guestdrop/revoke: authenticated JSON id. Caller identity from CreatorAuth,
  not JSON. Non-owner/unknown grants are refused identically.
- /guestdrop/upload: Basic Authorization username=opaque token,
  password=optional password, Content-Type application/octet-stream,
  X-Drop-Filename=canonical base64url UTF-8 single filename, exact
  Content-Length (zero allowed). A raw File body only; no multipart/chunked
  stream, path input, cookies, public read/list/download/overwrite.

A future creator-facing QR/link can construct a trusted HTTPS landing URL
with #<token> (fragment not sent in HTTP), never a query/path. The optional
browser.mjs helper is not served automatically. It immediately removes the
fragment/history entry, keeps the token in a closure only, sends the File to
a server-chosen relative same-origin upload endpoint with credentials omit,
referrerPolicy no-referrer, cache no-store, redirect error, no CORS, and generic
result state. It has no DOM, external dependencies or automatic retry.
Future UI must use a safe static CSP-protected page, password field (not URL),
explicit file selection and only generic result feedback. Never echo token,
password, private paths or filenames in HTTP error/audit/request logs.
The helper permits only one in-flight upload. Only the exact 201 receipt with
confirmed durability and 202 receipt with unconfirmed durability are accepted;
contradictory or unexpected status/receipt and transport loss are unknown.
For non-success responses, only explicit refusals (400/403/404/405/411/413) and
preadmission rate limit 429 preserve usability for a later explicit user
action. Unknown and published-unconfirmed results erase the in-memory bearer;
no application-level retry, and the landing asks the sender to contact the
owner. Browser transport may itself replay a POST when the connection is
lost before response headers arrive; a synthetic Chromium case observed two
HTTP requests for one fetch invocation. Do not equate one application call
with exactly one wire request. Atomic no-overwrite remains independently
necessary; the disabled landing must not issue another upload after outcome.
Browser history sync or captured screenshots cannot be retroactively erased;
do not expose the link outside the intended audience.

The adapter requires a real ResponseController read deadline (middleware must
forward Unwrap), context cancellation, exact bounded raw length, control JSON
<=8 KiB, default body cap 1 GiB, upload timeout 10 minutes (max 1 hour),
control timeout 10 seconds (max 1 minute). No unlimited upload; configure
according to actual hardware. The server still needs connection/header
timeouts and network exposure controls. An unsupported read deadline refuses
rather than runs an unbounded body handler. Context cancellation closes body.
The core reserves quota/disk space before streaming and publishes atomically.

Per-peer and per-token-digest fixed-window admission limits are bounded in
memory (defaults 24/IP and 12/link/minute, <=512 entries per table; configurable
with caps). All POST attempts consume IP budget, and structurally valid tokens
consume link budget. Invalid auth does not create plaintext rate keys; maps
deny new entries when full and prune expired entries. IP is only socket
RemoteAddr, never Forwarded or X-Forwarded-*. A reverse proxy's shared peer
can cause conservative rate limits; do NOT loosen this by trusting arbitrary
headers. Deploy only after an explicitly trusted proxy identity strategy and
tests or retain shared-peer limits. No CORS or GET/OPTIONS. Rate limits are
per-process, not a distributed limiter.

Generic 403 refusal intentionally hides password/expiry/revocation/ACL,
collision/quota/space details. Public input syntax/length errors are generic
400/411/413, bounded rate exhaustion 429; no existence metadata beyond an
upload's own success/refusal. A successful authenticated upload returns
uploaded=true, bytes, durability_confirmed=true (201). Core published but
durability/response uncertain returns 202, uploaded=true and
durability_confirmed=false; never refund or automatically retry. Network loss
or deadline may leave an unknown publication outcome; helper reports unknown,
not "safe to retry". Restricted names and no overwrite still apply.

Tests exercise real local Linux HTTP connections, raw slow-body deadline,
generic auth, creator-only revoke, forwarding spoof, bounded tables, method
refusal, quotas/length/body cap, publication ambiguity and tiny browser helper
against synthetic fixtures. Remaining: actual app auth/mount-policy adapter,
QR/view/panel, production-safe reverse proxy Authorization pass-through and
known lengths from a real browser, rate-limiting policy staging, actual
Keenetic hardware O_TMPFILE/fstatfs/latency/rollback, signed release gates.
