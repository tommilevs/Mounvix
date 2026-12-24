# Trailer-aware guarded ZIP client regression

TestGuardedZIPTrailerAwareClientE2E adds a bounded loopback consumer
contract check to the existing guarded ZIP tests. The production route
remains unchanged and default-disabled. The test-only admitted synthetic
pinned fixture uses full App.ServeHTTP, a browser-session token and public
base path. It does not open a real guarded mount or change production
startup admission.

The consumer stages a small archive in its local test temp directory,
limits received bytes, requires clean HTTP EOF and exactly one
X-Mounvix-Archive-Status: complete trailer, and reads all selected ZIP
STORE entries to EOF. It verifies entry names/count, apparent and
compressed sizes, CRC32 and SHA-256 against known fixture bytes. Only
then does it promote the local temporary archive. This is a test
consumer model, not a released native application/client or a safe
general-purpose production publish implementation.

Negative cases include missing browser CSRF, wrong Origin, oversized
request and too many selections, a valid-looking complete ZIP from a
trailer-unaware transport, a client-specific receive cap, and actual
mid-transfer client cancellation. The cancellation fixture flushes
the first ZIP bytes on the real HTTP connection, waits for the request
context to be cancelled, and then verifies the single admission slot
recovers for another good transfer. Failed local temporary files are
removed; no server-side temporary archive or production data write is
introduced.

Run selectively with:
    go test -race -v -count=1 ./internal/app -run '^TestGuardedZIPTrailerAwareClientE2E$'

No browser, external service, proxy, live router/mount, or hardware
performance claim is involved.
