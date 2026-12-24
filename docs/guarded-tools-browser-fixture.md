# Opt-in isolated browser integration fixture

The normal Go test suite skips TestGuardedToolsBrowserFixture unless
MOUNVIX_BROWSER_FIXTURE=1 and two unique coordination paths
MOUNVIX_BROWSER_READY / MOUNVIX_BROWSER_RESULT are supplied. The test
creates a disposable unprivileged pinned storage fixture and binds
httptest.NewServer to IPv4 loopback only. No listener is exposed on LAN.
The regular App.ServeHTTP route/session/origin/CSRF path remains intact.
Only four exact read-only API routes get the test-only pinned opener;
the actual production startup/volume validation is unchanged. ZIP is
instrumented to fail and count any unexpected transfer requests.

The optional Node runner uses an already installed Chrome executable
and built-in DevTools Protocol WebSocket (Node 24; no browser downloads,
Playwright package install or normal browser profile). It requires the
same explicit environment opt-in, a unique coordination directory, and
an explicit Chrome executable path:

    node internal/app/assets/guarded-tools.browser.cjs COORD_DIR CHROME_EXE

The runner verifies loopback health before launching a unique disposable
headless user-data-dir. Extensions, background networking and sync are
disabled; a local deny-only proxy never forwards; DNS is blocked and
CDP aborts page requests outside the exact fixture origin. A normal
profile/session is never opened. If loopback forwarding is unavailable,
stop instead of exposing the test server on another interface. On exit,
close only the spawned browser and its process tree, remove its unique
profile, and close the local proxy. The Go fixture independently expires
after 80 seconds and verifies no rename mutation and no ZIP request.

The actual browser checks synthetic login, authorized root list, browser
CSRF rejection and real form POST headers, bounded ZIP request manifest
without download, dry-run rename, partial usage and metadata search
labels, and inert plain-text preview of a literal script tag. No real
user data or external network is involved. It is not a production mount,
real hardware load test, or release acceptance by itself.

Observed on .101: the WSL test server reached READY on IPv4 loopback, but Windows localhost forwarding could not reach its health endpoint. The runner correctly stopped before launching Chrome; the Go fixture exited failed on the stop marker. Actual browser assertions remain unexecuted. No LAN listener or startup weakening was attempted.

For an explicitly authorized WSL loopback transport alternative, append
--wsl-relay to the Node command. The disposable Windows TCP listener binds
only 127.0.0.1 on an ephemeral port, accepts at most eight active bridges,
and launches a bounded per-connection Python stdio bridge connecting only
to the validated Linux IPv4 loopback fixture port. No OS portproxy, firewall,
LAN exposure or permanent network settings are changed. Health and exact
4096-byte binary round-trip proof are mandatory before Chrome starts. The
runner waits for all bridge children to close and removes the browser
profile. The first relay attempt on .101 proved health and all byte values,
then stopped at the Chrome login-page deadline; no successful UI assertion
is inferred from relay success.

Final .101 result: the browser resolver explicitly excluded the exact IPv4
loopback address from its deny-all DNS rule (no other destination was
allowed). The isolated Chrome session then passed all browser assertions;
the Go race fixture passed in 9.063 s with two login requests, no mutation
and no ZIP transfer. The browser reported zero non-fixture page requests;
twelve background proxy requests were denied locally, never forwarded.
The unique Chrome profile/process, all relay child processes and both
runner processes were verified absent after completion. This proves the
synthetic browser workflow and binary loopback transport only, not a live
guarded mount, hardware performance, or ZIP download verification.
