# Guarded read-only file tools panel

The existing Folders page links to /file-tools only for a browser session
with a current read grant to at least one configured guarded root and at
least one enabled feature (ZIP, rename preview, usage map, metadata search).
The page does not itself enumerate disks or files. It lists at most 64
authorized guarded root names, not mount paths; native sessions continue
using their existing APIs. Every actual request reauthorizes independently,
including the inert text preview. All paths are explicit canonical relative
paths selected by the user. No new mutation or feature enablement is
introduced.

The text preview prepares a same-origin URL to the bounded plain-text
preview route, never an iframe or active HTML/PDF/SVG view. The optional
ZIP selection form emits a bounded JSON request manifest only. Browser
Fetch/normal navigation cannot reliably verify the required clean EOF
and X-Mounvix-Archive-Status: complete trailer, so the panel deliberately
does not fetch, buffer a blob, initiate a download, or certify an archive.
Use a verified trailer-aware client for the existing streaming endpoint.

Enabled rename dry-run, usage map and metadata search forms send strict
JSON to their existing POST endpoints using the current session CSRF
header and same-origin credentials, no external libraries. There is only
one UI request in progress at any time, with an abort deadline. Results
display raw bounded JSON as text, preserving exact byte counters beyond
JavaScript's safe integer precision; partial/unknown results are explicitly
labeled, and observed completion is not an atomic filesystem snapshot.
For numeric search filters, this browser form rejects integers larger than
JavaScript's safe integer range; the native JSON API retains exact int64
support. No raw server error response is displayed. The page has a
same-origin-only CSP and no-referrer policy; it works with the configured
public base path. No form submits a rename execution or any write action.

Browserless regression checks: from server, run
go test -race ./internal/app -run '^Test(GuardedToolsUI|BrowserSessionCSRF|TextPreview|GuardedTextPreview)'
and node --test internal/app/assets/guarded-tools.test.cjs.
The script fixture mocks DOM and Fetch, with no external I/O or live browser.
