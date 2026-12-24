# Guarded streaming ZIP (opt-in)

The route POST /api/v1/archive/zip is disabled unless config.json contains
"guarded_zip_enabled": true. It uses the existing HTTP listener, application
session and browser CSRF policy, and a currently authorized guarded root.
There is no ambient-path or public-share fallback. Request Content-Type must
be application/json with exactly root and paths, for example:

    {"root":"share","paths":["docs/readme.txt","file.bin"]}

Select regular files explicitly (no whole-root or directory recursion).
At most 32 files, depth 12, 512 bytes per relative name, 32 KiB request,
256 KiB logical archive-name metadata budget, 1 GiB payload. One archive
at a time; request budget 3 minutes, request-body read deadline 10 seconds,
per-write idle deadline 15 seconds (capped by request deadline). A response
writer without enforceable deadlines fails closed. Direct writing supplies
backpressure; there is no detached producer, temporary archive or compression.
A blocked local storage syscall can still stall the one admitted operation;
no new operation is launched behind it.

The archive is ZIP STORE. Permissions and marker/root identity are checked
before traversing each path, during data copy at bounded intervals, and at
finalization. File metadata includes inode, mode, size, mtime and ctime.
The configured mount is freshly verified against the pinned mount instance
and selected path metadata before writing the central directory and again
after final output. No filesystem snapshot is claimed. If any check or
transfer fails after writing begins, HTTP transport is aborted without an
error document or success trailer. A removal after the final check cannot
be excluded; already transmitted bytes cannot be recalled.

Clients must require clean HTTP EOF and the completion trailer
X-Mounvix-Archive-Status: complete, as well as a readable ZIP directory and
entry CRC validation. A valid-looking archive with missing trailer or
aborted transport is NOT certified complete (including a failure after
central-directory output). Do not enable this route via a proxy/client that
drops completion trailers. Browser download UI and production deployment
remain separate; no unauthenticated route or production config is enabled.
