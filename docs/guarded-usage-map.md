# Bounded guarded disk usage map (opt-in)

The default-disabled guarded_usage_map_enabled option exposes POST
/api/v1/usage/map with JSON {"root":"share","subtree":"photos/2026"}.
A current authenticated read grant is required. Only a selected canonical
subdirectory on a verified guarded root is allowed; "." or the full root is
never accepted. There is no background indexer, persistent cache, recursive
root discovery, payload read, compression or write.

The scan is bounded to 512 enumerated entries, directory recursion depth 8
(relative to the selected directory), one active scan per process, a 4-second
cooperative scan deadline and a 10-second cooperative request deadline.
It reads one directory entry at a time; the OS may buffer a directory block.
A maximum of 24 immediate-child groups are named (single safe leaf names
only); further groups are aggregated into an unnamed other bucket. No raw
paths, device identity, private service names, or underlying errors are
returned. Reserved marker/staging/trash entries are outside the measured
namespace. Links, special files, inaccessible or changed metadata are not
followed, and uncertain inventory is explicitly partial or unavailable.

Counters are **observed logical namespace bytes per regular-file path**.
Hardlinks are counted once for each name, sparse files by apparent size;
these figures are not physical allocation, deduplicated device usage, or
an atomic filesystem snapshot. Directories have counts but no byte sum.
Complete means the bounded traversal observed all eligible entries, not
that an exact snapshot was taken. Partial results contain observed
lower-coverage counts and fixed reason codes, never guessed values; unknown
mount/ACL or changed directory identity invalidates the response entirely.
All group counts sum to the observed total. Group ordering is deterministic
for the observed groups; which groups are individually named depends on
filesystem traversal order. No directory metadata size is counted.

One pinned descriptor per recursion level; source directories are opened
read-only and no-follow with exact proof metadata, children are statted by
directory descriptor, and current session/ACL, marker, configured root and
fresh mount instance are rechecked before publication. A future executor
must not treat this view as write authorization or reservation. Context
timeouts cannot interrupt a local kernel I/O stall; the sole admission gate
bounds concurrent impact. The injected optional typed resource admission
hook retains its lease through descriptor closes; no shared R2 policy is
wired or automatically enabled in this change.
