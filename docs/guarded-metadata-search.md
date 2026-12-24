# Bounded guarded metadata search (opt-in)

The default-disabled guarded_metadata_search_enabled option exposes
POST /api/v1/search/metadata. Current authenticated read access to a verified
guarded root is required. Select a single canonical relative subdirectory
(no "." or whole-root search). Only its immediate entries are examined,
not descendants. There is no content indexing, cached results, persistent
database, background scan, or file-payload read.

Example JSON:
    {"root":"share","subdir":"documents","kind":"file","extension":"pdf",
     "min_bytes":1024,"modified_after":"2026-01-01T00:00:00Z"}

At least one filter is required. All supplied filters are combined (AND):
- kind: file or directory; omission accepts both.
- extension: case-insensitive final suffix, without dot, 1–16 ASCII
  letters/digits. A leading dot alone is not an extension; files only.
- name_contains: literal, case-insensitive name substring, max64 bytes,
  not a regex and not a path.
- min_bytes and max_bytes: inclusive nonnegative integer file sizes.
- modified_after (inclusive) and modified_before (exclusive): RFC3339
  timestamps, normalized to UTC. Directory size is not a file size and
  is reported as null. Date filters use mtime, not creation time.

The scanner visits at most 512 entries and emits at most 64 results. It
shares the single process-wide metadata scan slot with the usage map.
The cooperative metadata scan/proof budget is four seconds, reserving
one second for fresh proof of results; the overall request deadline is ten
seconds. A local kernel syscall can still stall, so the one-slot gate bounds
concurrent impact. No unbounded goroutine or detached scanner is started.
The optional typed R2 admission lease hook accepts the exact guarded target
and mount instance and is retained through descriptor close; it is not
automatically wired here.

Results contain only authorized safe immediate-child names, file/directory
kind, nullable file size, and UTC modified timestamp. An observed complete
empty result differs from a partial/unknown result. Entry/result/time limits,
unreadable metadata or unsupported entries produce explicit partial reasons;
service-private names are excluded from scope and aliases never revealed.
Results are sorted by name after the bounded scan, not a global index.
Complete indicates observed eligible traversal, not an atomic filesystem
snapshot or guarantee that all nonmatching entries remain unchanged.

Every emitted result must still match its original exact metadata including
ctime on a freshly verified pinned directory/mount; current ACL, configured
root, marker and state isolation are rechecked before publication. Source
replacement, expired proof deadline, selected-directory identity loss,
ACL revocation or unknown mount invalidate the response entirely. No
absolute path, raw underlying error, hidden service-private name, or
credentials is returned. The endpoint must not be used as authorization
for a future edit or mutation.
