# Guarded batch rename preview (opt-in)

No rename execution endpoint is provided. Default configuration omits
guarded_rename_preview_enabled (false); use only on an explicitly verified
guarded root. POST /api/v1/rename/preview accepts JSON with root, paths,
operation, text, and replacement (replacement is required for replace).
Current authenticated read access to that root is required. Prefix and suffix
apply to the entire leaf name, including extensions; replace substitutes
all literal occurrences. At most 64 individually selected regular files or
directories are checked. Selecting a directory does not walk its tree.
Paths are canonical relative names, no parent traversal, overlaps, links or
reserved names. Exact and conservative case-insensitive collisions within
the selection are rejected; existing filesystem destinations are checked
through pinned metadata, not listed. Missing source or uncertain destination
proof yields an unavailable response. A no-op is explicit.

Successful JSON contains dry_run:true and items with source, destination,
directory and unchanged fields. This is a read-only observation, never a
reservation or a filesystem snapshot; changes after the final check can
invalidate it. No execution should assume a previous preview authorizes or
guarantees a rename. A future executor must independently reauthorize,
revalidate exact identities and enforce atomic no-overwrite semantics.
Preview requires fresh mount identity, unchanged source and parent metadata,
marker and ACL checked again before publication. Filesystem-specific
canonical equivalence beyond exact names and conservative Unicode case
folding is not assumed; any execution must use the actual filesystem's
no-replace primitive. Native local filesystem syscalls can stall despite
request context deadlines, so only one preview may be admitted at a time.
No file contents, data writes, background jobs, or recursive discovery.
Errors contain no raw paths or proposed names. The bounded successful
response only echoes authorized selected relative paths and proposals.
