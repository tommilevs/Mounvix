# Guest File Drop core (R4 foundation; not routed)

This is deliberately **not an HTTP endpoint** and does not change ordinary
shares or their permissions. A future creator-authenticated admin route must
authenticate the creator, implement owner/admin management and QR/link UX, and
map errors to generic guest upload refusal (in particular do not expose
ErrCollision as a filename-existence probe). Tokens are returned once; only
their SHA-256 digest is persisted, so reissue rather than list raw bearer
tokens. Passwords are optional bcrypt hashes. No read/list/download API is
provided to the guest. The selected filename is a single strict leaf; no
relative destination folder can be supplied by a guest.

Policy implementation is mandatory: OpenDrop returns an owned directory
os.Root pinned only after creator-write ACL and protected app-state/mount
checks; WithWriteGrant must recheck the same identity and current creator ACL,
holding the relevant policy lock through the synchronous publication callback.
A returned error is not proof of no write unless receipt.Published is false and the
error is not ErrCommitUncertain. Keep the state directory private and outside
all drop targets. An exclusive process lock and bounded versioned state prevent
double managers; a failed/ambiguous state save refuses further work until
recovery. Reservation of exact declared bytes and one file is persisted before
body IO, and refunded on definite failure. Crash/interruption without a refund
leaves the reservation conservatively charged. Explicit owner reconciliation
is a future feature; never infer a refund by scanning for a name.

Linux O_TMPFILE requires a supporting local filesystem (e.g. ext4), kernel,
procfs, and linkat support. Same-volume staged anonymous inode, file fsync,
atomic no-overwrite linkat relative to pinned directory fd and directory fsync
are used. No named/stale-file fallback, and non-Linux/unsupported filesystems
fail closed. Test fixtures cover Linux behavior but not a physical router.
The manager's free-space check reserves at least 64 MiB by default and counts
all active expected bytes conservatively, even across filesystems. It cannot
control concurrent external SMB/FTP writes, so ENOSPC or reserve loss causes
refusal and anonymous scratch is released. Limits: 256 live/retained links,
30-day TTL, 16 TiB per link/body, 10000 files per link, two concurrent requests
by default (max eight), bounded JSON <= 1 MiB. Expired inactive grants pruned
on creation; revocation blocks active publication, never removes files.

Remaining integration: real guarded-volume/ACL callback with race-safe shared
policy locks, creator-only create/revoke UI, HTTPS link, QR, explicit expiry,
rate limits and request deadlines, strict Content-Length (or bounded streaming),
safe response redaction, audit without bearer tokens/passwords/names,
privacy and error UX, reverse-proxy and mounted-volume staging tests on
Keenetic, and release gates. Do not expose a public route until verified.
