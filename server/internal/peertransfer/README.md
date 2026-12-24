# R7 direct receiver and manifest foundation (not routed)

No actual network listener/dial, discovery, network transfer, public relay,
external storage, user file access or production changes. Tests are synthetic
local fixture files. This is the receiving side after peer pairing. Caller must
bind an already verified direct LAN channel to the exact approved peerpair
sender/recipient listener/IP and pinned key and prevent redirects/rebinding.
Source supplies framed streams with the agreed order, bounded deadlines and
cancellation (including blocked Read), and verifies exact transcript end.
No automatic retransmit or resumable upload: R3 is separate.

Canonical manifest V1: SHA-256 over ASCII MOUNVIX-PEER-MANIFEST-V1 + NUL,
big-endian uint32 file count, then for each file sorted strictly by UTF-8 bytes:
big-endian uint16 filename byte count, filename bytes, big-endian uint64 size,
32 raw SHA-256 bytes. Metadata is exactly count/total bytes/manifest SHA-256.
Independent synthetic vector a.txt="abc", b.txt="" ->
fcfa9e3ac493a9e2b09fc829f837e6ae10437144b3195aa99ae5477404626e39.
Single safe filename leaves only, no folder paths, separators, hidden/control/
format names, common Windows device names, duplicates or simple case aliases.
Unicode normalization equivalence across remote OSes is not claimed. A later
folder-transfer feature needs separate bounded canonical directory model.
Hard bounds 10000 files and 16 TiB total/body; receiver defaults 128 files,
1 GiB total/per file, one active transfer (max four), minimum 64 MiB free
reserve. Immutable manifest input, bounded memory and per-file streaming.

Receive validates metadata and consumes one-use intended-recipient grant
itself. It does not accept a caller-constructed Permit. Pair manager now adds
a private process-local permit witness, CheckPermit streaming revalidation,
one-use PublishPermit and AbortPermit. Either exact participant may revoke an
active consumed permit until final publication starts; expiry is not extended.
Destination ACL grant lock must be distinct from peer trust registry lock;
order: destination grant -> peer trust registry -> pair state. Finalization
never removes an already published result. No publication after stale proof,
revoke, expiry, destination replacement or mismatch.

Destination policy MUST authenticate receiver's choice (not sender-controlled)
and return owned pinned os.Root(s) for current protected destination directory
and a private issuer-owned staging parent on the SAME local filesystem.
Staging must lie outside all user/guest writable directory chains; mode 0700,
ownership checks and same-device checks alone do not prove trust. No ambient
pathname reopening. WithWriteGrant revalidates the current mount and creator
ACL, holding the grant through the synchronous rename callback. No callbacks
after return/reentry. Source must bind actual connection to permit; these are
mandatory injected integration contracts, not actual authentication proof.

Each file is freshly created mode0600 in a unique mode0700 private staging
directory. Hash + exact length/EOF + fsync required; unexpected extra frame
refuses via Source.Finish. Stage directory and parent fsync precede publication.
One receiver-chosen safe batch directory (not individual loose files) is
installed by Linux renameat2 RENAME_NOREPLACE relative to pinned directory
fds only after every file verified; destination collision including race and
symlink refuses, no partial final namespace. Linux amd64/arm64 UAPI syscall
numbers (316/276) and RENAME_NOREPLACE flag1; actual ext4 fixture tested.
Unsupported OS/architecture/filesystem/kernel aborts before/at safe publication;
no weaker rename/check-then-overwrite fallback. Directory fsync after rename
must confirm both parent namespaces; a published-but-uncertain receipt is
never retried or rolled back/deleted. Final ownership/mode remains restrictive
service uid; authenticated recipient ownership/ACL policy is a future verified
integration step.

Space reservation is conservative across this receiver's concurrent batches
(all other active expected bytes counted, own remaining bytes counted).
External writers can race disk reserve, explicit rechecks and write errors
refuse before publication. Cleanup removes only own randomly named private
stage on failures. Cleanup failure surfaced generically; power/process loss
may leave private orphan staging (never final partial), which requires safe
explicit startup reconciliation later. No automatic broad scan, deletion or
restart-resume of permits. Process restart clears ephemeral pair capabilities.

Tests: independent canonical fixture vector, malformed metadata, safe names,
case aliases; real synthetic streamed files and atomic visibility; hash/EOF/
extra-frame mismatch; raced target sentinel, dangling symlink; forged permit
and one-use finalization; revoke/key/ACL/destination replacement during staging;
space/reserve, concurrency and private staging gate; ambiguous publication
receipt. Remaining actual protected-volume adapter and peer trust proof,
transport framing/timeouts/cancellation, crash-orphan lifecycle, ownership/
ACL restoration policy, real distinct phone/PC direct TLS test, actual
Keenetic architecture/kernel filesystem verification, no-WAN firewall and
signed rollout gates. No route or radio/network configuration here.
