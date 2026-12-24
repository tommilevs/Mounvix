# One-shot provision permit gate (source-only)

`one_shot_gate.py` gates the exact reviewed provision plan 19dc. It has no
mutation dispatcher, subprocess, mkfs, mount, raw-device read/write, VM or
namespace operation. StepPermit is typed sequencing evidence, NOT authority
or permission to format. There is no actual independent evidence producer;
HOLD until root reviews and supplies one in the exact owned disposable guest.

Before any permit it requires fresh exact HostAdmission (DMI/boot/NoCloud,
exact dedicated-r1 bootstrap complete after a distinct actual new boot,
independently verified prior_boot_id and boot_transition_verified,
exact owned VM configuration digest, no NIC or
passthrough, only the two exact NEW 1GiB synthetic disks, boot+seed excluded,
artifact SHA/size, retained pin generation, independent host one-shot
reservation/watchdog/deadline and task/namespace/migration/device policy).
Existing plan admission includes complete both-disk blank proof. Journal
location is fixed on the verified guest **boot** filesystem:
`/var/lib/mounvix-r1-lab/provision-attempt-v1`; its parent must already be
independently verified root:root0700, exact inode/device, no symlink or
writable ancestor. No directory is created by the gate. A fixed local root
QEMU/DMI/current boot/instance/loopback-only gate precedes journal opening.
Exact instance is mounvix-r1-plan-<nonce>-dedicated-r1, never the older
first-bootstrap IID. Prior actual boot identity must be independently
verified by the host and distinct from current; a JSON field alone is not
evidence of a real transition.

RootJournal exclusively creates a new 0600 append-only file with O_EXCL,
O_NOFOLLOW, fsync(file) then fsync(directory), and never opens an existing
journal for continuation. It revalidates the named directory and file inode
before every append. An existing, empty or torn journal is terminal. Each
fixed step has durable INTENT before a permit, and exact independent
postcondition after the actual issued timestamp before VERIFIED. Unknown,
duplicate, stale, changed identity or durability errors => sticky quarantine;
attempt HOLD record if possible and close descriptors, never unlink/retry.
Even the 32-step completion is advisory only. No release or deletion.
A crash before the initial directory fsync cannot release a permit; an
independent persistent host one-shot reservation remains mandatory across
reboot, guest snapshot rollback/clone or lost guest storage. Local journal
alone cannot prove protection against external state rollback.

Both pins stay bound to exact serial/dev/size and complete independent
alias/mount/writer policy. Both distinct full 1GiB zero rechecks must complete
after their durable intents, before either format; original timestamps stay
unchanged and later freshness is only current retained hold proof. Stages
require exact fixed private raw nodes root:root0600 and later root:20001
0440, exact private mount source, UUID, distinct node/mount identities, fixed
empty lost+found and exact file digests/modes/owner/nlink, independent
readback, mount+superblock RO, block RO, then raw ACL. Exact executable
presentation is independent private exec-enabled RO mount+superblock,
no writers/caps, exact pinned artifact, and child read-only access plus
denied metadata/traversal/raw writes with no probe tasks. The gate does not
perform these operations or infer proof from mode bits, path names or a
successful command. A future real adapter must independently verify every
typed witness and execute only a fixed one-time operation under its permit.

Tests use fake immutable snapshots and mocked journal OS calls, never real
guest/root/device paths or privileged operations. No actual first boot,
formatter, mount, block RO, device isolation or independent authority is
claimed.
