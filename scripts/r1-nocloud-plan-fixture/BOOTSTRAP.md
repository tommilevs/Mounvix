# R1 first boot proof  BOOTSTRAP ONLY

Separate from the older NoCloud plan receipt, guest inventory and full R1
runtime. This standard-library module produces deterministic in-memory bytes
for an explicitly reviewed nonce and DMI UUID. The canonical manifest binds
the expected 8 GiB boot and two 1 GiB synthetic disks with nonce-derived
mvr1b-/mvr1s-/mvr1c- serials, uppercase CIDATA label and derived NoCloud
instance-id. **Disk observations are not performed in this phase.** The
expectations are part of the digest, not tested disk facts.

`build_seed(Manifest(nonce, dmi_uuid))` builds exactly `meta-data`,
`user-data`, and `network-config` bytes in memory. Caller owns actual ISO
creation, reviewed exact disposable VM config, no-NIC proof and boot/stop.
Network configuration requests no interfaces; guest loopback-only observation
is not a hypervisor isolation proof. No install, package, network, disk write,
mount, namespace, ACL or privileged command execution is implemented by this
module. Existing plan-only NoCloud fixture remains unchanged.

The fixed cloud-init shell script invokes installed guest Python3 isolated
with `-I -B -S` and an inert heredoc containing the validated manifest. The
guest payload reads bounded fixed DMI vendor/UUID, boot ID, NoCloud instance,
loopback type/interface names, and basic memory/uptime/online CPU metadata.
Identity must match exactly before network/resource observations. Identity
mismatch emits no marker and exits 78. Guest interface or resource uncertainty
may emit a matched BOOTSTRAP_REFUSED/78 with fixed reason only after exact
identity; success is BOOTSTRAP_ONLY/0. Identity and successful loopback state
are rechecked before a marker. The sole write is a single bounded nonblocking
write to exact guest serial character device ttyS0 (major 4/minor 64), no
credentials, no file creation or block-device access. Partial write or
unavailable metadata refuses, never retries a marker.

`parse_receipt(completed_capture, manifest)` accepts one unique canonical
bounded receipt with expected nonce, DMI, instance, manifest digest, valid
observed boot ID, bounded resource fields, and matching unkeyed receipt digest.
It rejects malformed/duplicate/truncated/unknown/mismatched fields and
noncanonical encoding. LF and CRLF serial framing are accepted. A valid
BOOTSTRAP_REFUSED is explicitly not success. The parser cannot prove capture
completion, genuine guest origin, no-NIC hypervisor state, exclusive disk
authority, guest shutdown, cleanup, or release acceptance. Host collector
must independently bind the owned VM/config/socket, complete serial capture,
actual guest process/boot and graceful stop. A BOOTSTRAP_ONLY receipt makes
**no** claim about raw disk identity, blankness, aliases, writers, mounts,
fence, child runtime or production readiness.

Run tests only as inert local fixtures:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_bootstrap.py
```
Tests compile the embedded definitions under a non-main name, invoke the
pure collector only with in-memory fake metadata, parse synthetic receipts
and syntax-check the generated shell/Python script. They never call guest
main, LiveReader, real metadata or serial devices.
