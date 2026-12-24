# Deterministic inline ordinary seed generator (not actual seed)

ordinary_seed.py pins exact reviewed source commit and SHA/size for 14 modules.
Read those exact Git blobs, not a working tree with altered line endings.
Source manifest binds the ordered module list. Host generator accepts only exact
existing 20,563,309-byte ordinary amd64 artifact SHA from ordinary.py, compresses
deterministic gzip/base64, and caps the ENTIRE user-data to 32MiB. Returns only
three in-memory NoCloud files. It does not create an ISO, transfer or run anything.

Host runtime inputs are separate from Git: prior successful exact bootstrap
receipt, immutable lab nonce/DMI/new phase iid, prior boot ID, predeclared host
expectation digest excluding generated ISO hash, exact sector-padded optical
size. Host independently verifies final exact seed files/ISO hash and actual
QEMU config, no extra devices/NIC, bounded watchdog and complete serial capture.

Fixed guest Python script -I -B -S gates DMI/QEMU/new boot/phase iid/lo/root
before loading any module or decoding artifact; no custom optical mount or raw
device open. Cloud-init itself caches user-data on guest boot storage and the
shell may spool its heredoc before the Python gate; no explicit decoded module
or application artifact/tree write occurs before the custom gate. Loader verifies ordered manifest and all exact module sizes/hashes
and compiles before any initialization. Only fixed reviewed source definitions
are executed to construct modules; compressed artifact remains bytes, never
Python code/eval. Host exact ISO verification is still necessary; internal
hashes alone are not adversarial attestation.

Unit tests render only a tiny non-executable fixture via private seam, validate
determinism, source mutation refusal, Python syntax/gate order and public
artifact mismatch. Additional exact-runtime-input tiny test may compile shell
and Python syntax and initialize fixed reviewed module definitions with guest
entrypoint explicitly removed. No actual guest main, privilege, signal, network,
mount, fixture/raw access, real artifact generation or VM action in these tests.

Actual seed generation requires separate root review/authorization. Actual
guest execution requires subsequent exact host admission and numeric receipt;
no signed release or R1 protection claim from source-only success.

The final WORKLOAD_ONLY success write occurs only after successful candidate,
owned tree, native pin and RootPin descriptor closure; any close exception
suppresses marker. Full exact single tty write is final commit boundary, then
fixed guest process exits immediately with os._exit(0). No subsequent Python
finalizers or substantive cleanup.
