# R1 NoCloud plan and serial receipt fixture (inert, synthetic only)

This is pure Python standard-library QA preparation, independent of the
production server and the separate R1 wire fixture. It does not create an ISO,
execute a guest script, download an image, contact a device, mount anything,
configure a hypervisor, or implement a trusted external supervisor. It accepts
only three fixed synthetic case IDs, a nonzero canonical 32-hex run nonce, and
a nonzero canonical 64-hex manifest digest. No external paths, URLs,
credentials, shell arguments or arbitrary commands are accepted.

`build_seed(PlanIdentity(...))` returns immutable in-memory bytes for the three
NoCloud seed files (root-level `meta-data`, `user-data`, `network-config`).
The unique instance-id follows the nonce; the network configuration requests
no interfaces. The generated plan-only guest script checks that instance-id,
a serial character device, and a loopback-only observed interface list before
writing a single bounded receipt to ttyS0 and exiting. It contains no package
or network commands, disk/mount operations, poweroff, credentials or supervisor.
A missing/mismatched instance or serial device has no receipt. An unexpected
interface yields PLAN_REFUSED/78, never success. A PLAN_ONLY/0 marker describes
only this inert plan, not actual R1 work or proof of a no-NIC hypervisor.

`parse_serial_receipt(capture, identity)` accepts at most 256 KiB of completed
serial bytes with one exact newline-terminated marker, LF or CRLF. It rejects
missing, duplicate, malformed, truncated or mismatched markers and all
unrecognized fields/status/exit codes by matching the full canonical line.
The receipt SHA-256 binds canonical fields to the protocol prefix, but it is
unkeyed and provides no authentication. The collector must independently
prove complete capture, owned VM/config/socket identity, actual process exit,
and final cleanup. Neither a PLAN_ONLY nor a PLAN_REFUSED receipt authorizes
mounting, fence release, device mutation, deployment or any other operation.
An actual autonomous guest/provider/supervisor harness still needs separate
review, exact source/artifact attestation, privilege/namespace/cgroup checks,
bounded process lifecycle, and owner-approved isolated VM scope. No guest
runtime or image/serial transport has been tested by this fixture.

Run local inert tests (no guest execution or device interaction):

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_seed.py

The tests use only in-memory synthetic data and `sh -n` syntax checking;
they never execute the generated script.
