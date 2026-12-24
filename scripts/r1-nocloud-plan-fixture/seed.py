"""Synthetic-only NoCloud plan and bounded serial receipt fixture.

This module produces bytes in memory. It does not create an image, execute a
payload, configure a VM, touch a disk, access a network or grant authority.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import shlex
from types import MappingProxyType
from typing import Mapping


CASE_IDS = frozenset({
    "r1-synthetic-bootstrap",
    "r1-synthetic-volume-identity",
    "r1-synthetic-fence-drain",
})
MAX_SERIAL_BYTES = 256 * 1024
_MARKER_STEM = b"MOUNVIX_R1_PLAN_RECEIPT"
PREFIX = _MARKER_STEM + b"_V1 "
_NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)


class SeedPlanError(ValueError):
    """Invalid or uncertain synthetic plan/receipt."""


@dataclass(frozen=True)
class PlanIdentity:
    case_id: str
    nonce: str
    manifest_sha256: str

    def __post_init__(self):
        if type(self.case_id) is not str or self.case_id not in CASE_IDS:
            raise SeedPlanError("unsupported synthetic case")
        if (type(self.nonce) is not str or not _NONCE.fullmatch(self.nonce)
                or self.nonce == "0" * 32):
            raise SeedPlanError("invalid synthetic run nonce")
        if (type(self.manifest_sha256) is not str
                or not _SHA256.fullmatch(self.manifest_sha256)
                or self.manifest_sha256 == "0" * 64):
            raise SeedPlanError("invalid synthetic manifest digest")


@dataclass(frozen=True)
class PlanReceipt:
    identity: PlanIdentity
    status: str
    exit_code: int
    receipt_sha256: str
    line: bytes

    @property
    def completed_plan_only(self) -> bool:
        """Not an authority, deployment, runtime or cleanup proof."""
        return self.status == "PLAN_ONLY" and self.exit_code == 0


@dataclass(frozen=True)
class SeedPlan:
    files: Mapping[str, bytes]
    expected_receipt: PlanReceipt
    refused_receipt: PlanReceipt


def _check_identity(identity: PlanIdentity) -> None:
    if type(identity) is not PlanIdentity:
        raise SeedPlanError("invalid plan identity type")
    identity.__post_init__()


def _canonical_json(fields: dict) -> bytes:
    return json.dumps(fields, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def _receipt(identity: PlanIdentity, refused: bool) -> PlanReceipt:
    status, code = ("PLAN_REFUSED", 78) if refused else ("PLAN_ONLY", 0)
    fields = {
        "case_id": identity.case_id,
        "exit_code": code,
        "manifest_sha256": identity.manifest_sha256,
        "nonce": identity.nonce,
        "status": status,
        "version": 1,
    }
    # Unkeyed checksum for exact receipt integrity, never an authentication
    # tag. The separately reviewed host collector must establish provenance.
    digest = hashlib.sha256(PREFIX + _canonical_json(fields)).hexdigest()
    line = PREFIX + _canonical_json({**fields, "receipt_sha256": digest}) + b"\n"
    return PlanReceipt(identity, status, code, digest, line)


def build_seed(identity: PlanIdentity) -> SeedPlan:
    """Return an immutable, inert plan; caller does not receive a VM action."""
    _check_identity(identity)
    expected = _receipt(identity, refused=False)
    refused = _receipt(identity, refused=True)
    instance_id = "mounvix-r1-plan-" + identity.nonce
    ok_line = shlex.quote(expected.line[:-1].decode("ascii"))
    refusal_line = shlex.quote(refused.line[:-1].decode("ascii"))
    # This plan-only payload checks its synthetic NoCloud instance and the
    # observed interface list before writing a bounded guest-serial marker.
    # It does not configure network interfaces or run any test supervisor.
    # A missing/invalid instance or serial device exits without a receipt.
    user_data = f"""#!/bin/sh
# Plan-only inert guest receipt, not a supervisor or device authority.
set -eu
instance=''
[ -r /var/lib/cloud/data/instance-id ] || exit 78
IFS= read -r instance < /var/lib/cloud/data/instance-id || [ -n "$instance" ] || exit 78
[ "$instance" = {shlex.quote(instance_id)} ] || exit 78
[ -c /dev/ttyS0 ] || exit 78
refuse() {{
    printf '%s\\n' {refusal_line} > /dev/ttyS0 || exit 78
    exit 78
}}
[ -d /sys/class/net/lo ] || refuse
for device in /sys/class/net/*; do
    [ "$device" = /sys/class/net/lo ] || refuse
done
printf '%s\\n' {ok_line} > /dev/ttyS0 || exit 78
exit 0
""".encode("ascii")
    files = MappingProxyType({
        "meta-data": _canonical_json({
            "instance-id": instance_id,
            "local-hostname": "mounvix-r1-plan",
        }) + b"\n",
        "user-data": user_data,
        # No requested interfaces; actual no-NIC isolation must be proven by
        # the hypervisor independently rather than trusting this declaration.
        "network-config": b"version: 1\nconfig: []\n",
    })
    return SeedPlan(files, expected, refused)


def parse_serial_receipt(capture: bytes, identity: PlanIdentity) -> PlanReceipt:
    """Validate one exact canonical terminal marker in a bounded capture.

    The caller must independently verify a completed owned serial capture;
    this parser cannot prove that the process/VM stopped or no more bytes
    will arrive. Any missing, duplicate, malformed or mismatched marker is
    uncertainty, never success. A valid PLAN_REFUSED is explicitly not success.
    """
    _check_identity(identity)
    if type(capture) is not bytes or not (0 < len(capture) <= MAX_SERIAL_BYTES):
        raise SeedPlanError("invalid or oversized serial capture")
    if not capture.endswith(b"\n"):
        raise SeedPlanError("incomplete serial capture")
    # Count the stem too: a malformed/truncated second marker must not be
    # ignored simply because it has the wrong version or separator.
    if capture.count(_MARKER_STEM) != 1:
        raise SeedPlanError("missing or duplicate serial receipt")
    candidates = [line for line in capture.split(b"\n") if _MARKER_STEM in line]
    if len(candidates) != 1 or not candidates[0].startswith(PREFIX):
        raise SeedPlanError("invalid serial receipt framing")
    line = candidates[0]
    if line.endswith(b"\r"):
        line = line[:-1]
    line += b"\n"
    # Match the entire canonical marker instead of accepting arbitrary JSON;
    # this rejects unknown/duplicate keys, noncanonical numbers/whitespace,
    # unexpected status/exit codes and a forged digest or identity mismatch.
    for refused in (False, True):
        expected = _receipt(identity, refused)
        if hmac.compare_digest(line, expected.line):
            return expected
    raise SeedPlanError("serial receipt does not match expected synthetic plan")
