"""Guest-only observation adapter contracts. No live reader is invoked here.

The independently reviewed Linux reader supplies exact read-only snapshots;
tests inject a fake reader. No release, host fallback, process/VM or disk action.
"""
from dataclasses import dataclass
import re
import time

from fence import Capture, ContentReceipt, MAX_AGE_NS, process_set, require
from linux_observation import (MAX_TOTAL_BYTES, MAX_TOTAL_FDS, MAX_FDS, ProcSnapshot,
                               SnapshotBundle, PinFD, StatMeta, assemble_observation)
from supervisor import HEX64, UUID

NONCE = re.compile(r"[0-9a-f]{32}\Z")
REVIEWED_UID = REVIEWED_GID = 20001


@dataclass(frozen=True, slots=True)
class GuestReadSpec:
    nonce: str
    dmi_uuid: str
    boot_id: str
    plan_sha256: str
    capture: Capture
    prior_boot_id: str

    def checked(self):
        require(type(self.nonce) is str and NONCE.fullmatch(self.nonce) and self.nonce != "0"*32
                and type(self.dmi_uuid) is str and UUID.fullmatch(self.dmi_uuid)
                and self.dmi_uuid != "00000000-0000-0000-0000-000000000000"
                and type(self.boot_id) is str and UUID.fullmatch(self.boot_id)
                and type(self.prior_boot_id) is str and UUID.fullmatch(self.prior_boot_id)
                and self.prior_boot_id != "00000000-0000-0000-0000-000000000000"
                and self.boot_id != self.prior_boot_id
                and type(self.plan_sha256) is str and HEX64.fullmatch(self.plan_sha256)
                and self.plan_sha256 != "0"*64 and type(self.capture) is Capture)
        self.capture.checked()
        require(self.capture.owner.boot_id == self.boot_id
                and self.capture.credentials.uid == REVIEWED_UID
                and self.capture.credentials.gid == REVIEWED_GID
                and len(self.capture.volumes) == 2)
        for volume, label in zip(self.capture.volumes, ("state", "content")):
            require(volume.path == f"/run/mounvix-r1-lab/{self.nonce}/{label}"
                    and volume.raw_path == f"/dev/mounvix-r1-{label}")
        return self

    @property
    def instance_id(self):
        return "mounvix-r1-plan-" + self.nonce + "-dedicated-r1"

    @property
    def cgroup_path(self):
        return "/mounvix-r1-" + self.nonce


@dataclass(frozen=True, slots=True)
class RuntimeProof:
    """Independent reviewed owner evidence, NOT created or verified by parser.

    Real caller must supply exact host admission, nondelegated cgroup and
    migration/device ACL proof, process reap evidence and exact retained pins.
    Namespace policy, all-task/thread completeness and raw alias inventory
    outside the reader view must be independently verified; none is inferred.
    The prior bootstrap boot UUID and actual dedicated phase transition must
    independently match the exact new plan, not a cached NoCloud seed.
    """
    nonce: str
    plan_sha256: str
    owner: object
    observed_ns: int
    host_admission: bool
    nondelegated: bool
    migration_blocked: bool
    device_acl_exact: bool
    raw_child_read_approved: bool
    tracked: tuple
    reaped: tuple
    pins: tuple
    content: tuple
    namespace_policy_exact: bool
    task_inventory_complete: bool
    raw_alias_inventory_complete: bool
    prior_boot_id: str
    boot_transition_verified: bool

    def checked(self, spec, budget):
        now = budget.check()
        require(self.nonce == spec.nonce and self.plan_sha256 == spec.plan_sha256
                and type(self.prior_boot_id) is str and self.prior_boot_id==spec.prior_boot_id
                and self.boot_transition_verified is True
                and spec.boot_id!=spec.prior_boot_id
                and type(self.owner) is type(spec.capture.owner) and self.owner.checked() == spec.capture.owner
                and type(self.observed_ns) is int and 0 <= now-self.observed_ns <= MAX_AGE_NS
                and self.observed_ns >= 0
                and all(x is True for x in (self.host_admission, self.nondelegated,
                                             self.migration_blocked, self.device_acl_exact,
                                             self.raw_child_read_approved,self.namespace_policy_exact,
                                             self.task_inventory_complete,self.raw_alias_inventory_complete)))
        tracked, reaped = process_set(self.tracked), process_set(self.reaped)
        require(spec.capture.leader in tracked and reaped <= tracked
                and type(self.pins) is tuple and len(self.pins) <= 64
                and all(type(p) is PinFD and type(p.meta) is StatMeta and p.meta.checked() for p in self.pins)
                and type(self.content) is tuple and len(self.content) in (0, len(spec.capture.content)))
        for actual, expected in zip(self.content, spec.capture.content):
            require(type(actual) is ContentReceipt and actual.checked().device == expected.device)
        return self


class Budget:
    """Fixed monotonic collection budget; not a hard kernel syscall watchdog."""
    def __init__(self, clock):
        self._clock = clock
        self._start = self._last = clock()
        require(type(self._start) is int and self._start >= 0)

    def check(self):
        now = self._clock()
        require(type(now) is int and now >= self._last and 0 <= now-self._start <= MAX_AGE_NS)
        self._last = now
        return now


@dataclass(frozen=True, slots=True)
class CgroupRead:
    meta: StatMeta
    kind: bytes
    procs: bytes
    events: bytes
    children: tuple


@dataclass(frozen=True, slots=True)
class VolumeRead:
    snapshots: tuple
    nodes: tuple


@dataclass(frozen=True, slots=True)
class SocketRead:
    tcp4: bytes
    tcp6: bytes
    unix: bytes


class SnapshotCollector:
    """One bounded supplied-reader sample; errors propagate as no observation.

    Reader is explicit, never automatically constructed or selected. Kernel
    reader and real independent policy/reap proof require separate review.
    """
    def __init__(self, *, spec, reader, clock=time.monotonic_ns):
        require(type(spec) is GuestReadSpec and callable(clock))
        self._spec = spec.checked()
        self._reader = reader
        self._clock = clock

    def collect(self, sequence, proof):
        require(type(proof) is RuntimeProof and type(sequence) is int and 1 <= sequence <= 8192)
        budget = Budget(self._clock)
        proof.checked(self._spec, budget)
        reader = self._reader
        try:
            # Gate before any runtime collection; repeated at end.
            reader.begin_sample(self._spec, proof, budget)
            budget.check()
            mount_before = reader.mountinfo(budget)
            group_before = reader.cgroup(budget)
            vol_before = reader.volumes(budget)
            sock_before = reader.sockets(budget)
            pids_before = reader.pids(budget)
            require(type(pids_before) is tuple and 0 < len(pids_before) <= 256
                    and all(type(pid) is int and 1 <= pid < (1 << 31) for pid in pids_before)
                    and len(set(pids_before)) == len(pids_before))
            procs = []
            total_fds = total_bytes = 0
            for pid in pids_before:
                budget.check()
                record = reader.proc(pid, budget)
                require(type(record) is ProcSnapshot and type(record.fds) is tuple and len(record.fds) <= MAX_FDS)
                total_fds += len(record.fds)
                raw = (record.stat_before, record.stat_after, record.status, record.status_after,
                       record.uid_map, record.uid_map_after, record.gid_map, record.gid_map_after,
                       record.cgroup, record.cgroup_after)
                require(all(type(x) is bytes for x in raw))
                total_bytes += sum(map(len,raw))
                for fd in record.fds:
                    fields=(fd.info,fd.info_after,fd.target,fd.target_after)
                    require(all(type(x) is bytes for x in fields))
                    total_bytes += sum(map(len,fields))
                require(total_fds <= MAX_TOTAL_FDS and total_bytes <= MAX_TOTAL_BYTES)
                procs.append(record)
            pids_after = reader.pids(budget)
            sock_after = reader.sockets(budget)
            vol_after = reader.volumes(budget)
            group_after = reader.cgroup(budget)
            mount_after = reader.mountinfo(budget)
            boot = reader.end_gate(self._spec, proof, budget)
            proof.checked(self._spec, budget)
            require(type(group_before) is type(group_after) is CgroupRead
                    and type(vol_before) is type(vol_after) is VolumeRead
                    and type(sock_before) is type(sock_after) is SocketRead
                    and group_before.kind == group_after.kind
                    and type(group_before.children) is tuple and group_before.children == group_after.children)
            sample = SnapshotBundle(
                sequence, budget.check(), boot, mount_before, mount_after,
                vol_before.snapshots, vol_after.snapshots, vol_before.nodes, vol_after.nodes,
                True, self._spec.cgroup_path, group_before.meta, group_after.meta, group_before.kind,
                group_before.procs, group_after.procs, group_before.events, group_after.events,
                group_before.children, proof.nondelegated, proof.migration_blocked, proof.device_acl_exact,
                pids_before, tuple(procs), pids_after, True, proof.tracked, proof.reaped, proof.pins,
                sock_before.tcp4, sock_before.tcp6, sock_after.tcp4, sock_after.tcp6,
                sock_before.unix, sock_after.unix, proof.content,
            )
            result = assemble_observation(self._spec.capture, sample)
            budget.check()
            return result
        finally:
            # Reader only releases its local temporary handles. No physical
            # fence, process, mount or VM is ever released by this adapter.
            reader.end_sample()
