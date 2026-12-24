"""Inert guest provisioning plan for the disposable R1 VM.

No imports of os, subprocess, device, filesystem, network or command adapters.
All observations are synthetic caller-provided evidence. No method performs
or authorizes a privileged operation. A real pinned/exclusive adapter needs
separate review and independently verified guest/hypervisor admission.
"""
from dataclasses import dataclass, fields, is_dataclass
from enum import Enum
import hashlib
import json
import re
import uuid

GIB = 1 << 30
MAX_AGE_NS = 5_000_000_000
RUN_PARENT = "/run/mounvix-r1-lab"
CGROUP_PARENT = "/sys/fs/cgroup"
FIXTURE_UID = FIXTURE_GID = 20001
NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)
SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII)
SERIAL = re.compile(r"[A-Za-z0-9_.-]{1,64}", re.ASCII)
NODE = re.compile(r"/dev/(?:sd[a-z]{1,3}|vd[a-z]{1,3}|sr[0-9]{1,3})", re.ASCII)
MARKER_NAME = ".mounvix-volume-id"
PAYLOAD = b"dedicated disposable R1 readonly fixture\n"


class Refused(ValueError):
    """Unknown, changed or non-fresh evidence; retain/quarantine, do not retry."""


def require(ok, reason="guest plan refused"):
    if not ok:
        raise Refused(reason)


def number(n, lo=1, hi=(1 << 64)-1):
    return type(n) is int and lo <= n <= hi


def exact_hex(value, regex):
    return type(value) is str and regex.fullmatch(value) is not None and any(c not in "0-" for c in value)


def pair(value):
    return (type(value) is tuple and len(value) == 2 and
            number(value[0], 1, (1 << 32)-1) and number(value[1], 0, (1 << 32)-1))


def serial(value):
    return type(value) is str and SERIAL.fullmatch(value) is not None


def canonical(obj):
    """Only our frozen value types are serialized, not arbitrary objects."""
    if is_dataclass(obj):
        return {f.name: canonical(getattr(obj, f.name)) for f in fields(obj)}
    if isinstance(obj, Enum):
        return obj.value
    if type(obj) is tuple:
        return [canonical(x) for x in obj]
    if type(obj) in (str, int, bool) or obj is None:
        return obj
    raise Refused("noncanonical evidence type")


def digest(obj):
    return hashlib.sha256(json.dumps(canonical(obj), ensure_ascii=True,
                                    sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


class Role(Enum):
    BOOT = "boot"
    STATE = "state"
    CONTENT = "content"
    CIDATA = "cidata"


@dataclass(frozen=True, slots=True)
class DiskSpec:
    role: Role
    device: tuple
    serial: str
    size: int

    def checked(self):
        require(type(self.role) is Role and pair(self.device) and
                serial(self.serial) and number(self.size, 512) and
                self.size % 512 == 0, "invalid exact disk spec")
        if self.role in (Role.STATE, Role.CONTENT):
            require(self.size == GIB, "fixture disk not exactly 1 GiB")
        elif self.role is Role.BOOT:
            require(self.size == 8*GIB, "reviewed boot disk not exactly 8 GiB")
        elif self.role is Role.CIDATA:
            require(self.size <= 128*1024*1024, "CIDATA exceeds bound")
        return self


@dataclass(frozen=True, slots=True)
class FileDigest:
    name: str
    sha256: str
    size: int

    def checked(self, name):
        require(type(self.name) is str and self.name == name and
                exact_hex(self.sha256, SHA) and number(self.size, 1, 1 << 20),
                "invalid fixed synthetic file receipt")
        return self


@dataclass(frozen=True, slots=True)
class Expected:
    nonce: str
    dmi_uuid: str
    boot_id: str
    root_device: tuple
    boot: DiskSpec
    state: DiskSpec
    content: DiskSpec
    cidata: DiskSpec | None
    # Private synthetic auth/share material is generated separately;
    # only exact immutable digests are admitted. No credentials or paths.
    users: FileDigest
    shares: FileDigest
    prior_boot_id: str

    def checked(self):
        require(exact_hex(self.nonce, NONCE) and exact_hex(self.dmi_uuid, UUID)
                and exact_hex(self.boot_id, UUID) and exact_hex(self.prior_boot_id, UUID)
                and self.boot_id != self.prior_boot_id and pair(self.root_device),
                "invalid reviewed guest identity")
        specs = self.disks
        for spec, role in zip(specs, (Role.BOOT, Role.STATE, Role.CONTENT, Role.CIDATA)):
            require(type(spec) is DiskSpec and spec.checked().role is role,
                    "invalid reviewed disk role")
        require(len({d.device for d in specs}) == len(specs) and
                len({d.serial for d in specs}) == len(specs),
                "duplicate disk identity")
        require(self.root_device not in {d.device for d in specs[1:]},
                "fixture overlaps root device")
        require(self.boot.serial == "mvr1b-" + self.nonce[:12] and
                self.state.serial == "mvr1s-" + self.nonce[:12] and
                self.content.serial == "mvr1c-" + self.nonce[:12],
                "fixture serial not bound to nonce")
        require(type(self.users) is FileDigest and type(self.shares) is FileDigest,
                "missing synthetic file receipts")
        self.users.checked("users.json")
        self.shares.checked("shares.json")
        return self

    @property
    def disks(self):
        return (self.boot, self.state, self.content) + (() if self.cidata is None else (self.cidata,))

    @property
    def instance_id(self):
        return "mounvix-r1-plan-" + self.nonce + "-dedicated-r1"

    @property
    def runtime_dir(self):
        return RUN_PARENT + "/" + self.nonce

    @property
    def cgroup(self):
        return CGROUP_PARENT + "/mounvix-r1-" + self.nonce


@dataclass(frozen=True, slots=True)
class ZeroProof:
    device: tuple
    serial: str
    pin: str
    bytes_scanned: int
    start_offset: int
    end_offset: int
    nonzero_bytes: int
    read_errors: int
    completed_ns: int
    complete: bool

    def checked(self, disk, observed_ns):
        require(pair(self.device) and serial(self.serial) and self.device == disk.device and self.serial == disk.serial
                and exact_hex(self.pin, SHA), "zero proof identity mismatch")
        require(type(self.bytes_scanned) is int and self.bytes_scanned == GIB
                and type(self.start_offset) is int and self.start_offset == 0
                and type(self.end_offset) is int and self.end_offset == GIB
                and type(self.nonzero_bytes) is int and self.nonzero_bytes == 0
                and type(self.read_errors) is int and self.read_errors == 0
                and self.complete is True, "disk not completely proven blank")
        require(number(self.completed_ns) and
                0 <= observed_ns - self.completed_ns <= MAX_AGE_NS,
                "stale or future blank proof")
        return self


@dataclass(frozen=True, slots=True)
class DiskView:
    spec: DiskSpec
    qemu_verified: bool
    read_only: bool
    whole_disk: bool
    # One independently enumerated canonical whole-disk node, no aliases.
    raw_nodes: tuple
    partitions: tuple
    holders: tuple
    mounts: tuple
    writers: tuple
    signatures: tuple
    zero: ZeroProof | None
    label: str

    def checked(self, expected, observed_ns):
        require(type(self.spec) is DiskSpec and self.spec.checked() == expected and
                self.qemu_verified is True and self.whole_disk is True,
                "unverified or changed QEMU disk")
        require(type(self.raw_nodes) is tuple and len(self.raw_nodes) == 1
                and type(self.raw_nodes[0]) is str and NODE.fullmatch(self.raw_nodes[0]),
                "unknown or aliased raw disk")
        require(all(type(x) is tuple for x in (self.partitions, self.holders,
                self.mounts, self.writers, self.signatures)), "incomplete disk evidence")
        require(type(self.read_only) is bool and type(self.label) is str,
                "unknown disk flags")
        if expected.role in (Role.STATE, Role.CONTENT):
            require(self.read_only is False and self.partitions == ()
                    and self.holders == () and self.mounts == () and self.writers == ()
                    and self.signatures == () and self.label == "",
                    "nonempty, mounted, in-use or nonfresh fixture disk")
            require(type(self.zero) is ZeroProof, "missing independent blank proof")
            self.zero.checked(expected, observed_ns)
        elif expected.role is Role.CIDATA:
            require(self.read_only is True and self.label == "CIDATA" and
                    self.writers == () and self.holders == () and self.zero is None,
                    "unexpected writable or non-CIDATA seed")
        else:
            require(self.zero is None, "boot is never a fixture target")
        return self


@dataclass(frozen=True, slots=True)
class RuntimeView:
    components_verified: bool
    parent_exists: bool
    parent_uid: int | None
    parent_gid: int | None
    parent_mode: int | None
    nonce_absent: bool
    cgroup_v2: bool
    cgroup_parent_nondelegated: bool
    cgroup_absent: bool
    outer_mount_ns: int
    outer_net_ns: int

    def checked(self):
        require(self.components_verified is True and self.nonce_absent is True and
                self.cgroup_v2 is True and self.cgroup_parent_nondelegated is True and
                self.cgroup_absent is True and number(self.outer_mount_ns) and
                number(self.outer_net_ns) and type(self.parent_exists) is bool,
                "unsafe runtime path/namespace/cgroup")
        if self.parent_exists:
            require(type(self.parent_uid) is int and self.parent_uid == 0 and
                    type(self.parent_gid) is int and self.parent_gid == 0 and
                    type(self.parent_mode) is int and self.parent_mode == 0o700,
                    "runtime parent is not root-only")
        else:
            require(self.parent_uid is None and self.parent_gid is None and self.parent_mode is None,
                    "ambiguous nonexistent runtime parent")
        return self


@dataclass(frozen=True, slots=True)
class Observation:
    dmi_uuid: str
    boot_id: str
    instance_id: str
    virtualization: str
    interfaces: tuple
    hypervisor_no_nic_verified: bool
    inventory_complete: bool
    mounts_complete: bool
    aliases_complete: bool
    writers_complete: bool
    root_device: tuple
    root_disk: tuple
    root_verified: bool
    disks: tuple
    runtime: RuntimeView
    observed_ns: int
    boot_transition_verified: bool

    def checked(self, expected, now_ns):
        require(self.dmi_uuid == expected.dmi_uuid and self.boot_id == expected.boot_id
                and self.boot_id != expected.prior_boot_id and self.boot_transition_verified is True
                and self.instance_id == expected.instance_id and self.virtualization == "qemu"
                and self.interfaces == ("lo",) and self.hypervisor_no_nic_verified is True,
                "guest or network identity mismatch")
        require(self.inventory_complete is True and self.mounts_complete is True
                and self.aliases_complete is True and self.writers_complete is True
                and self.root_verified is True and pair(self.root_device) and pair(self.root_disk)
                and self.root_device == expected.root_device and self.root_disk == expected.boot.device, "incomplete guest inventory")
        require(number(now_ns) and number(self.observed_ns) and
                0 <= now_ns-self.observed_ns <= MAX_AGE_NS, "stale or future guest observation")
        require(type(self.disks) is tuple and len(self.disks) == len(expected.disks)
                and all(type(d) is DiskView for d in self.disks),
                "unexpected disk inventory cardinality")
        # No duplicate/unknown devices, serials or raw-node aliases.
        require(all(type(d.spec) is DiskSpec for d in self.disks), "invalid disk evidence")
        ordered = tuple(d.spec for d in self.disks)
        require(ordered == expected.disks, "disk inventory not exact reviewed order")
        for d, e in zip(self.disks, expected.disks):
            d.checked(e, self.observed_ns)
        require(len({d.raw_nodes[0] for d in self.disks}) == len(self.disks),
                "raw alias overlaps another disk")
        require(self.disks[1].zero.pin != self.disks[2].zero.pin, "duplicate pinned blank proof")
        require(type(self.runtime) is RuntimeView, "missing runtime proof")
        self.runtime.checked()
        return self


@dataclass(frozen=True, slots=True)
class Volume:
    role: Role
    device: tuple
    serial: str
    size: int
    pin: str
    mount: str
    raw: str
    uuid: str
    marker: str
    files: tuple


def file_receipt(name, data):
    return FileDigest(name, hashlib.sha256(data).hexdigest(), len(data))


def volume(expected, spec, blank):
    name = spec.role.value
    fsuuid = str(uuid.uuid5(uuid.NAMESPACE_URL, "mounvix-r1-lab/v1/" + expected.nonce + "/" + name))
    marker = hashlib.sha256(("mounvix-r1-lab/v1/" + expected.nonce + "/" + name).encode("ascii")).hexdigest()
    mount = expected.runtime_dir + "/" + name
    raw = "/dev/mounvix-r1-" + name
    return Volume(spec.role, spec.device, spec.serial, spec.size, blank.pin,
                  mount, raw, fsuuid, marker, (file_receipt(MARKER_NAME, marker.encode("ascii")),))


def config_bytes(state, content):
    # Source schema: DedicatedState validates exact guarded content identity,
    # no feeds/rclone, explicit nonempty DataDir. No ordinary App startup.
    cfg = {"data_dir": state.mount, "lang": "en", "feeds": {"enabled": False},
           "host_capacity_sampling_disabled": True,
           "roots": [{"name": "content", "path": content.mount, "read_only": True,
                      "volume_guard": {"mount_point": content.mount, "uuid": content.uuid,
                                       "marker": content.marker}}]}
    return json.dumps(cfg, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class Action(Enum):
    RESERVE_RUNTIME = "reserve-root-only-runtime"
    PRIVATE_NAMESPACES = "private-mount-and-net-namespaces"
    PRIVATE_TRAVERSAL = "private-namespace-execute-only-traversal"
    NONDELEGATED_CGROUP = "create-nonce-cgroup"
    PIN_RECHECK_BLANK = "pin-and-recheck-blank"
    INITIAL_EXT4 = "one-time-initial-ext4"
    PRIVATE_MOUNT = "private-initial-writable-mount"
    VERIFY_MOUNT_SOURCE = "verify-exact-private-raw-mount-source"
    VERIFY_LOST_FOUND = "verify-standard-empty-root-owned-lost-found"
    WRITE_FIXTURE = "write-fixed-fixture-once"
    READBACK_FIXTURE = "readback-exact-fixture"
    REMOUNT_RO = "remount-readonly"
    BLOCK_RO = "set-block-readonly"
    PRIVATE_RAW_NODE = "private-root-only-initial-raw-node"
    VERIFY_RO = "verify-independent-mount-superblock-and-block-readonly"
    FINAL_RAW_ACL = "final-private-raw-readonly-child-acl"
    VERIFY_FINAL = "verify-final-readonly-identity"
    VERIFY_EXECUTABLE = "verify-private-readonly-exec-mount-pinned-binary-no-writers-no-file-caps"
    VERIFY_CHILD_ACCESS = "verify-required-readonly-access-and-denied-private-metadata"


@dataclass(frozen=True, slots=True)
class Step:
    action: Action
    volume: Volume | None = None


@dataclass(frozen=True, slots=True)
class Layout:
    runtime_parent: str
    run_dir: str
    private_dir: str
    cgroup: str
    # Reserve root-only metadata first; grant execute-only traversal in the
    # private namespace ONLY after the namespace step. Never broad chmod.
    private_uid: int = 0
    private_gid: int = 0
    private_mode: int = 0o700
    traversal_uid: int = 0
    traversal_gid: int = FIXTURE_GID
    traversal_mode: int = 0o710
    child_uid: int = FIXTURE_UID
    child_gid: int = FIXTURE_GID
    state_dir_mode: int = 0o700
    content_dir_mode: int = 0o500
    # Go stateOwner requires data files exactly0600, UID == child EUID,
    # nlink1. Mount and block RO, not file mode, enforce no write.
    state_file_mode: int = 0o600
    content_file_mode: int = 0o400
    marker_mode: int = 0o400
    raw_init_uid: int = 0
    raw_init_gid: int = 0
    raw_init_mode: int = 0o600
    lost_found_name: str = "lost+found"
    lost_found_uid: int = 0
    lost_found_gid: int = 0
    lost_found_mode: int = 0o700
    lost_found_empty: bool = True
    # These are mandatory future independent proofs, not current facts.
    executable_mount_private_ro: bool = True
    executable_exec_enabled: bool = True
    executable_no_writers: bool = True
    executable_no_file_caps: bool = True

    @property
    def executable_path(self):
        return self.run_dir + "/mounvix-dedicated"

    raw_uid: int = 0
    raw_gid: int = FIXTURE_GID
    raw_mode: int = 0o440


@dataclass(frozen=True, slots=True)
class Plan:
    expected: Expected
    observation_digest: str
    state: Volume
    content: Volume
    layout: Layout
    steps: tuple
    plan_only: bool = True


def admit(expected, observed, now_ns):
    """Build an inert plan only. No raw device path or command arguments."""
    require(type(expected) is Expected and type(observed) is Observation,
            "unsupported admission evidence")
    expected.checked()
    observed.checked(expected, now_ns)
    s = volume(expected, expected.state, observed.disks[1].zero)
    c = volume(expected, expected.content, observed.disks[2].zero)
    s = Volume(s.role,s.device,s.serial,s.size,s.pin,s.mount,s.raw,s.uuid,s.marker,
               s.files + (file_receipt("config.json", config_bytes(s,c)), expected.users, expected.shares))
    c = Volume(c.role,c.device,c.serial,c.size,c.pin,c.mount,c.raw,c.uuid,c.marker,
               c.files + (file_receipt("file.txt", PAYLOAD),))
    layout = Layout(RUN_PARENT, expected.runtime_dir, expected.runtime_dir + "/meta", expected.cgroup)
    steps = [Step(Action.RESERVE_RUNTIME), Step(Action.PRIVATE_NAMESPACES),
             Step(Action.PRIVATE_TRAVERSAL), Step(Action.NONDELEGATED_CGROUP)]
    # Both devices pinned/rechecked before ANY initial formatting.
    steps += [Step(Action.PIN_RECHECK_BLANK,s), Step(Action.PIN_RECHECK_BLANK,c)]
    # Create exact initial root-only private nodes only after both pins;
    # use these as mount sources, never the original ambient /dev/sdX.
    steps += [Step(Action.PRIVATE_RAW_NODE,s), Step(Action.PRIVATE_RAW_NODE,c)]
    for v in (s,c):
        steps += [Step(a,v) for a in (Action.INITIAL_EXT4, Action.PRIVATE_MOUNT,
                  Action.VERIFY_MOUNT_SOURCE, Action.VERIFY_LOST_FOUND,
                  Action.WRITE_FIXTURE, Action.READBACK_FIXTURE, Action.REMOUNT_RO,
                  Action.BLOCK_RO, Action.VERIFY_RO, Action.FINAL_RAW_ACL,
                  Action.VERIFY_FINAL)]
    steps.append(Step(Action.VERIFY_EXECUTABLE))
    steps.append(Step(Action.VERIFY_CHILD_ACCESS))
    return Plan(expected, digest(observed), s, c, layout, tuple(steps))


@dataclass(frozen=True, slots=True)
class MockReceipt:
    index: int
    plan_digest: str
    step_digest: str
    verified: bool


class RecordingMock:
    """In-memory only command adapter. NO subclass or real executor accepted."""
    __slots__ = ("_receipts", "_seen", "_used")
    def __init__(self, receipts):
        require(type(receipts) is tuple and len(receipts) <= 64 and
                all(type(r) is MockReceipt for r in receipts), "invalid mock receipt list")
        self._receipts = receipts
        self._seen = []
        self._used = False

    @property
    def seen(self):
        return tuple(self._seen)

    def simulate(self, plan, observed, now_ns):
        require(type(self) is RecordingMock and not self._used,
                "mock already used or unsupported adapter")
        self._used = True  # a failed/ambiguous attempt cannot be resumed
        require(type(plan) is Plan and plan == admit(plan.expected, observed, now_ns),
                "plan changed; refuse")
        require(len(self._receipts) == len(plan.steps), "missing/extra mock receipts")
        pd = digest(plan)
        for i, step in enumerate(plan.steps):
            self._seen.append(step)
            receipt = self._receipts[i]
            require(type(receipt.index) is int and receipt.index == i and
                    receipt.plan_digest == pd and receipt.step_digest == digest(step)
                    and receipt.verified is True, "mock step uncertain; retain/quarantine")
        return "SYNTHETIC_PLAN_ONLY"


def synthetic_receipts(plan):
    """Test helper; fabricated receipts are not real observations or authority."""
    require(type(plan) is Plan and plan.plan_only is True, "not a synthetic plan")
    return tuple(MockReceipt(i,digest(plan),digest(step),True) for i,step in enumerate(plan.steps))
