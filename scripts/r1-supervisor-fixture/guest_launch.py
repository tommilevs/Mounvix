"""Disposable QEMU guest launcher component; no CLI and no production caller.

Only an independently reviewed guest provisioner/collector may call the Linux
adapter. It must already establish the exact private namespaces, RO block
presentations, device ACL, empty nondelegated cgroup and external host fence.
This code does not create any VM, namespace, mount, device or cgroup, and
never releases a fence, destroys a VM or falls back to ambient paths. Unit
tests exercise the contract with mocks, never privileged Linux operations.
"""
from dataclasses import dataclass
import base64
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import select
import signal
import socket
import stat
import struct
import time

from fence import Capture, ContentReceipt, Credentials, Endpoint, EligibilityReceipt, Observation, Owner, Process, VolumeView, process_set
from supervisor import HEX32, HEX64, UUID, MARKER, canonical, unique_object

ROOT = "/run/mounvix-r1-lab"
CKROOT = "/sys/fs/cgroup"
CHILD = "mounvix-dedicated"
UID = GID = 20001
CASE = "r1-synthetic-fence-drain"
PLAN_MAX = 8192
MANIFEST_MAX = 32768
BIN_MAX = 32 << 20
DISK_MAX = 1 << 30
START_NS = 10_000_000_000
RUN_NS = 40_000_000_000
DRAIN_NS = 12_000_000_000
TRANSITION_NS = 1_500_000_000


class Refused(ValueError):
    """Fixed diagnostic only; never prints a manifest, key or path."""


def need(ok):
    if not ok:
        raise Refused("guest launch refused")


@dataclass(frozen=True)
class VolumePlan:
    mount_point: str
    raw_path: str
    uuid: str
    marker: str
    dev: tuple
    size: int

    def wire(self):
        return {"mount_point": self.mount_point, "uuid": self.uuid, "marker": self.marker}


@dataclass(frozen=True)
class Plan:
    nonce: str
    dmi_uuid: str
    boot_id: str
    prior_boot_id: str
    instance_id: str
    binary_sha: str
    binary_size: int
    volumes: tuple
    digest: str

    @property
    def run_dir(self):
        return ROOT + "/" + self.nonce

    @property
    def cgroup(self):
        return CKROOT + "/mounvix-r1-" + self.nonce

    @property
    def membership(self):
        return "/mounvix-r1-" + self.nonce


def nonzero(value, regex):
    return type(value) is str and regex.fullmatch(value) is not None and any(x != "0" and x != "-" for x in value)


def checked_plan(raw, expected_sha, nonce):
    """Externally expected digest binds exact plan bytes; not an authority token."""
    try:
        need(type(raw) is bytes and 0 < len(raw) <= PLAN_MAX)
        need(nonzero(expected_sha, HEX64) and hashlib.sha256(raw).hexdigest() == expected_sha)
        need(nonzero(nonce, HEX32))
        obj = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object, parse_constant=lambda _: need(False))
        need(type(obj) is dict and set(obj) == {"version", "case_id", "nonce", "dmi_uuid", "boot_id", "prior_boot_id",
                                              "instance_id", "binary_sha", "binary_size", "volumes"})
        need(type(obj["version"]) is int and obj["version"] == 1 and obj["case_id"] == CASE)
        need(obj["nonce"] == nonce and obj["instance_id"] == "mounvix-r1-plan-" + nonce + "-dedicated-r1")
        need(nonzero(obj["dmi_uuid"], UUID) and nonzero(obj["boot_id"], UUID)
             and nonzero(obj["prior_boot_id"], UUID) and obj["boot_id"]!=obj["prior_boot_id"])
        need(nonzero(obj["binary_sha"], HEX64) and type(obj["binary_size"]) is int
             and 64 <= obj["binary_size"] <= BIN_MAX)
        need(type(obj["volumes"]) is list and len(obj["volumes"]) == 2)
        volumes = []
        for v, role in zip(obj["volumes"], ("state", "content")):
            need(type(v) is dict and set(v) == {"mount_point", "raw_path", "uuid", "marker", "dev", "size"})
            need(v["mount_point"] == ROOT + "/" + nonce + "/" + role and v["raw_path"] == "/dev/mounvix-r1-" + role)
            need(nonzero(v["uuid"], UUID) and nonzero(v["marker"], MARKER))
            need(type(v["dev"]) is list and len(v["dev"]) == 2
                 and all(type(i) is int and 0 <= i < 1 << 32 for i in v["dev"]) and v["dev"][0] > 0)
            need(type(v["size"]) is int and 16 << 20 <= v["size"] <= DISK_MAX)
            volumes.append(VolumePlan(v["mount_point"], v["raw_path"], v["uuid"], v["marker"], tuple(v["dev"]), v["size"]))
        need(volumes[0].dev != volumes[1].dev and volumes[0].uuid != volumes[1].uuid and volumes[0].marker != volumes[1].marker)
        return Plan(nonce, obj["dmi_uuid"], obj["boot_id"], obj["prior_boot_id"], obj["instance_id"],
                    obj["binary_sha"], obj["binary_size"], tuple(volumes), expected_sha)
    except (ValueError, UnicodeError, TypeError, KeyError, RecursionError):
        raise Refused("guest plan refused") from None


@dataclass(frozen=True)
class LocalIdentity:
    dmi_uuid: str
    boot_id: str
    instance_id: str
    owner: Owner
    qemu: bool
    lo_only: bool
    root_private_tmpfs: bool


@dataclass(frozen=True)
class ExecutableProof:
    """Independent retained RO executable mount/no-writer evidence."""
    mount_id: int
    device: tuple
    inode: int
    sha256: str
    size: int
    no_writers: bool

    def checked(self, plan):
        need(type(self.mount_id) is int and self.mount_id > 0
             and type(self.device) is tuple and len(self.device) == 2
             and all(type(x) is int and 0 <= x < (1 << 32) for x in self.device)
             and type(self.inode) is int and self.inode > 0
             and (self.sha256, self.size) == (plan.binary_sha, plan.binary_size)
             and self.device not in tuple(v.dev for v in plan.volumes)
             and self.no_writers is True)
        return self


@dataclass(frozen=True)
class Preflight:
    owner: Owner
    volumes: tuple
    content: tuple
    empty_cgroup: bool
    nondelegated: bool
    migration_blocked: bool
    device_acl_exact: bool
    host_admission: bool  # independently supplied, never inferred in guest
    raw_child_read_approved: bool  # exact disposable nodes only, never raw write
    observed_ns: int  # independent guest monotonic completion timestamp
    executable: ExecutableProof  # exact independently retained mount, not chmod alone
    prior_boot_id: str  # independently verified actual prior first-bootstrap boot receipt
    boot_transition_verified: bool  # exact dedicated boot, not a cached IID


def _match_plan(plan, local, proof):
    """Exact static binding only, never freshness or permission by itself."""
    need(type(plan) is Plan and type(local) is LocalIdentity and type(proof) is Preflight)
    need(local.qemu is True and local.lo_only is True and local.root_private_tmpfs is True)
    need(nonzero(plan.prior_boot_id,UUID) and plan.prior_boot_id!=plan.boot_id
         and plan.instance_id=="mounvix-r1-plan-"+plan.nonce+"-dedicated-r1"
         and proof.prior_boot_id==plan.prior_boot_id and proof.boot_transition_verified is True)
    need((local.dmi_uuid, local.boot_id, local.instance_id) == (plan.dmi_uuid, plan.boot_id, plan.instance_id))
    need(type(proof.owner) is Owner and local.owner == proof.owner.checked()
         and proof.owner.boot_id == plan.boot_id)
    need(all(x is True for x in (proof.empty_cgroup, proof.nondelegated, proof.migration_blocked,
                                 proof.device_acl_exact, proof.host_admission, proof.raw_child_read_approved)))
    need(type(proof.executable) is ExecutableProof and proof.executable.checked(plan) == proof.executable)
    need(type(proof.volumes) is tuple and type(proof.content) is tuple
         and len(proof.volumes) == len(proof.content) == 2)
    for expected, view, receipt in zip(plan.volumes, proof.volumes, proof.content):
        need(type(view) is VolumeView and type(receipt) is ContentReceipt)
        actual = view.checked().volume
        need(actual.wire() == expected.wire() and actual.raw_path == expected.raw_path and actual.device == expected.dev)
        need(receipt.checked().device == expected.dev and receipt.size_bytes == expected.size)
    need(proof.volumes[0].volume.mount_id != proof.volumes[1].volume.mount_id
         and (proof.volumes[0].volume.raw_node_fs, proof.volumes[0].volume.raw_node_inode)
         != (proof.volumes[1].volume.raw_node_fs, proof.volumes[1].volume.raw_node_inode))
    return True


def admit(plan, local, proof, *, now_ns):
    """Require exact independent preflight and current monotonic observation."""
    need(_match_plan(plan, local, proof))
    need(type(now_ns) is int and type(proof.observed_ns) is int
         and 0 <= now_ns - proof.observed_ns <= 250_000_000)
    return True


def manifest_bytes(plan, supervisor_pid, key, cert, private_key):
    """Exact actual Go Manifest v1; secret values only returned as bytes."""
    need(type(supervisor_pid) is int and 1 < supervisor_pid < 1 << 31)
    need(type(key) is bytes and len(key) == 32 and any(key))
    need(type(cert) is bytes and type(private_key) is bytes and 0 < len(cert) <= 16384 and 0 < len(private_key) <= 16384)
    body = canonical({
        "version": 1,
        "binding": {"state": plan.volumes[0].wire(), "content": [plan.volumes[1].wire()]},
        "supervisor_pid": supervisor_pid,
        "lease_key": key.hex(),
        "tls_certificate": base64.b64encode(cert).decode("ascii"),
        "tls_private_key": base64.b64encode(private_key).decode("ascii"),
    })
    need(len(body) <= MANIFEST_MAX)
    return body


def _read(fd, maximum):
    b = bytearray()
    while len(b) <= maximum:
        chunk = os.read(fd, min(65536, maximum + 1 - len(b)))
        if not chunk:
            break
        b.extend(chunk)
    need(len(b) <= maximum)
    return bytes(b)


def _small(path, maximum=4096):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        return _read(fd, maximum)
    finally:
        os.close(fd)


def _fs_type(fd):
    # Linux amd64 statfs starts with signed long f_type.
    buf = ctypes.create_string_buffer(256)
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.fstatfs(fd, ctypes.byref(buf)) == 0)
    return ctypes.c_long.from_buffer_copy(buf).value


def _private_dir(fd):
    s = os.fstat(fd)
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == s.st_gid == 0 and stat.S_IMODE(s.st_mode) == 0o700)
    need(_fs_type(fd) == 0x01021994)  # TMPFS_MAGIC


def _traversal_dir(fd):
    s = os.fstat(fd)
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and s.st_gid == GID and stat.S_IMODE(s.st_mode) == 0o710)
    need(_fs_type(fd) == 0x01021994)


def _verify_executable(fd, plan, proof, *, rehash=True, deadline=None):
    """Pinned exact executable mount, not merely a stable inode.

    Independent no-writer authority is a mandatory supplied proof, never
    inferred from a hash. Require both mount and superblock RO, private,
    nosuid,nodev and executable. No writable bind alias or memfd bypass.
    """
    from linux_observation import parse_fdinfo, parse_mountinfo
    need(type(proof) is ExecutableProof and proof.checked(plan) == proof)
    def before_deadline():
        if deadline is not None:
            need(time.monotonic_ns() < deadline)
    before_deadline()
    st = os.fstat(fd)
    stable = lambda x: (x.st_dev,x.st_ino,x.st_mode,x.st_uid,x.st_gid,x.st_nlink,
                        x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o550
         and (st.st_uid, st.st_gid, st.st_nlink) == (0,GID,1)
         and (os.major(st.st_dev),os.minor(st.st_dev)) == proof.device
         and st.st_ino == proof.inode and st.st_size == proof.size)
    info = parse_fdinfo(_small(f"/proc/self/fdinfo/{fd}",8192))
    need(info.mount_id == proof.mount_id and info.inode == proof.inode and info.flags & 3 == 0)
    mounts = parse_mountinfo(_small("/proc/self/mountinfo",256 << 10))
    exact = [m for m in mounts if m.point == plan.run_dir + "/" + CHILD]
    need(len(exact) == 1 and exact[0].mount_id == proof.mount_id and exact[0].device == proof.device)
    need(all(m.private and b"ro" in m.mount_options and b"ro" in m.super_options
             for m in mounts if m.device == proof.device))
    need({b"ro",b"nosuid",b"nodev"} <= set(exact[0].mount_options)
         and b"noexec" not in exact[0].mount_options and b"noexec" not in exact[0].super_options)
    vfs = os.fstatvfs(fd).f_flag
    need(vfs & os.ST_RDONLY and hasattr(os,"ST_NOEXEC") and not vfs & os.ST_NOEXEC)
    # A missing capability xattr is required; any other failure holds.
    try:
        os.getxattr(fd,"security.capability")
    except OSError as exc:
        need(exc.errno == errno.ENODATA)
    else:
        need(False)
    before_deadline()
    if rehash:
        h = hashlib.sha256()
        at = 0
        while at < proof.size:
            before_deadline()
            data = os.pread(fd,min(256 << 10,proof.size-at),at)
            need(bool(data))
            h.update(data)
            at += len(data)
        need(at == proof.size and h.hexdigest() == proof.sha256)
    need(stable(os.fstat(fd)) == stable(st))
    before_deadline()
    return True


def _private_file(dirfd, name, maximum, executable=False, *, plan=None, exec_proof=None):
    keep = False
    if executable:
        pin = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
        try:
            a = os.fstat(pin)
            need(stat.S_ISREG(a.st_mode) and type(exec_proof) is ExecutableProof
                 and (os.major(a.st_dev),os.minor(a.st_dev)) == exec_proof.device
                 and a.st_ino == exec_proof.inode)
            fd = os.open(f"/proc/self/fd/{pin}",os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        finally:
            os.close(pin)
    else:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
    try:
        s = os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_gid == (GID if executable else 0)
             and s.st_nlink == 1 and stat.S_IMODE(s.st_mode) in ((0o550,) if executable else (0o400, 0o600))
             and 0 < s.st_size <= maximum)
        if executable:
            _verify_executable(fd, plan, exec_proof, rehash=False)
        raw = _read(fd, maximum)
        after = os.fstat(fd)
        stable = lambda x: (x.st_dev, x.st_ino, x.st_mode, x.st_uid, x.st_gid, x.st_nlink,
                            x.st_size, x.st_mtime_ns, x.st_ctime_ns)
        need(len(raw) == s.st_size and stable(after) == stable(s))
        if executable:
            need(raw[:7] == b"\x7fELF\x02\x01\x01" and raw[18:20] == b"\x3e\x00")
            os.lseek(fd, 0, os.SEEK_SET)
            keep = True
            return fd, raw
        return -1, raw
    finally:
        if not keep:
            os.close(fd)


def _guest_strings():
    need(os.geteuid() == 0 and os.getuid() == 0)
    need(_small("/sys/class/dmi/id/sys_vendor").strip() == b"QEMU")
    return (_small("/sys/class/dmi/id/product_uuid").decode("ascii").strip().lower(),
            _small("/proc/sys/kernel/random/boot_id").decode("ascii").strip(),
            _small("/var/lib/cloud/data/instance-id").decode("ascii").strip())


def _cgroup_read(fd, name):
    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        return _read(f, 32768)
    finally:
        os.close(f)


def _owner(plan, cgroup_fd):
    # The independent parser module is intentionally not duplicated here.
    # Until integrated/reviewed, absence of the module refuses actual launch.
    from linux_observation import parse_proc_stat, parse_ns_link, parse_id_map, INITIAL_ID_MAP
    pid = parse_proc_stat(_small("/proc/self/stat")).process()
    need(pid.pid == os.getpid())
    def ns(who, kind):
        return parse_ns_link(os.readlink(f"/proc/{who}/ns/{kind}").encode("ascii"), kind)
    need(ns("self", "user") == ns("1", "user")
         and parse_id_map(_small("/proc/self/uid_map")) == INITIAL_ID_MAP
         and parse_id_map(_small("/proc/self/gid_map")) == INITIAL_ID_MAP)
    st = os.fstat(cgroup_fd)
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == st.st_gid == 0 and st.st_mode & 0o022 == 0
         and _fs_type(cgroup_fd) == 0x63677270)  # CGROUP2_SUPER_MAGIC
    return Owner(plan.boot_id, pid, ns("self", "mnt"), ns("self", "net"), ns("self", "pid"),
                 ns("1", "mnt"), ns("1", "net"), (os.major(st.st_dev), os.minor(st.st_dev)), st.st_ino).checked()


def _pwrite_control(fd, name, value):
    # Fixed control file names, exact pinned directory FD; no user path.
    need(name in ("cgroup.procs", "cgroup.kill"))
    f = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        s = os.fstat(f)
        need(stat.S_ISREG(s.st_mode) and s.st_uid == s.st_gid == 0 and s.st_mode & 0o022 == 0)
        need(os.write(f, value) == len(value))
    finally:
        os.close(f)


def _remaining(deadline):
    remaining = deadline - time.monotonic_ns()
    need(remaining > 0)
    return remaining / 1e9


def _byte(fd, expected, deadline):
    need(bool(select.select([fd], [], [], _remaining(deadline))[0]))
    need(os.read(fd, 1) == expected)


def _write_byte(fd, value):
    need(os.write(fd, value) == 1)


def _prctl(option, arg=0, arg2=0):
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(option, ctypes.c_ulong(arg), ctypes.c_ulong(arg2), 0, 0) == 0)


def _drop(parent):
    # Trusted child stub only. Linux clears PDEATHSIG on credential changes.
    _prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG
    need(os.getppid() == parent)
    cap_last = int(_small("/proc/sys/kernel/cap_last_cap").strip())
    need(0 <= cap_last <= 63)
    _prctl(8, 0)  # PR_SET_KEEPCAPS off
    _prctl(47, 4)  # PR_CAP_AMBIENT_CLEAR_ALL
    for bit in range(cap_last + 1):
        _prctl(24, bit)  # PR_CAPBSET_DROP
    os.setgroups([])
    os.setresgid(GID, GID, GID)
    os.setresuid(UID, UID, UID)
    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]
    class Data(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]
    header = Header(0x20080522, 0)
    data = (Data * 2)()
    need(ctypes.CDLL(None, use_errno=True).capset(ctypes.byref(header), ctypes.byref(data)) == 0)
    _prctl(38, 1)  # PR_SET_NO_NEW_PRIVS
    _prctl(1, signal.SIGKILL)
    need(os.getppid() == parent)
    from linux_observation import parse_status
    need(parse_status(_small("/proc/self/status", 65536)).credentials() == Credentials(UID, GID, (), (0, 0, 0, 0, 0), True))


def _map_fds(manifest_fd, lease_fd, listener_fd, exec_fd, gate_fd, ready_fd):
    # Duplicate to high descriptors first: input FD numbers can collide with
    # targets 3/4/5. Only these three survive exec, plus standard descriptors.
    sources = (manifest_fd, lease_fd, listener_fd, exec_fd, gate_fd, ready_fd)
    copies = tuple(fcntl.fcntl(f, fcntl.F_DUPFD_CLOEXEC, 10) for f in sources)
    for source, target in zip(copies[:3], (3, 4, 5)):
        os.dup2(source, target, inheritable=True)
    keep = {0, 1, 2, 3, 4, 5, *copies[3:]}
    for name in os.listdir("/proc/self/fd"):
        if name.isdecimal() and int(name) not in keep:
            try: os.close(int(name))
            except OSError: pass
    return copies[3:]


def _child_file_meta(item, root, mode):
    need(stat.S_ISREG(item.st_mode) and item.st_dev == root.st_dev
         and (item.st_uid,item.st_gid,item.st_nlink) == (UID,GID,1)
         and stat.S_IMODE(item.st_mode) == mode)


def _child_access(plan, views, exec_fd):
    # Executed only in the trusted dropped child, after host/provisioner
    # approval of exact synthetic RO nodes. Go volumeDevice always reads
    # the raw ext4 UUID, so mount-only access cannot satisfy its contract.
    need(os.access(f"/proc/self/fd/{exec_fd}", os.X_OK, effective_ids=True))
    need(all(os.access(path, os.X_OK, effective_ids=True)
             and not os.access(path, os.R_OK, effective_ids=True)
             for path in (ROOT, plan.run_dir)))
    need(not os.access(plan.run_dir + "/meta", os.X_OK, effective_ids=True)
         and not os.access(plan.run_dir + "/meta", os.R_OK, effective_ids=True))
    from linux_observation import parse_fdinfo
    need(type(views) is tuple and len(views) == 2)
    for index, (v, view) in enumerate(zip(plan.volumes, views)):
        expected = view.checked().volume
        need(expected.wire() == v.wire() and expected.device == v.dev and expected.raw_path == v.raw_path)
        root = os.open(v.mount_point, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(root)
            need((os.major(st.st_dev), os.minor(st.st_dev)) == v.dev
                 and st.st_ino == expected.root_inode
                 and (st.st_uid, st.st_gid) == (UID,GID)
                 and stat.S_IMODE(st.st_mode) == (0o700 if index == 0 else 0o500)
                 and parse_fdinfo(_small(f"/proc/self/fdinfo/{root}")).mount_id == expected.mount_id
                 and os.fstatvfs(root).f_flag & os.ST_RDONLY)
            marker = os.open(".mounvix-volume-id", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
            try:
                ms = os.fstat(marker)
                _child_file_meta(ms,st,0o400)
                need(ms.st_ino == expected.marker_inode
                     and parse_fdinfo(_small(f"/proc/self/fdinfo/{marker}")).mount_id == expected.mount_id
                     and _read(marker, 64) == v.marker.encode("ascii"))
            finally:
                os.close(marker)
            if index == 0:
                for name in ("config.json", "users.json", "shares.json"):
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
                    try:
                        item = os.fstat(fd)
                        _child_file_meta(item,st,0o600)
                        need(parse_fdinfo(_small(f"/proc/self/fdinfo/{fd}")).mount_id == expected.mount_id)
                    finally:
                        os.close(fd)
            else:
                fd = os.open("file.txt",os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,dir_fd=root)
                try:
                    _child_file_meta(os.fstat(fd),st,0o400)
                    need(parse_fdinfo(_small(f"/proc/self/fdinfo/{fd}")).mount_id == expected.mount_id
                         and _read(fd,128) == b"dedicated disposable R1 readonly fixture\n")
                finally:
                    os.close(fd)
        finally:
            os.close(root)
        # Inspect the exact private raw node before opening for data.
        st = os.lstat(v.raw_path)
        need(stat.S_ISBLK(st.st_mode) and (os.major(st.st_rdev), os.minor(st.st_rdev)) == v.dev
             and (os.major(st.st_dev), os.minor(st.st_dev)) == expected.raw_node_fs
             and st.st_ino == expected.raw_node_inode
             and st.st_uid == 0 and st.st_gid == GID and stat.S_IMODE(st.st_mode) == 0o440
             and not os.access(v.raw_path, os.W_OK, effective_ids=True))
        fd = os.open(v.raw_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            now = os.fstat(fd)
            need(stat.S_ISBLK(now.st_mode) and (now.st_dev, now.st_ino, now.st_rdev) == (st.st_dev, st.st_ino, st.st_rdev))
            ro = bytearray(4)
            fcntl.ioctl(fd, 0x125e, ro, True)  # Linux BLKROGET
            need(struct.unpack("=i", ro)[0] == 1)
            raw = os.pread(fd, 128, 1024)
            need(len(raw) == 128 and raw[0x38:0x3a].hex() == "53ef"
                 and raw[0x68:0x78].hex() == v.uuid.replace("-", ""))
        finally:
            os.close(fd)


def _child(parent, plan, views, exec_fd, manifest_fd, lease_fd, listener_fd, gate_fd, ready_fd, deadline, exec_proof):
    try:
        _prctl(1, signal.SIGKILL)
        need(os.getppid() == parent)
        exec_fd, gate_fd, ready_fd = _map_fds(manifest_fd, lease_fd, listener_fd, exec_fd, gate_fd, ready_fd)
        # Child output cannot disclose inherited private manifest material.
        null = os.open("/dev/null", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        st = os.fstat(null)
        need(stat.S_ISCHR(st.st_mode) and (os.major(st.st_rdev), os.minor(st.st_rdev)) == (1, 3))
        for fd in (0, 1, 2):
            os.dup2(null, fd, inheritable=True)
        if null > 2:
            os.close(null)
        _byte(gate_fd, b"A", deadline)  # no untrusted exec before cgroup attach
        _drop(parent)
        _child_access(plan, views, exec_fd)
        _write_byte(ready_fd, b"R")    # collector can now observe final credentials
        _byte(gate_fd, b"G", deadline)  # only after independently verified capture
        os.close(gate_fd); os.close(ready_fd)
        # Exact pinned ELF FD; never search PATH or reopen a mutable name.
        _verify_executable(exec_fd, plan, exec_proof, deadline=deadline)
        need(os.execve in os.supports_fd)
        os.execve(exec_fd, [CHILD, "-manifest-fd=3", "-lease-fd=4", "-listener-fd=5"], {"LANG": "C", "GOMAXPROCS": "2"})
        # execve cannot return successfully; never fall through
    except BaseException:
        pass
    os._exit(78)


def _write_manifest(fd, raw, deadline):
    os.set_blocking(fd, False)
    offset = 0
    while offset < len(raw):
        need(bool(select.select([], [fd], [], _remaining(deadline))[1]))
        try: count = os.write(fd, raw[offset:])
        except BlockingIOError: continue
        need(count > 0)
        offset += count


class LinuxGuest:
    """Actual guarded guest primitives. Not a standalone executable.

    Requires reviewed collector/provisioner integration before invocation.
    The host owns the VM/physical fence; no method releases it.
    """
    def __init__(self, *, nonce, expected_plan_sha, proof, observer):
        from guest_observer_binding import BlockedObserverBinding
        # Exact live lab reader binding is mandatory even before local gate.
        # No mock callback/subclass/legacy fallback can create a LinuxGuest.
        need(type(self) is LinuxGuest and type(observer) is BlockedObserverBinding
             and observer.state=="idle" and type(proof) is Preflight
             and observer.spec.plan.nonce==nonce and observer.spec.plan.digest==expected_plan_sha
             and observer.binds(observer.spec.plan,proof.owner,proof))
        self.observer=observer
        self._fds = []
        self._sockets = []
        self.pid = None
        self.pidfd = None
        self.reaped = None
        self.reaped_tree = {}
        self.phase = "admission"
        self.poisoned = False
        # First reject non-root/non-QEMU without any mutation.
        dmi, boot, instance = _guest_strings()
        # First-bootstrap IID and reused/unknown boot must refuse before any
        # run directory, binary, cgroup or child operation. Prior boot is an
        # independently verified actual host receipt, never inferred locally.
        need(nonzero(nonce,HEX32) and nonzero(dmi,UUID) and nonzero(boot,UUID)
             and instance=="mounvix-r1-plan-"+nonce+"-dedicated-r1"
             and type(proof) is Preflight and proof.boot_transition_verified is True
             and nonzero(proof.prior_boot_id,UUID) and boot!=proof.prior_boot_id
             and type(proof.owner) is Owner and proof.owner.checked().boot_id==boot)
        try:
            rootfd = self._own(os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
            self.rootfd = rootfd
            _traversal_dir(rootfd)
            self.runfd = self._own(os.open(nonce, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=rootfd))
            _traversal_dir(self.runfd)
            self.metafd = self._own(os.open("meta", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.runfd))
            _private_dir(self.metafd)
            _, raw = _private_file(self.metafd, "plan.json", PLAN_MAX)
            self.plan = checked_plan(raw, expected_plan_sha, nonce)
            need((dmi, boot, instance) == (self.plan.dmi_uuid, self.plan.boot_id, self.plan.instance_id))
            self.cgfd = self._own(os.open(self.plan.cgroup, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
            self.proof = proof
            self.owner = _owner(self.plan, self.cgfd)
            need(self.observer.binds(self.plan,self.owner,proof))
            admit(self.plan, self._local(), proof, now_ns=time.monotonic_ns())
            from linux_observation import parse_cgroup_procs, parse_cgroup_events
            need(parse_cgroup_procs(_cgroup_read(self.cgfd, "cgroup.procs")) == ())
            need(parse_cgroup_events(_cgroup_read(self.cgfd, "cgroup.events")) == (False, False))
            self.execfd, binary = _private_file(self.runfd, CHILD, BIN_MAX, executable=True,
                                                plan=self.plan, exec_proof=proof.executable)
            self._own(self.execfd)
            need(len(binary) == self.plan.binary_size and hashlib.sha256(binary).hexdigest() == self.plan.binary_sha)
            _, self.cert = _private_file(self.metafd, "tls-cert.pem", 16384)
            _, self.private_key = _private_file(self.metafd, "tls-key.pem", 16384)
            self.phase = "admitted"
        except BaseException:
            self.close_owned()
            raise Refused("guest admission unavailable") from None

    def _own(self, fd):
        self._fds.append(fd)
        return fd

    def _close(self, fd):
        self._fds.remove(fd)
        os.close(fd)

    def close_owned(self):
        # Closing local handles is not physical fence release.
        if hasattr(self,"observer"):
            self.observer.hold()
        for sock in self._sockets:
            try: sock.close()
            except OSError: pass
        self._sockets.clear()
        for fd in self._fds:
            try: os.close(fd)
            except OSError: pass
        self._fds.clear()

    def _local(self):
        dmi, boot, instance = _guest_strings()
        _traversal_dir(self.rootfd)
        _traversal_dir(self.runfd)
        _private_dir(self.metafd)
        for path, fd in ((ROOT, self.rootfd), (self.plan.run_dir, self.runfd),
                         (self.plan.run_dir + "/meta", self.metafd)):
            observed, pinned = os.lstat(path), os.fstat(fd)
            need(stat.S_ISDIR(observed.st_mode) and (observed.st_dev, observed.st_ino) == (pinned.st_dev, pinned.st_ino))
        return LocalIdentity(dmi, boot, instance, _owner(self.plan, self.cgfd), True,
                             os.listdir("/sys/class/net") == ["lo"], True)

    def revalidate(self):
        need(not self.poisoned and self.observer.binds(self.plan,self.owner,self.proof))
        local = self._local()
        need(local.owner == self.owner)
        _match_plan(self.plan, local, self.proof)
        # The path still names the exact pinned nondelegated cgroup.
        st = os.lstat(self.plan.cgroup)
        need(stat.S_ISDIR(st.st_mode) and st.st_ino == self.owner.cgroup_inode
             and (os.major(st.st_dev), os.minor(st.st_dev)) == self.owner.cgroup_device
             and st.st_uid == st.st_gid == 0 and st.st_mode & 0o022 == 0)

    def refresh_preflight(self, proof):
        """Refresh independent evidence before any child or cgroup mutation."""
        need(self.phase == "admitted" and self.pid is None)
        admit(self.plan, self._local(), proof, now_ns=time.monotonic_ns())
        need(proof.owner == self.owner and proof.volumes == self.proof.volumes
             and proof.content == self.proof.content and proof.executable == self.proof.executable)
        need(self.observer.refresh_preflight(proof) is True)
        self.proof = proof

    def launch_blocked(self):
        """Create trusted stub blocked before cgroup placement/drop/exec."""
        need(self.pid is None and self.phase == "admitted" and self.observer.state=="idle")
        self.revalidate()
        admit(self.plan, self._local(), self.proof, now_ns=time.monotonic_ns())
        from linux_observation import parse_cgroup_procs, parse_cgroup_events
        need(parse_cgroup_procs(_cgroup_read(self.cgfd, "cgroup.procs")) == ()
             and parse_cgroup_events(_cgroup_read(self.cgfd, "cgroup.events")) == (False, False))
        parent = os.getpid()
        deadline = time.monotonic_ns() + START_NS
        self.key = secrets.token_bytes(32)
        self.manifest = manifest_bytes(self.plan, parent, self.key, self.cert, self.private_key)
        r, w = os.pipe2(os.O_CLOEXEC); self._own(r); self._own(w)
        gr, gw = os.pipe2(os.O_CLOEXEC); self._own(gr); self._own(gw)
        rr, rw = os.pipe2(os.O_CLOEXEC); self._own(rr); self._own(rw)
        peer, child_lease = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self._sockets.extend((peer, child_lease))
        # Kernel per-packet sender identity, on parent receive side only.
        # Enable before fork/any child lease packet; child's wire unchanged.
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        need(peer.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1)
        try:
            origin=self.observer.observe_origin(peer,child_lease)
            # Exact original witness must name this actual pair before fork.
            need(origin is self.observer.origin and origin.lease.parent_fd==peer.fileno()
                 and origin.lease.parent_inode==os.fstat(peer.fileno()).st_ino
                 and origin.lease.child_inode==os.fstat(child_lease.fileno()).st_ino
                 and origin.lease.parent_passcred is True
                 and peer.getsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED)==1
                 and child_lease.getsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED)==0)
            admit(self.plan,self._local(),self.proof,now_ns=time.monotonic_ns())
            need(time.monotonic_ns()<min(deadline,self.observer.spec.wire_stop_ns))
        except BaseException:
            self.poisoned=True
            self.observer.hold()
            self.close_owned()
            raise Refused("original observer gate unavailable before fork") from None
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sockets.append(listener)
        listener.bind(("127.0.0.1", 0)); listener.listen(8)
        self.endpoint = Endpoint(os.fstat(listener.fileno()).st_ino, listener.getsockname()[1],
                                 "127.0.0.1", self.owner.net_ns, os.fstat(child_lease.fileno()).st_ino).checked()
        # Recheck the same original pair and independently current policy
        # after listener creation. Never retimestamp the creator receipt.
        try:
            need(self.observer.origin is origin and self.observer.confirm_prefork(self.endpoint) is True
                 and origin.lease.parent_fd==peer.fileno()
                 and origin.lease.parent_inode==os.fstat(peer.fileno()).st_ino
                 and origin.lease.child_inode==os.fstat(child_lease.fileno()).st_ino)
            admit(self.plan,self._local(),self.proof,now_ns=time.monotonic_ns())
            need(time.monotonic_ns()<min(deadline,self.observer.spec.wire_stop_ns))
        except BaseException:
            self.poisoned=True
            self.observer.hold()
            self.close_owned()
            raise Refused("current observer gate unavailable before fork") from None
        # No subreaper or fork before the exact original creator witness.
        _prctl(36, 1)  # PR_SET_CHILD_SUBREAPER; standalone guest supervisor only
        pid = os.fork()
        if pid == 0:
            _child(parent, self.plan, self.proof.volumes, self.execfd, r, child_lease.fileno(), listener.fileno(), gr, rw, deadline, self.proof.executable)
        self.pid = pid
        self.pidfd = self._own(os.pidfd_open(pid, 0))
        for fd in (r, gr, rw): self._close(fd)
        for sock in (child_lease, listener):
            self._sockets.remove(sock); sock.close()
        self.peer, self.manifest_w, self.gate_w, self.ready_r = peer, w, gw, rr
        self.deadline = deadline
        self.phase = "blocked"
        return pid, self.endpoint

    def attach_and_wait_drop(self):
        """Place exact trusted stub, verify membership, then permit drop."""
        self.revalidate()
        from linux_observation import parse_cgroup_procs, parse_cgroup_membership, parse_proc_stat, parse_status
        need(self.phase == "blocked" and self.pid and self.pidfd is not None)
        leader = parse_proc_stat(_small(f"/proc/{self.pid}/stat")).process()
        need(leader.pid == self.pid)
        _pwrite_control(self.cgfd, "cgroup.procs", f"{self.pid}\n".encode("ascii"))
        need(parse_cgroup_procs(_cgroup_read(self.cgfd, "cgroup.procs")) == (self.pid,))
        need(parse_cgroup_membership(_small(f"/proc/{self.pid}/cgroup")) == self.plan.membership)
        _write_byte(self.gate_w, b"A")
        _byte(self.ready_r, b"R", self.deadline)
        self._close(self.ready_r)
        need(parse_proc_stat(_small(f"/proc/{self.pid}/stat")).process() == leader)
        need(parse_status(_small(f"/proc/{self.pid}/status", 65536)).credentials() == Credentials(UID, GID, (), (0, 0, 0, 0, 0), True))
        self.leader = leader
        self.phase = "dropped"
        return leader

    def exec_after_capture(self, capture):
        """Independent collector must bind exact child, credentials and FDs."""
        self.revalidate()
        need(self.phase == "dropped" and type(capture) is Capture and capture.checked().owner == self.owner)
        need(capture.leader == self.leader and capture.endpoint == self.endpoint
             and capture.credentials == Credentials(UID, GID, (), (0, 0, 0, 0, 0), True))
        need(capture.volumes == tuple(v.volume for v in self.proof.volumes) and capture.content == self.proof.content)
        _verify_executable(self.execfd, self.plan, self.proof.executable, deadline=self.deadline)
        try:
            from guest_observer_binding import BlockedObserverBinding,MAX_AGE_NS
            need(type(getattr(self,"observer",None)) is BlockedObserverBinding
                 and self.observer.binds(self.plan,self.owner,self.proof)
                 and self.observer.authorize_go(capture,self.leader,self.endpoint) is True)
            now=time.monotonic_ns()
            need(now<min(self.deadline,self.observer.spec.wire_stop_ns)
                 and 0<=now-self.observer.sample.observed_ns<=MAX_AGE_NS)
        except BaseException:
            self.poisoned=True
            if hasattr(self,"observer"): self.observer.hold()
            raise Refused("mandatory current blocked observer refused GO") from None
        _write_byte(self.gate_w, b"G")
        self._close(self.gate_w)
        _write_manifest(self.manifest_w, self.manifest, min(self.deadline, time.monotonic_ns() + TRANSITION_NS))
        self._close(self.manifest_w)
        self.manifest = b""
        self.private_key = b""
        self.capture = capture
        self.phase = "executed"
        return self.peer, self.key

    def _members(self, observation):
        self.revalidate()
        from linux_observation import parse_cgroup_procs, parse_cgroup_membership, parse_proc_stat
        need(type(observation) is Observation and observation.complete is True
             and observation.owner == self.owner and observation.nondelegated is True
             and observation.migration_blocked is True and observation.device_acl_exact is True
             and type(observation.observed_ns) is int
             and 0 <= time.monotonic_ns() - observation.observed_ns <= 250_000_000)
        need(type(observation.volumes) is tuple and len(observation.volumes) == 2)
        for actual, expected in zip(observation.volumes, self.proof.volumes):
            need(type(actual) is VolumeView and actual.checked().volume == expected.volume)
        members = process_set(observation.members)
        tracked = process_set(observation.tracked)
        reaped = process_set(observation.reaped)
        need(members <= tracked and reaped <= tracked and not members & reaped
             and observation.populated is bool(members)
             and self.owner.supervisor not in tracked)
        pids = parse_cgroup_procs(_cgroup_read(self.cgfd, "cgroup.procs"))
        need(set(pids) == {p.pid for p in members})
        # The guest harness contract excludes nested/delegated cgroups.
        for name in os.listdir(self.cgfd):
            need(not stat.S_ISDIR(os.stat(name, dir_fd=self.cgfd, follow_symlinks=False).st_mode))
        for p in members:
            need(parse_proc_stat(_small(f"/proc/{p.pid}/stat")).process() == p
                 and parse_cgroup_membership(_small(f"/proc/{p.pid}/cgroup")) == self.plan.membership)
        return members

    def verify_child_exec(self):
        """Live pinned ELF, credentials and membership; no new authority."""
        self.revalidate()
        need(self.phase == "executed" and self.reaped is None)
        from linux_observation import parse_proc_stat, parse_status, parse_ns_link, parse_cgroup_membership
        need(parse_proc_stat(_small(f"/proc/{self.pid}/stat")).process() == self.leader)
        st = os.stat(f"/proc/{self.pid}/exe")
        expected = os.fstat(self.execfd)
        need((st.st_dev, st.st_ino) == (expected.st_dev, expected.st_ino))
        need(parse_status(_small(f"/proc/{self.pid}/status", 65536)).credentials() == self.capture.credentials)
        for kind, expected_ns in (("mnt", self.owner.mount_ns), ("net", self.owner.net_ns), ("pid", self.owner.pid_ns)):
            need(parse_ns_link(os.readlink(f"/proc/{self.pid}/ns/{kind}").encode("ascii"), kind) == expected_ns)
        need(parse_cgroup_membership(_small(f"/proc/{self.pid}/cgroup")) == self.plan.membership)
        return True

    def term_leader(self, observation):
        """Explicit graceful request, only on exact owned pidfd."""
        need(self.verify_child_exec() and self._members(observation) == {self.leader})
        need(self.pidfd is not None and self.reaped is None)
        signal.pidfd_send_signal(self.pidfd, signal.SIGTERM)

    def kill_tree(self, observation):
        """Explicit escalation only on exact pinned known cgroup membership."""
        need(bool(self._members(observation)))
        _pwrite_control(self.cgfd, "cgroup.kill", b"1\n")
        # Never a release or a claim that the tree actually died.

    def poll_leader(self):
        need(self.pid is not None)
        if self.reaped is None:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                need(pid == self.pid)
                self.reaped = status
                need(hasattr(self, "leader"))
                self.reaped_tree[pid] = self.leader
        return self.reaped

    def populated(self):
        self.revalidate()
        from linux_observation import parse_cgroup_events
        return parse_cgroup_events(_cgroup_read(self.cgfd, "cgroup.events"))[0]

    def reap_known(self, tracked):
        # Standalone subreaper only, never infer an unobserved descendant's
        # identity after wait. Unknown child => quarantine, not eligible.
        need(self.pid is not None and hasattr(self, "leader"))
        known = {p.pid: p for p in process_set(tracked)}
        need(known.get(self.pid) == self.leader)
        for _ in range(64):
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if pid == 0:
                break
            if pid not in known or pid in self.reaped_tree:
                self.poisoned = True
                raise Refused("guest reap uncertain")
            self.reaped_tree[pid] = known[pid]
            if pid == self.pid:
                self.reaped = status
        return tuple(sorted(self.reaped_tree.values()))

    # Leader/cgroup wait alone is not complete proof. The actual collector
    # must independently reconcile tracked/reaped identities, FD/listener
    # absence and raw+tree receipts. No cleanup/release API is provided.

    def revoke_lease(self):
        # Disconnect is uncertainty, not a drain acknowledgement.
        if self.peer in self._sockets:
            self._sockets.remove(self.peer)
            self.peer.close()


class LaunchLifecycle:
    """Bounded orchestration contract, no implicit release or wire adapter.

    LinuxGuest implements exact launch and process primitives. A separately
    reviewed collector supplies capture/current observations, and a reviewed
    real wire/draining adapter must consume the returned peer and lease key.
    The separate kind-aware lab controller must mark a fresh owner stop
    before TERM and verify retained-fence drain after listener absence.
    No substitute permissive callback here.
    A host-side hard deadline remains mandatory for stalled kernel/collector.
    """
    def __init__(self, backend, clock=time.monotonic_ns):
        self.backend = backend
        self.clock = clock
        self.state = "idle"
        self.last = -1
        self.deadline = 0
        self.capture = None
        self.clean_wire = False
        self.receipt = None

    @property
    def fence_held(self):
        return True

    def now(self):
        t = self.clock()
        need(type(t) is int and t >= 0 and t >= self.last)
        self.last = t
        return t

    def quarantine(self):
        self.state = "quarantined"
        self.clean_wire = False
        self.receipt = None

    def launch(self, collect_capture):
        need(self.state == "idle" and callable(collect_capture))
        try:
            self.deadline = self.now() + START_NS
            pid, endpoint = self.backend.launch_blocked()
            leader = self.backend.attach_and_wait_drop()
            need(type(leader) is Process and leader.pid == pid)
            capture = collect_capture(leader, endpoint)
            need(type(capture) is Capture and capture.checked().leader == leader and capture.endpoint == endpoint)
            need(self.now() < self.deadline)
            peer, key = self.backend.exec_after_capture(capture)
            need(self.now() < self.deadline and type(key) is bytes and len(key) == 32 and any(key))
            self.capture = capture
            self.state = "launched-not-serving"
            self.deadline = self.now() + RUN_NS
            return peer, key
        except BaseException:
            self.quarantine()
            # Do not terminate an uncertain PID or release volumes. Closing
            # local launch pipes prevents a blocked stub from being released.
            self.backend.close_owned()
            raise Refused("guest launch uncertain") from None

    def graceful_stop(self, observation):
        need(self.state == "launched-not-serving")
        try:
            need(self.now() < self.deadline)
            self.backend.term_leader(observation)
            self.state = "draining"
            self.deadline = min(self.deadline, self.now() + DRAIN_NS)
        except Exception:
            self.quarantine()
            raise Refused("guest graceful stop uncertain") from None

    def advisory_ack(self, clean):
        # Only the reviewed wire adapter may report an actual app ACK.
        # This Boolean is not a kernel receipt or permission to release.
        if self.state != "draining" or type(clean) is not bool:
            return False
        try:
            need(self.now() < self.deadline)
            if not clean:
                self.quarantine()
                return False
            self.clean_wire = True
            self.state = "reconciling"
            return True
        except Exception:
            self.quarantine()
            return False

    def revoke(self):
        if self.state not in ("launched-not-serving", "draining"):
            return False
        try:
            self.backend.revoke_lease()
            self.clean_wire = False
            now = self.now()
            need(now < self.deadline)
            self.state = "reconciling"
            self.deadline = min(self.deadline, now + DRAIN_NS)
            return True
        except Exception:
            self.quarantine()
            return False

    def escalate_if_expired(self, observation):
        if self.state not in ("launched-not-serving", "draining", "reconciling"):
            return False
        try:
            if self.now() < self.deadline:
                return False
            # Actual backend verifies fresh exact cgroup membership before
            # using cgroup.kill. Missing/unknown identity refuses escalation;
            # host may stop only its exact owned VM, retaining its disks.
            self.backend.kill_tree(observation)
            self.quarantine()
            return True
        except Exception:
            self.quarantine()
            return False

    def advisory_historical_reconciliation(self,receipt,proof,generation,witness):
        # Actual-lab controller only; no legacy obs.content fallback.
        # The shared receipt helper below remains for pure fixtures.
        if self.state!="reconciling":
            return False
        try:
            from fence import HeldGeneration, HoldWitness, HistoricalContentProof
            need(type(generation) is HeldGeneration and type(proof) is HistoricalContentProof
                 and type(witness) is HoldWitness and type(receipt) is EligibilityReceipt
                 and generation.checked(self.capture)==generation
                 and proof.checked(self.capture,generation)==proof
                 and witness.checked(self.capture,generation,self.now())==witness
                 and receipt.historical==proof and receipt.hold_witness==witness
                 and receipt.final_content==proof.receipts)
            return self.advisory_reconciliation(receipt)
        except Exception:
            self.quarantine()
            return False

    def advisory_reconciliation(self, receipt):
        if self.state != "reconciling":
            return False
        try:
            need(type(receipt) is EligibilityReceipt and receipt.capture == self.capture
                 and 0 < receipt.first_sequence < receipt.final_sequence
                 and 0 < receipt.observed_ns - receipt.first_observed_ns <= 250_000_000
                 and 0 <= self.now() - receipt.observed_ns <= 250_000_000
                 and self.capture.leader in process_set(receipt.reaped)
                 and receipt.final_content == self.capture.content
                 and self.backend.populated() is False)
            # Even an independently built receipt is advisory; no physical
            # release, destroy or cleanup operation is implemented.
            self.receipt = receipt
            self.state = "reconciled-advisory"
            return True
        except Exception:
            self.quarantine()
            return False
