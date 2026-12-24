"""Bounded parsers and observation assembly for supplied disposable-guest bytes.

No kernel reads, filesystem opens, device ioctl, signals, VM actions or release.
A real independently fenced collector must supply complete, freshly captured
inventories and trusted policy/reap evidence. Parse success is not authority.
"""
from dataclasses import dataclass
import ipaddress
import posixpath
import re
import stat

from fence import (
    Capture, ContentReceipt, Credentials, Endpoint, MAX_PROCESSES, Observation, Owner, Process,
    Volume, VolumeView, number, pair, process_set, require,
)

MAX_MOUNTINFO = 256 << 10
MAX_PROC = 256
MAX_FDS = 256
MAX_TOTAL_FDS = 4096
MAX_TOTAL_BYTES = 16 << 20
MAX_LINES = 2048
MAX_FIELD = 4096
MAX_SMALL = 64 << 10


def text_lines(raw, limit=MAX_SMALL, empty=False):
    require(type(raw) is bytes and len(raw) <= limit)
    if empty and raw == b"":
        return ()
    require(bool(raw) and raw.endswith(b"\n") and b"\x00" not in raw and b"\r" not in raw)
    lines = raw[:-1].split(b"\n")
    require(0 < len(lines) <= MAX_LINES and all(0 < len(line) <= 8192 for line in lines))
    return tuple(lines)


def decimal(raw, lower=0, upper=(1 << 64) - 1):
    require(type(raw) is bytes and re.fullmatch(rb"0|[1-9][0-9]{0,19}", raw) is not None)
    value = int(raw)
    require(lower <= value <= upper)
    return value


def signed_decimal(raw):
    require(re.fullmatch(rb"-?(?:0|[1-9][0-9]{0,19})", raw) is not None)
    value = int(raw)
    require(-(1 << 63) <= value <= (1 << 64) - 1)


def device(raw):
    fields = raw.split(b":")
    require(len(fields) == 2)
    return tuple(decimal(x, 0, (1 << 32) - 1) for x in fields)


def unescape(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_FIELD)
    allowed = {b"040": b" ", b"011": b"\t", b"012": b"\n", b"134": b"\\"}
    out = bytearray()
    index = 0
    while index < len(raw):
        if raw[index] != 92:
            out.append(raw[index])
            index += 1
        else:
            code = raw[index + 1:index + 4]
            require(code in allowed)
            out.extend(allowed[code])
            index += 4
    try:
        return bytes(out).decode("utf-8", "strict")
    except UnicodeError:
        require(False)


def absolute(path):
    require(type(path) is str and 0 < len(path) <= MAX_FIELD and "\0" not in path
            and path.startswith("/") and not path.startswith("//") and posixpath.normpath(path) == path)
    return path


def opts(raw):
    fields = tuple(raw.split(b","))
    require(0 < len(fields) <= 128 and all(x and len(x) <= MAX_FIELD for x in fields)
            and len(fields) == len(set(fields)))
    require(not (b"ro" in fields and b"rw" in fields))
    return fields


@dataclass(frozen=True, slots=True)
class MountRecord:
    mount_id: int
    parent_id: int
    device: tuple
    root: str
    point: str
    mount_options: tuple
    optional: tuple
    fs_type: str
    source: str
    super_options: tuple

    @property
    def private(self):
        return not any(x.startswith((b"shared:", b"master:", b"propagate_from:")) for x in self.optional)


def parse_mountinfo(raw):
    result = []
    ids = set()
    for line in text_lines(raw, MAX_MOUNTINFO):
        fields = line.split(b" ")
        require(all(fields) and len(fields) >= 10 and fields.count(b"-") == 1)
        sep = fields.index(b"-")
        require(sep >= 6 and len(fields) == sep + 4)
        mid, parent = decimal(fields[0], 1), decimal(fields[1], 1)
        require(mid not in ids)
        ids.add(mid)
        optional = tuple(fields[6:sep])
        require(len(optional) <= 32 and len(optional) == len(set(optional))
                and all(x == b"unbindable" or re.fullmatch(rb"(?:shared|master|propagate_from):[1-9][0-9]{0,19}", x)
                        for x in optional))
        fs = fields[sep + 1]
        require(re.fullmatch(rb"[A-Za-z0-9_.-]{1,64}", fs) is not None)
        mo, so = opts(fields[5]), opts(fields[sep + 3])
        require((b"ro" in mo or b"rw" in mo) and (b"ro" in so or b"rw" in so))
        result.append(MountRecord(mid, parent, device(fields[2]), absolute(unescape(fields[3])),
                                  absolute(unescape(fields[4])), mo, optional, fs.decode("ascii"),
                                  unescape(fields[sep + 2]), so))
    return tuple(result)


@dataclass(frozen=True, slots=True, order=True)
class PidStamp:
    pid: int
    start_ticks: int

    def process(self):
        return Process(self.pid, self.start_ticks).checked()


def parse_proc_stat(raw):
    # comm can contain ')' and even newlines. The LAST ") " delimits the
    # comm; all suffix fields after state are numeric, never a guess at field22.
    require(type(raw) is bytes and 0 < len(raw) <= 8192 and raw.endswith(b"\n") and b"\0" not in raw)
    start, end = raw.find(b" ("), raw.rfind(b") ")
    require(start > 0 and end >= start + 2)
    pid = decimal(raw[:start], 1, (1 << 31) - 1)
    suffix = raw[end + 2:-1]
    require(b"\n" not in suffix and b"\r" not in suffix)
    fields = suffix.split(b" ")
    require(20 <= len(fields) <= 64 and fields[0] in tuple(bytes([x]) for x in b"RSDZTWtXxKWPIN"))
    for x in fields[1:]:
        signed_decimal(x)
    return PidStamp(pid, decimal(fields[19], 1))


def required_keys(raw, keys):
    found = {}
    for line in text_lines(raw):
        key, sep, value = line.partition(b":")
        require(bool(sep) and 0 < len(key) <= 128)
        if key in keys:
            require(key not in found)
            found[key] = value.strip(b" \t")
    require(set(found) == set(keys))
    return found


@dataclass(frozen=True, slots=True)
class Status:
    pid: int
    tgid: int
    uid: tuple
    gid: tuple
    groups: tuple
    caps: tuple
    nnp: bool

    def credentials(self):
        require(len(set(self.uid)) == 1 and len(set(self.gid)) == 1)
        return Credentials(self.uid[0], self.gid[0], self.groups, self.caps, self.nnp).checked()


def parse_status(raw):
    cap_keys = (b"CapInh", b"CapPrm", b"CapEff", b"CapBnd", b"CapAmb")
    keys = (b"Pid", b"Tgid", b"Uid", b"Gid", b"Groups", *cap_keys, b"NoNewPrivs")
    vals = required_keys(raw, keys)
    uid = tuple(decimal(x, 0, (1 << 32) - 2) for x in vals[b"Uid"].split())
    gid = tuple(decimal(x, 0, (1 << 32) - 2) for x in vals[b"Gid"].split())
    groups = tuple(decimal(x, 0, (1 << 32) - 2) for x in vals[b"Groups"].split())
    require(len(uid) == len(gid) == 4 and len(groups) <= 64 and len(set(groups)) == len(groups))
    require(all(re.fullmatch(rb"[0-9a-f]{16}", vals[k]) for k in cap_keys))
    caps = tuple(int(vals[k], 16) for k in cap_keys)
    require(vals[b"NoNewPrivs"] in (b"0", b"1"))
    return Status(decimal(vals[b"Pid"], 1, (1 << 31) - 1), decimal(vals[b"Tgid"], 1, (1 << 31) - 1),
                  uid, gid, groups, caps, vals[b"NoNewPrivs"] == b"1")


def parse_ns_link(raw, kind):
    require(kind in ("mnt", "net", "pid", "user") and type(raw) is bytes and len(raw) <= 64)
    prefix = kind.encode("ascii") + b":["
    require(raw.startswith(prefix) and raw.endswith(b"]"))
    return decimal(raw[len(prefix):-1], 1)


INITIAL_ID_MAP = ((0, 0, (1 << 32)-1),)


def parse_id_map(raw):
    """Exact bounded mapping; relevant supervisor/child must use INITIAL_ID_MAP."""
    result = []
    for line in text_lines(raw, 4096, empty=True):
        fields = line.split()
        require(len(fields) == 3 and len(result) < 32)
        a, b, count = (decimal(x, 0, (1 << 32)-1) for x in fields)
        require(count > 0 and a + count <= (1 << 32)-1 and b + count <= (1 << 32)-1)
        for x, y, n in result:
            require((a + count <= x or x + n <= a) and (b + count <= y or y + n <= b))
        result.append((a, b, count))
    return tuple(result)


def parse_cgroup_procs(raw):
    pids = tuple(decimal(line, 1, (1 << 31) - 1) for line in text_lines(raw, 8192, empty=True))
    require(len(pids) <= MAX_PROCESSES and len(set(pids)) == len(pids))
    return tuple(sorted(pids))


def parse_cgroup_events(raw):
    vals = {}
    for line in text_lines(raw, 256):
        fields = line.split(b" ")
        require(len(fields) == 2 and fields[0] in (b"populated", b"frozen")
                and fields[0] not in vals and fields[1] in (b"0", b"1"))
        vals[fields[0]] = fields[1] == b"1"
    require(set(vals) == {b"populated", b"frozen"})
    return vals[b"populated"], vals[b"frozen"]


def parse_cgroup_membership(raw):
    lines = text_lines(raw, 4096)
    require(len(lines) == 1 and lines[0].startswith(b"0::"))
    try:
        return absolute(lines[0][3:].decode("utf-8", "strict"))
    except UnicodeError:
        require(False)


@dataclass(frozen=True, slots=True)
class FDInfo:
    position: int
    flags: int
    mount_id: int
    inode: int


def parse_fdinfo(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 8192)
    vals = required_keys(raw, (b"pos", b"flags", b"mnt_id", b"ino"))
    require(re.fullmatch(rb"[0-7]{1,12}", vals[b"flags"]) is not None)
    return FDInfo(decimal(vals[b"pos"]), int(vals[b"flags"], 8),
                  decimal(vals[b"mnt_id"], 1), decimal(vals[b"ino"], 1))


@dataclass(frozen=True, slots=True)
class StatMeta:
    dev: tuple
    inode: int
    mode: int
    uid: int
    gid: int
    nlink: int
    rdev: tuple

    def checked(self):
        require(pair(self.dev) and number(self.inode) and number(self.mode, 0, 0xffff)
                and number(self.uid, 0, (1 << 32)-2) and number(self.gid, 0, (1 << 32)-2)
                and number(self.nlink, 0) and pair(self.rdev)
                and stat.S_IFMT(self.mode) in (0, stat.S_IFREG, stat.S_IFDIR, stat.S_IFBLK, stat.S_IFCHR,
                                                stat.S_IFSOCK, stat.S_IFIFO, stat.S_IFLNK))
        return self


@dataclass(frozen=True, slots=True)
class BlockNode:
    path: str
    meta: StatMeta


@dataclass(frozen=True, slots=True)
class VolumeSnapshot:
    path: str
    root: StatMeta
    marker: StatMeta
    marker_bytes: bytes
    raw_path: str
    raw: StatMeta
    superblock: bytes  # exact 128 bytes from offset 1024, no actual read here
    block_ro: bytes  # independently acquired BLKROGET result: b"1\n" / b"0\n"
    uuid_target: str  # "" independently verified absent; None unknown
    uuid_meta: StatMeta | None


def ext4_uuid(raw):
    require(type(raw) is bytes and len(raw) == 128 and raw[0x38:0x3a] == b"\x53\xef")
    value = raw[0x68:0x78].hex()
    require(value != "0"*32)
    return "-".join((value[:8], value[8:12], value[12:16], value[16:20], value[20:]))


def volume_views(capture, mountinfo, snapshots, nodes, inventory_complete):
    require(type(capture) is Capture and inventory_complete is True)
    capture.checked()
    mounts = parse_mountinfo(mountinfo)
    require(all(m.private for m in mounts))
    require(type(snapshots) is tuple and len(snapshots) == len(capture.volumes)
            and type(nodes) is tuple and len(nodes) == len(capture.volumes))
    for node in nodes:
        require(type(node) is BlockNode and type(node.meta) is StatMeta and absolute(node.path).startswith("/dev/"))
        node.meta.checked()
        require(stat.S_ISBLK(node.meta.mode))
    require(len({x.path for x in nodes}) == len(nodes))
    result = []
    for expected, snap in zip(capture.volumes, snapshots):
        require(type(snap) is VolumeSnapshot and snap.path == expected.path)
        match = [m for m in mounts if m.point == snap.path]
        require(len(match) == 1)
        m = match[0]
        require(m.root == "/" and m.fs_type == "ext4" and m.source == snap.raw_path
                and all(type(x) is StatMeta for x in (snap.root, snap.marker, snap.raw)))
        for x in (snap.root, snap.marker, snap.raw):
            x.checked()
        require(stat.S_ISDIR(snap.root.mode) and stat.S_ISREG(snap.marker.mode) and snap.marker.nlink == 1
                and snap.root.dev == snap.marker.dev == m.device and snap.root.inode != snap.marker.inode
                and stat.S_ISBLK(snap.raw.mode) and snap.raw.rdev == m.device
                and snap.raw.uid == 0 and snap.raw.gid == capture.credentials.gid
                and stat.S_IMODE(snap.raw.mode) == 0o440)
        if expected is capture.volumes[0]:
            require(snap.root.uid == capture.credentials.uid and snap.root.gid == capture.credentials.gid
                    and stat.S_IMODE(snap.root.mode) == 0o700)
        require(type(snap.marker_bytes) is bytes and 32 <= len(snap.marker_bytes) <= 65
                and type(snap.block_ro) is bytes and snap.block_ro in (b"0\n", b"1\n"))
        try:
            marker = snap.marker_bytes.removesuffix(b"\n").decode("ascii", "strict")
        except UnicodeError:
            require(False)
        alias = tuple(sorted(x.path for x in nodes if x.meta.rdev == m.device))
        require(any(x.path == snap.raw_path and x.meta == snap.raw for x in nodes))
        require(type(snap.uuid_target) is str
                and ((snap.uuid_target == "" and snap.uuid_meta is None)
                     or (snap.uuid_target == snap.raw_path and type(snap.uuid_meta) is StatMeta
                         and snap.uuid_meta.checked() == snap.raw)))
        volume = Volume(snap.path, ext4_uuid(snap.superblock), marker, m.mount_id, m.device,
                        snap.root.inode, snap.marker.inode, snap.raw.dev, snap.raw.inode, snap.raw_path)
        view = VolumeView(volume, b"ro" in m.mount_options, b"ro" in m.super_options,
                          snap.block_ro == b"1\n", m.private, tuple(x.mount_id for x in mounts if x.device == m.device),
                          tuple(x.mount_id for x in mounts if x.point.startswith(snap.path + "/")),
                          alias, snap.uuid_target)
        require(view.checked().volume == expected)
        result.append(view)
    return tuple(result)


@dataclass(frozen=True, slots=True)
class FDRecord:
    number: int
    target: bytes
    info: bytes
    meta: StatMeta
    target_after: bytes
    info_after: bytes
    meta_after: StatMeta


@dataclass(frozen=True, slots=True)
class ProcSnapshot:
    stat_before: bytes
    stat_after: bytes
    status: bytes
    status_after: bytes
    namespaces: tuple  # raw mnt/net/pid/user links, captured for the same PID
    namespaces_after: tuple
    uid_map: bytes
    uid_map_after: bytes
    gid_map: bytes
    gid_map_after: bytes
    cgroup: bytes
    cgroup_after: bytes
    fd_before: tuple
    fds: tuple
    fd_after: tuple


@dataclass(frozen=True, slots=True)
class PinFD:
    """Independent supervisor fence handle; exact identity only is excluded."""
    number: int
    mount_id: int
    meta: StatMeta


@dataclass(frozen=True, slots=True)
class SnapshotBundle:
    sequence: int
    observed_ns: int
    boot_id: bytes
    mountinfo: bytes  # target supervisor namespace
    mountinfo_after: bytes
    volumes: tuple
    volumes_after: tuple
    block_nodes: tuple
    block_nodes_after: tuple
    device_inventory_complete: bool
    cgroup_path: str
    cgroup_meta: StatMeta
    cgroup_meta_after: StatMeta
    cgroup_type: bytes
    cgroup_procs: bytes
    cgroup_procs_after: bytes
    cgroup_events: bytes
    cgroup_events_after: bytes
    cgroup_children: tuple
    nondelegated: bool
    migration_blocked: bool
    device_acl_exact: bool
    pids_before: tuple
    process_records: tuple
    pids_after: tuple
    process_inventory_complete: bool
    tracked: tuple
    reaped: tuple
    pins: tuple
    tcp4: bytes
    tcp6: bytes
    tcp4_after: bytes
    tcp6_after: bytes
    unix_sockets: bytes
    unix_sockets_after: bytes
    content: tuple


def unique_numbers(value, lower, max_count):
    require(type(value) is tuple and len(value) <= max_count
            and all(number(x, lower, (1 << 31)-1) for x in value) and len(set(value)) == len(value))
    return frozenset(value)


def tcp_listeners(raw, ipv6=False):
    """Linux amd64 /proc/net/tcp{,6}, direct guest loopback fixture only."""
    lines = text_lines(raw)
    require(lines[0].split()[:4] in ([b"sl", b"local_address", b"rem_address", b"st"],
                                     [b"sl", b"local_address", b"remote_address", b"st"])
            and len(lines) <= 512)
    result = []
    seen = set()
    width = 32 if ipv6 else 8
    for line in lines[1:]:
        fields = line.split()
        require(10 <= len(fields) <= 32 and re.fullmatch(rb"[0-9]+:", fields[0]) is not None)
        for endpoint in fields[1:3]:
            halves = endpoint.split(b":")
            require(len(halves) == 2 and re.fullmatch(rb"[0-9A-Fa-f]{%d}" % width, halves[0])
                    and re.fullmatch(rb"[0-9A-Fa-f]{4}", halves[1]))
        require(re.fullmatch(rb"[0-9A-Fa-f]{2}", fields[3]) is not None)
        inode = decimal(fields[9])
        if fields[3].upper() != b"0A":
            continue
        require(inode > 0 and inode not in seen and fields[2] == b"0"*width + b":0000")
        seen.add(inode)
        addr, port = fields[1].split(b":")
        bits = bytes.fromhex(addr.decode("ascii"))
        # /proc/net/tcp6 emits 32-bit words in native (LE) order.
        address = str(ipaddress.ip_address(b"".join(bits[i:i+4][::-1] for i in range(0, len(bits), 4))))
        p = int(port, 16)
        require(p > 0)
        result.append((inode, address, p))
    return tuple(result)


def unix_socket_types(raw):
    lines = text_lines(raw)
    require(lines[0].split()[:7] == [b"Num", b"RefCount", b"Protocol", b"Flags", b"Type", b"St", b"Inode"]
            and len(lines) <= 512)
    result = {}
    for line in lines[1:]:
        fields = line.split(maxsplit=7)
        require(len(fields) in (7, 8) and re.fullmatch(rb"[0-9A-Fa-f]+:", fields[0]) is not None
                and all(re.fullmatch(rb"[0-9A-Fa-f]{8}", x) is not None for x in fields[1:4])
                and re.fullmatch(rb"[0-9A-Fa-f]{4}", fields[4]) is not None
                and re.fullmatch(rb"[0-9A-Fa-f]{2}", fields[5]) is not None)
        inode = decimal(fields[6], 1)
        require(inode not in result)
        result[inode] = (int(fields[4], 16), int(fields[5], 16))
    return result


def assemble_observation(capture, snap):
    """Strictly assemble a synthetic Observation; any unknown is rejected.

    Inputs include independent policy/complete scans and process reap evidence.
    These cannot be inferred from mere /proc text. Never reads a real host.
    """
    require(type(capture) is Capture and type(snap) is SnapshotBundle)
    capture.checked()
    require(snap.process_inventory_complete is True and snap.nondelegated is True
            and snap.migration_blocked is True and snap.device_acl_exact is True)
    views = volume_views(capture, snap.mountinfo, snap.volumes, snap.block_nodes, snap.device_inventory_complete)
    require(snap.mountinfo == snap.mountinfo_after and snap.volumes == snap.volumes_after
            and snap.block_nodes == snap.block_nodes_after
            and views == volume_views(capture, snap.mountinfo_after, snap.volumes_after,
                                      snap.block_nodes_after, snap.device_inventory_complete))
    require(type(snap.boot_id) is bytes and len(snap.boot_id) == 37 and snap.boot_id.endswith(b"\n"))
    try:
        boot = snap.boot_id[:-1].decode("ascii", "strict")
    except UnicodeError:
        require(False)
    cpath = absolute(snap.cgroup_path)
    require(cpath != "/")
    require(type(snap.cgroup_meta) is StatMeta and stat.S_ISDIR(snap.cgroup_meta.checked().mode)
            and type(snap.cgroup_meta_after) is StatMeta and snap.cgroup_meta_after.checked() == snap.cgroup_meta
            and snap.cgroup_meta.uid == 0 and not stat.S_IMODE(snap.cgroup_meta.mode) & 0o022
            and snap.cgroup_type == b"domain\n" and snap.cgroup_children == ()
            and type(snap.cgroup_children) is tuple)
    cgroup_mounts = [x for x in parse_mountinfo(snap.mountinfo) if x.fs_type == "cgroup2"]
    require(len(cgroup_mounts) == 1 and cgroup_mounts[0].root == "/"
            and cgroup_mounts[0].point == "/sys/fs/cgroup" and cgroup_mounts[0].device == snap.cgroup_meta.dev)
    cpids = frozenset(parse_cgroup_procs(snap.cgroup_procs))
    populated, frozen = parse_cgroup_events(snap.cgroup_events)
    require(populated == bool(cpids) and cpids == frozenset(parse_cgroup_procs(snap.cgroup_procs_after))
            and (populated, frozen) == parse_cgroup_events(snap.cgroup_events_after))
    pids = unique_numbers(snap.pids_before, 1, MAX_PROC)
    require(pids == unique_numbers(snap.pids_after, 1, MAX_PROC)
            and type(snap.process_records) is tuple and len(snap.process_records) == len(pids))
    tracked, reaped = process_set(snap.tracked), process_set(snap.reaped)
    require(capture.leader in tracked and reaped <= tracked)
    records = {}
    total_fds = 0
    total_bytes = 0
    for p in snap.process_records:
        require(type(p) is ProcSnapshot)
        raw_fields = (p.stat_before, p.stat_after, p.status, p.status_after, p.uid_map, p.uid_map_after,
                      p.gid_map, p.gid_map_after, p.cgroup, p.cgroup_after)
        require(all(type(x) is bytes for x in raw_fields))
        total_bytes += sum(map(len, raw_fields))
        require(total_bytes <= MAX_TOTAL_BYTES)
        before, after = parse_proc_stat(p.stat_before), parse_proc_stat(p.stat_after)
        require(before == after and before.pid in pids and before.pid not in records)
        status = parse_status(p.status)
        require(status.pid == status.tgid == before.pid and status == parse_status(p.status_after)
                and type(p.namespaces) is tuple and len(p.namespaces) == 4
                and type(p.namespaces_after) is tuple and p.namespaces_after == p.namespaces
                and parse_id_map(p.uid_map) == parse_id_map(p.uid_map_after)
                and parse_id_map(p.gid_map) == parse_id_map(p.gid_map_after))
        ns = tuple(parse_ns_link(x, k) for x, k in zip(p.namespaces, ("mnt", "net", "pid", "user")))
        cg = parse_cgroup_membership(p.cgroup)
        require(cg == parse_cgroup_membership(p.cgroup_after) and not cg.startswith(cpath + "/"))
        fds = unique_numbers(p.fd_before, 0, MAX_FDS)
        require(fds == unique_numbers(p.fd_after, 0, MAX_FDS)
                and type(p.fds) is tuple and len(p.fds) == len(fds))
        total_fds += len(p.fds)
        require(total_fds <= MAX_TOTAL_FDS)
        fdrows = {}
        for fd in p.fds:
            require(type(fd) is FDRecord and number(fd.number, 0, (1 << 31)-1) and fd.number in fds
                    and fd.number not in fdrows and type(fd.meta) is StatMeta and type(fd.target) is bytes
                    and 0 < len(fd.target) <= MAX_FIELD and b"\0" not in fd.target)
            require(all(type(x) is bytes for x in (fd.info, fd.info_after, fd.target_after)))
            total_bytes += sum(map(len, (fd.info, fd.info_after, fd.target, fd.target_after)))
            require(total_bytes <= MAX_TOTAL_BYTES)
            fd.meta.checked()
            if stat.S_IFMT(fd.meta.mode) == 0:
                require(fd.target.startswith(b"anon_inode:"))
            info = parse_fdinfo(fd.info)
            later = parse_fdinfo(fd.info_after)
            require(info.inode == fd.meta.inode and fd.target_after == fd.target
                    and type(fd.meta_after) is StatMeta and fd.meta_after.checked() == fd.meta
                    and (later.flags, later.mount_id, later.inode) == (info.flags, info.mount_id, info.inode))
            fdrows[fd.number] = (fd, info)
        records[before.pid] = (before, status, ns, cg, fdrows, parse_id_map(p.uid_map), parse_id_map(p.gid_map))
    require(set(records) == pids and 1 in records and capture.owner.supervisor.pid in records)
    supervisor = records[capture.owner.supervisor.pid]
    outer = records[1]
    require(supervisor[1].uid == (0, 0, 0, 0) and supervisor[1].gid == (0, 0, 0, 0))
    require(supervisor[2][3] == outer[2][3]
            and supervisor[5] == supervisor[6] == outer[5] == outer[6] == INITIAL_ID_MAP)
    owner = Owner(boot, supervisor[0].process(), *supervisor[2][:3], outer[2][0], outer[2][1],
                  snap.cgroup_meta.dev, snap.cgroup_meta.inode)
    require(owner.checked() == capture.owner)
    require(cpids == {pid for pid, row in records.items() if row[3] == cpath}
            and capture.owner.supervisor.pid not in cpids and 1 not in cpids)
    members = tuple(sorted(records[pid][0].process() for pid in cpids))
    require(frozenset(members) <= tracked and not frozenset(members) & reaped)
    for p in tracked:
        if p.pid in records:
            require(records[p.pid][0].process() == p and p.pid in cpids and p not in reaped)
    leader = capture.leader if capture.leader.pid in cpids else None
    creds = records[leader.pid][1].credentials() if leader else None
    for member in members:
        row = records[member.pid]
        require(row[2] == supervisor[2] and row[1].credentials() == capture.credentials
                and row[5] == row[6] == INITIAL_ID_MAP)
    require(type(snap.pins) is tuple and len(snap.pins) <= MAX_FDS)
    pins = {}
    for p in snap.pins:
        require(type(p) is PinFD and number(p.number, 0, (1 << 31)-1) and p.number not in pins
                and number(p.mount_id) and type(p.meta) is StatMeta and p.meta.checked())
        pins[p.number] = p
    matched_pins = set()
    fd_holders, listener_owners, lease_owners = set(), set(), set()
    by_device = {v.device: v for v in capture.volumes}
    for pid, row in records.items():
        for num, (fd, info) in row[4].items():
            meta = fd.meta
            if pid == owner.supervisor.pid and num in pins:
                p = pins[num]
                require(p.meta == meta and p.mount_id == info.mount_id and info.flags & 3 == 0)
                if stat.S_ISBLK(meta.mode):
                    require(meta.rdev in by_device)
                    v = by_device[meta.rdev]
                    require(meta.dev == v.raw_node_fs and meta.inode == v.raw_node_inode
                            and fd.target == v.raw_path.encode("utf-8"))
                else:
                    require(meta.dev in by_device)
                    v = by_device[meta.dev]
                    require(info.mount_id == v.mount_id and (
                        stat.S_ISDIR(meta.mode) and meta.inode == v.root_inode and fd.target == v.path.encode("utf-8")
                        or stat.S_ISREG(meta.mode) and meta.inode == v.marker_inode
                        and fd.target == (v.path + "/.mounvix-volume-id").encode("utf-8")
                    ))
                matched_pins.add(num)
                continue
            held = meta.dev in by_device
            if held:
                require(info.mount_id == by_device[meta.dev].mount_id and info.flags & 3 == 0)
            if stat.S_ISBLK(meta.mode) and meta.rdev in by_device:
                v = by_device[meta.rdev]
                require(meta.dev == v.raw_node_fs and meta.inode == v.raw_node_inode
                        and fd.target == v.raw_path.encode("utf-8") and info.flags & 3 == 0)
                held = True
            if stat.S_ISSOCK(meta.mode):
                require(fd.target == b"socket:[%d]" % info.inode)
                if info.inode == capture.endpoint.listener_inode:
                    listener_owners.add(row[0].process())
                    held = True
                if info.inode == capture.endpoint.child_lease_inode:
                    lease_owners.add(row[0].process())
                    held = True
            if held:
                fd_holders.add(row[0].process())
    require(matched_pins == set(pins))
    listeners = tcp_listeners(snap.tcp4) + tcp_listeners(snap.tcp6, ipv6=True)
    require(set(listeners) == set(tcp_listeners(snap.tcp4_after) + tcp_listeners(snap.tcp6_after, ipv6=True)))
    expected_listener = (capture.endpoint.listener_inode, capture.endpoint.address, capture.endpoint.port)
    require(listeners in ((), (expected_listener,))
            and bool(listeners) == bool(listener_owners))
    # The listener and lease ownership are independent observations. A
    # graceful Shutdown closes the listener before the child drains its
    # lease. Only the explicit owner-marked fence state can admit that.
    endpoint = capture.endpoint if listeners else None
    lease_inode = capture.endpoint.child_lease_inode if lease_owners else None
    before_unix = unix_socket_types(snap.unix_sockets).get(capture.endpoint.child_lease_inode)
    after_unix = unix_socket_types(snap.unix_sockets_after).get(capture.endpoint.child_lease_inode)
    require(before_unix == after_unix and ((bool(lease_owners) and before_unix == (5, 3))
                                          or (not lease_owners and before_unix is None)))
    require(type(snap.content) is tuple and len(snap.content) in (0, len(capture.content)))
    for receipt, expected in zip(snap.content, capture.content):
        require(type(receipt) is ContentReceipt and receipt.checked().device == expected.device)
    return Observation(snap.sequence, snap.observed_ns, owner, views, True, populated,
                       snap.nondelegated, snap.migration_blocked, snap.device_acl_exact,
                       snap.tracked, members, snap.reaped, leader, creds, endpoint,
                       tuple(sorted(fd_holders)), tuple(sorted(listener_owners)), tuple(sorted(lease_owners)),
                       lease_inode, snap.content)
