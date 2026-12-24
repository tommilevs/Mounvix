"""Guest-only bounded read-only Linux adapter. NEVER execute on normal hosts.

No CLI/default discovery/fallback. Only a fixed independently admitted
disposable QEMU guest identity, exact root supervisor process and approved raw
nodes can enter live reads. Tests use pure helpers and fake readers.
"""
from array import array
from contextlib import contextmanager
from dataclasses import dataclass
import ctypes
import fcntl
import os
import stat
import struct
import sys

from fence import require, number, Owner, Volume
from guest_observation_reader import Budget, GuestReadSpec, RuntimeProof, CgroupRead, VolumeRead, SocketRead
from linux_observation import (
    BlockNode, FDRecord, MAX_FDS, MAX_PROC, PinFD, ProcSnapshot, StatMeta, VolumeSnapshot,
    MAX_MOUNTINFO, MAX_SMALL, parse_proc_stat, parse_ns_link, parse_mountinfo, parse_fdinfo,
    PidStamp, Status, INITIAL_ID_MAP, parse_id_map, parse_status,
)

BLKROGET = 0x125e  # Linux block ioctl _IO(0x12,94), read-only query
RAW_NAMES = ("mounvix-r1-state", "mounvix-r1-content")
DMI = ("sys", "devices", "virtual", "dmi", "id")
LO = ("sys", "devices", "virtual", "net", "lo")
# Private /dev fixture: two exact raw nodes and minimal character/special
# entries. Unknown entries or extra directories are not silently traversed.
CHAR_DEVICES = {"null": (1, 3), "zero": (1, 5), "random": (1, 8), "urandom": (1, 9)}
DEV_LINKS = {"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0",
             "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"}


def exact_line(raw, value):
    expect = value.encode("ascii")
    return type(raw) is bytes and raw in (expect, expect+b"\n")


def check_gate_values(spec, *, vendor, dmi, instance, boot, interfaces, lo_target, lo_type):
    """Pure comparator: independent hypervisor noNIC proof is still required."""
    require(type(spec) is GuestReadSpec)
    spec.checked()
    return check_exact_guest_gate(spec.dmi_uuid,spec.boot_id,spec.instance_id,vendor=vendor,dmi=dmi,
        instance=instance,boot=boot,interfaces=interfaces,lo_target=lo_target,lo_type=lo_type)


def check_exact_guest_gate(dmi_uuid,boot_id,instance_id,*,vendor,dmi,instance,boot,interfaces,lo_target,lo_type):
    require(exact_line(vendor,"QEMU") and exact_line(dmi,dmi_uuid)
            and exact_line(instance,instance_id) and exact_line(boot,boot_id)
            and interfaces == ("lo",) and type(interfaces) is tuple
            and lo_target in (b"../../devices/virtual/net/lo", b"/sys/devices/virtual/net/lo")
            and exact_line(lo_type, "772"))
    return (boot_id+"\n").encode()


def name_ok(name):
    require(type(name) is str and 0 < len(name) <= 255 and name not in (".","..")
            and "/" not in name and "\0" not in name)


def numeric_names(items, limit, lower):
    require(type(items) is tuple and len(items) <= limit)
    result = []
    for value in items:
        require(type(value) is str and value.isascii() and value.isdecimal()
                and len(value) <= 10 and (value == "0" or not value.startswith("0")))
        n = int(value)
        require(number(n, lower, (1 << 31)-1))
        result.append(n)
    require(len(set(result)) == len(result))
    return tuple(sorted(result))


def decode_dirents(raw):
    """Bounded Linux amd64 getdents64 records, independent of any actual read."""
    require(type(raw) is bytes and len(raw) <= 8192)
    result = []
    at = 0
    while at < len(raw):
        require(len(raw)-at >= 20)
        reclen = struct.unpack_from("<H",raw,at+16)[0]
        require(reclen >= 24 and reclen % 8 == 0 and at+reclen <= len(raw))
        field = raw[at+19:at+reclen]
        end = field.find(b"\0")
        require(0 < end <= 255)
        try:
            name = field[:end].decode("ascii", "strict")
        except UnicodeError:
            require(False)
        if name not in (".",".."):
            name_ok(name)
            result.append(name)
        at += reclen
    return tuple(result)


def _meta(st):
    return StatMeta((os.major(st.st_dev),os.minor(st.st_dev)),st.st_ino,st.st_mode,
                    st.st_uid,st.st_gid,st.st_nlink,(os.major(st.st_rdev),os.minor(st.st_rdev))).checked()


@dataclass(frozen=True, slots=True)
class NamespaceIdentity:
    process: PidStamp
    status: Status
    namespaces: tuple
    uid_map: tuple
    gid_map: tuple


def namespace_identity(raw_stat, raw_status, links, uid_map, gid_map):
    """Pure fixed PID identity parser; no raw/device access."""
    require(type(links) is tuple and len(links)==4)
    process=parse_proc_stat(raw_stat)
    status=parse_status(raw_status)
    require(status.pid==status.tgid==process.pid and status.uid==status.gid==(0,0,0,0))
    return NamespaceIdentity(process,status,
                             tuple(parse_ns_link(v,k) for v,k in zip(links,("mnt","net","pid","user"))),
                             parse_id_map(uid_map),parse_id_map(gid_map))


def verify_namespace_pair(spec, own, outer):
    require(type(spec) is GuestReadSpec)
    verify_owner_namespace_pair(spec.capture.owner,own,outer)


def verify_owner_namespace_pair(expected,own,outer):
    require(type(expected) is Owner and expected.checked() and type(own) is type(outer) is NamespaceIdentity)
    require(own.process.process()==expected.supervisor and outer.process.pid==1
            and own.status.pid==own.status.tgid==own.process.pid
            and outer.status.pid==outer.status.tgid==outer.process.pid
            and own.status.uid==own.status.gid==outer.status.uid==outer.status.gid==(0,0,0,0)
            and type(own.namespaces) is type(outer.namespaces) is tuple
            and len(own.namespaces)==len(outer.namespaces)==4
            and own.namespaces[:3]==(expected.mount_ns,expected.net_ns,expected.pid_ns)
            and outer.namespaces[:2]==(expected.outer_mount_ns,expected.outer_net_ns)
            and own.namespaces[0]!=outer.namespaces[0] and own.namespaces[1]!=outer.namespaces[1]
            and own.namespaces[3]==outer.namespaces[3]
            and own.uid_map==own.gid_map==outer.uid_map==outer.gid_map==INITIAL_ID_MAP)


def precheck_outer_mounts(spec,raw_mountinfo):
    """Outer PID1 must not mount/alias either exact dedicated test disk."""
    spec.checked()
    precheck_outer_volume_mounts(spec.capture.volumes,raw_mountinfo)


def precheck_outer_volume_mounts(volumes,raw_mountinfo):
    require(type(volumes) is tuple and len(volumes)==2 and all(type(v) is Volume and v.checked() for v in volumes))
    mounts=parse_mountinfo(raw_mountinfo)
    require(any(m.point=="/" for m in mounts))
    for volume in volumes:
        require(not any(m.device==volume.device or m.source==volume.raw_path
                        or m.point==volume.path or m.point.startswith(volume.path+"/")
                        for m in mounts))


def check_raw_metadata(spec,volume,meta):
    require(type(spec) is GuestReadSpec)
    check_raw_volume_metadata(spec.capture.volumes,volume,meta)


def check_raw_volume_metadata(volumes,volume,meta):
    require(type(meta) is StatMeta and any(volume is v for v in volumes))
    meta.checked()
    require(stat.S_ISBLK(meta.mode) and meta.dev==volume.raw_node_fs
            and meta.inode==volume.raw_node_inode and meta.rdev==volume.device
            and meta.uid==0 and meta.gid==20001
            and stat.S_IMODE(meta.mode)==0o440 and meta.nlink==1)


def precheck_volume_mounts(spec,raw_mountinfo):
    """Fixed private mount/RO gates before any device open."""
    spec.checked()
    precheck_private_volume_mounts(spec.capture.volumes,raw_mountinfo)


def precheck_private_volume_mounts(volumes,raw_mountinfo):
    require(type(volumes) is tuple and len(volumes)==2 and all(type(v) is Volume and v.checked() for v in volumes))
    mounts=parse_mountinfo(raw_mountinfo)
    require(all(m.private for m in mounts))
    private_dev=[x for x in mounts if x.point=="/dev"]
    require(len(private_dev)==1 and private_dev[0].fs_type=="tmpfs"
            and private_dev[0].root=="/" and private_dev[0].private
            and b"nodev" not in private_dev[0].mount_options
            and b"nodev" not in private_dev[0].super_options
            and not any(x.point.startswith("/dev/") for x in mounts))
    for volume in volumes:
        exact=[m for m in mounts if m.point==volume.path]
        require(len(exact)==1 and exact[0].mount_id==volume.mount_id and exact[0].device==volume.device
                and exact[0].source==volume.raw_path and exact[0].root=="/" and exact[0].fs_type=="ext4"
                and exact[0].private and {b"ro",b"nosuid",b"nodev",b"noexec"}<=set(exact[0].mount_options)
                and b"ro" in exact[0].super_options and sum(m.device==volume.device for m in mounts)==1
                and not any(m.point.startswith(volume.path+"/") for m in mounts)
                and private_dev[0].device==volume.raw_node_fs)


def check_marker_metadata(spec, volume, rootmeta, marker):
    """Pure exact pin check; mandatory before opening marker bytes."""
    require(type(spec) is GuestReadSpec)
    check_volume_marker_metadata(spec.capture.volumes,volume,rootmeta,marker)


def check_volume_marker_metadata(volumes,volume,rootmeta,marker):
    require(any(volume is v for v in volumes) and type(rootmeta) is StatMeta and type(marker) is StatMeta)
    rootmeta.checked()
    marker.checked()
    uid, gid = 20001, 20001
    want_root = 0o700 if volume is volumes[0] else 0o500
    require(stat.S_ISDIR(rootmeta.mode) and rootmeta.dev == volume.device
            and rootmeta.inode == volume.root_inode and rootmeta.uid == uid and rootmeta.gid == gid
            and stat.S_IMODE(rootmeta.mode) == want_root and stat.S_ISREG(marker.mode)
            and marker.dev == volume.device and marker.inode == volume.marker_inode
            and marker.inode != rootmeta.inode and marker.nlink == 1
            and marker.uid == uid and marker.gid == gid and stat.S_IMODE(marker.mode) == 0o400)


def check_marker_bytes(volume, raw):
    require(type(raw) is bytes and raw == volume.marker.encode("ascii"))


class ReadOnlyPrimitives:
    """Inert private helpers; caller must independently gate every live read."""

    def __init__(self):
        self._libc = None

    @staticmethod
    def _platform():
        # Reject the ordinary non-root Windows/WSL workspace before opening
        # any gate path. Root alone is never permission: DMI/seed/boot and
        # independent plan admission are mandatory too.
        require(sys.platform == "linux" and os.getuid() == os.geteuid() == 0
                and os.uname().machine == "x86_64")

    @contextmanager
    def _dir(self, components, budget):
        # Private internal use only; no ambient path-follow or generic public
        # file reader. Each ancestor deliberately nofollow.
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        budget.check()
        cur = os.open("/",flags)
        try:
            for item in components:
                name_ok(item)
                budget.check()
                new = os.open(item,flags,dir_fd=cur)
                os.close(cur)
                cur = new
            budget.check()
            yield cur
        finally:
            os.close(cur)

    @contextmanager
    def _subdir(self, parent, name, budget):
        name_ok(name)
        budget.check()
        fd = os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        try:
            budget.check()
            yield fd
        finally:
            os.close(fd)

    def _read_at(self, parent, name, limit, budget):
        name_ok(name)
        require(number(limit,1,MAX_MOUNTINFO))
        budget.check()
        fd = os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=parent)
        try:
            before = _meta(os.fstat(fd))
            require(stat.S_ISREG(before.mode))
            data=bytearray()
            while len(data) <= limit:
                budget.check()
                chunk=os.read(fd,min(8192,limit+1-len(data)))
                budget.check()
                if not chunk:
                    break
                data.extend(chunk)
                require(len(data) <= limit)
            require(_meta(os.fstat(fd)) == before)
            return bytes(data),before
        finally:
            os.close(fd)

    def _read(self, components, limit, budget):
        with self._dir(components[:-1],budget) as parent:
            return self._read_at(parent,components[-1],limit,budget)[0]

    def _link_at(self,parent,name,budget):
        name_ok(name)
        budget.check()
        value=os.fsencode(os.readlink(name,dir_fd=parent))
        budget.check()
        require(0 < len(value) <= 4096 and b"\0" not in value)
        return value

    def _lstat_at(self,parent,name,budget):
        name_ok(name)
        budget.check()
        value=_meta(os.stat(name,dir_fd=parent,follow_symlinks=False))
        budget.check()
        return value

    def _fd_stat(self,parent,name,budget):
        # Only the already expected pinned /proc/<pid>/fd kernel link,
        # metadata only. Never open target content through this method.
        name_ok(name)
        budget.check()
        value=_meta(os.stat(name,dir_fd=parent,follow_symlinks=True))
        budget.check()
        return value

    def _names(self,parent,limit,budget):
        # getdents64 on the already owned directory FD. os.listdir/scandir
        # can briefly duplicate a FD and then make our own /proc FD
        # enumeration self-inconsistent. Never omit that entry as "gone".
        budget.check()
        if self._libc is None:
            self._libc = ctypes.CDLL(None,use_errno=True)
            fn=self._libc.getdents64
            fn.argtypes=(ctypes.c_int,ctypes.c_void_p,ctypes.c_size_t)
            fn.restype=ctypes.c_ssize_t
        os.lseek(parent,0,os.SEEK_SET)
        buf=ctypes.create_string_buffer(8192)
        result=[]
        while True:
            budget.check()
            n=self._libc.getdents64(parent,buf,len(buf))
            budget.check()
            if n < 0:
                raise OSError(ctypes.get_errno(),"directory snapshot failed")
            if n == 0:
                break
            require(n <= len(buf))
            result.extend(decode_dirents(buf.raw[:n]))
            require(len(result) <= limit and len(set(result)) == len(result))
        return tuple(sorted(result))

    def _read_namespace_identity(self,owner,pid,budget):
        require(pid in (1,owner.supervisor.pid))
        with self._dir(("proc",str(pid)),budget) as proc:
            pin=_meta(os.fstat(proc))
            def read():
                st=self._read_at(proc,"stat",8192,budget)[0]
                status=self._read_at(proc,"status",MAX_SMALL,budget)[0]
                with self._subdir(proc,"ns",budget) as ns:
                    links=tuple(self._link_at(ns,k,budget) for k in ("mnt","net","pid","user"))
                uid,gid=(self._read_at(proc,k,4096,budget)[0] for k in ("uid_map","gid_map"))
                return namespace_identity(st,status,links,uid,gid)
            before=read()
            require(before.process.pid==pid and read()==before and _meta(os.fstat(proc))==pin)
            return before

    def _read_uuid_mapping(self,volumes,dev,volume,rawmeta,budget):
        # Optional exact UUID links only. An ENOENT on the expected mapping
        # is known absent; permission/read errors or arbitrary links refuse.
        names=self._names(dev,32,budget)
        if "disk" not in names:
            return "",None
        with self._subdir(dev,"disk",budget) as disk:
            require(self._names(disk,4,budget)==("by-uuid",))
            with self._subdir(disk,"by-uuid",budget) as uuids:
                known={v.uuid for v in volumes}
                present=self._names(uuids,4,budget)
                require(set(present)<=known)
                if volume.uuid not in present:
                    return "",None
                link_meta=self._lstat_at(uuids,volume.uuid,budget)
                require(stat.S_ISLNK(link_meta.mode))
                expected=volume.raw_path.encode()
                link=self._link_at(uuids,volume.uuid,budget)
                require(link in (expected,b"../.."+expected[4:])
                        and self._link_at(uuids,volume.uuid,budget)==link
                        and self._lstat_at(uuids,volume.uuid,budget)==link_meta
                        and self._lstat_at(dev,volume.raw_path[5:],budget)==rawmeta)
                # Resolve only known exact direct raw node, never follow an
                # arbitrary by-uuid string or open its contents.
                return volume.raw_path,rawmeta

    def _read_pinned_marker(self,volumes,root,rootmeta,volume,budget):
        name=".mounvix-volume-id"
        budget.check()
        pin=os.open(name,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root)
        try:
            meta=_meta(os.fstat(pin))
            check_volume_marker_metadata(volumes,volume,rootmeta,meta)
            require(self._lstat_at(root,name,budget)==meta and _meta(os.fstat(root))==rootmeta)
            def check_mount(fd,inode):
                with self._dir(("proc",str(os.getpid()),"fdinfo"),budget) as infos:
                    info=parse_fdinfo(self._read_at(infos,str(fd),8192,budget)[0])
                require(info.mount_id==volume.mount_id and info.inode==inode
                        and (info.flags&os.O_ACCMODE)==os.O_RDONLY)
            check_mount(root,rootmeta.inode)
            check_mount(pin,meta.inode)
            # Exact own still-pinned kernel descriptor only: never open a
            # pathname for marker data before validating expected inode/type.
            with self._dir(("proc",str(os.getpid()),"fd"),budget) as fds:
                budget.check()
                fd=os.open(str(pin),os.O_RDONLY|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fds)
                try:
                    require(_meta(os.fstat(fd))==meta)
                    check_mount(fd,meta.inode)
                    raw=os.read(fd,len(volume.marker)+1)
                    budget.check()
                    check_marker_bytes(volume,raw)
                    require(os.read(fd,1)==b"")
                    budget.check()
                    require(_meta(os.fstat(fd))==meta and self._lstat_at(root,name,budget)==meta
                            and _meta(os.fstat(root))==rootmeta)
                    return raw,meta
                finally:
                    os.close(fd)
        finally:
            os.close(pin)


class LinuxGuestReader(ReadOnlyPrimitives):
    """Fixed guest reader; no live kernel call until begin_sample() gate."""

    def __init__(self, spec):
        require(type(spec) is GuestReadSpec)
        self._spec = spec.checked()
        self._active = None
        self._proof = None
        self._pids = ()
        super().__init__()

    def _allowed(self, budget):
        require(type(budget) is Budget and budget is self._active and self._proof is not None)
        budget.check()

    def _gate(self,spec,proof,budget):
        self._platform()
        require(spec is self._spec and type(proof) is RuntimeProof
                and os.getpid() == spec.capture.owner.supervisor.pid)
        proof.checked(spec,budget)
        # Only these fixed guest-identity paths before live runtime reads.
        vendor=self._read((*DMI,"sys_vendor"),128,budget)
        dmi=self._read((*DMI,"product_uuid"),128,budget)
        instance=self._read(("var","lib","cloud","data","instance-id"),128,budget)
        boot=self._read(("proc","sys","kernel","random","boot_id"),64,budget)
        with self._dir(("sys","class","net"),budget) as parent:
            names=self._names(parent,2,budget)
            require(names == ("lo",))
            target=self._link_at(parent,"lo",budget)
        lo=self._read((*LO,"type"),16,budget)
        boot=check_gate_values(spec,vendor=vendor,dmi=dmi,instance=instance,boot=boot,
                               interfaces=names,lo_target=target,lo_type=lo)
        # Guest identity passed. Now verify the exact current root supervisor
        # process and namespaces, not a guessed or ambient PID.
        before=self._namespace_pair(budget)
        require(self._namespace_pair(budget)==before)
        proof.checked(spec,budget)
        return boot

    def begin_sample(self,spec,proof,budget):
        require(self._active is None and type(budget) is Budget)
        self._gate(spec,proof,budget)
        self._active,self._proof=budget,proof
        self._pids=()

    def end_gate(self,spec,proof,budget):
        self._allowed(budget)
        require(proof is self._proof)
        return self._gate(spec,proof,budget)

    def end_sample(self):
        # Only ephemeral adapter state, all temporary read FDs context-owned.
        self._active=self._proof=None
        self._pids=()

    def _check_owner(self,proc,budget):
        expected=self._spec.capture.owner
        require(parse_proc_stat(self._read_at(proc,"stat",8192,budget)[0]).process() == expected.supervisor)
        with self._subdir(proc,"ns",budget) as ns:
            raw=tuple(self._link_at(ns,k,budget) for k in ("mnt","net","pid"))
        got=tuple(parse_ns_link(v,k) for v,k in zip(raw,("mnt","net","pid")))
        require(got == (expected.mount_ns,expected.net_ns,expected.pid_ns))

    def _namespace_identity(self,pid,budget):
        return self._read_namespace_identity(self._spec.capture.owner,pid,budget)

    def _namespace_pair(self,budget):
        owner=self._spec.capture.owner
        own=self._namespace_identity(owner.supervisor.pid,budget)
        outer=self._namespace_identity(1,budget)
        verify_namespace_pair(self._spec,own,outer)
        return own,outer

    def _pre_raw_topology(self,budget):
        before=self._namespace_pair(budget)
        # Exact fixed PID1 mount table, not a scan of unrelated namespace FDs.
        outer=self._read(("proc","1","mountinfo"),MAX_MOUNTINFO,budget)
        precheck_outer_mounts(self._spec,outer)
        own=self.mountinfo(budget)
        precheck_volume_mounts(self._spec,own)
        require(self._namespace_pair(budget)==before
                and self._read(("proc","1","mountinfo"),MAX_MOUNTINFO,budget)==outer
                and self.mountinfo(budget)==own)
        return before,outer,own


    def mountinfo(self,budget):
        self._allowed(budget)
        with self._dir(("proc",str(self._spec.capture.owner.supervisor.pid)),budget) as proc:
            self._check_owner(proc,budget)
            raw=self._read_at(proc,"mountinfo",MAX_MOUNTINFO,budget)[0]
            self._check_owner(proc,budget)
            return raw

    def sockets(self,budget):
        self._allowed(budget)
        with self._dir(("proc",str(self._spec.capture.owner.supervisor.pid)),budget) as proc:
            self._check_owner(proc,budget)
            with self._subdir(proc,"net",budget) as net:
                out=SocketRead(*(self._read_at(net,k,MAX_SMALL,budget)[0] for k in ("tcp","tcp6","unix")))
            self._check_owner(proc,budget)
            return out

    def cgroup(self,budget):
        self._allowed(budget)
        with self._dir(("sys","fs","cgroup",self._spec.cgroup_path[1:]),budget) as parent:
            meta=_meta(os.fstat(parent))
            owner=self._spec.capture.owner
            require(meta.dev == owner.cgroup_device and meta.inode == owner.cgroup_inode)
            kind,procs,events=(self._read_at(parent,k,8192,budget)[0] for k in ("cgroup.type","cgroup.procs","cgroup.events"))
            children=[]
            for name in self._names(parent,256,budget):
                m=self._lstat_at(parent,name,budget)
                require(stat.S_ISREG(m.mode) or stat.S_ISDIR(m.mode))
                if stat.S_ISDIR(m.mode):
                    children.append(name)
            require(_meta(os.fstat(parent)) == meta)
            return CgroupRead(meta,kind,procs,events,tuple(children))

    def pids(self,budget):
        self._allowed(budget)
        with self._dir(("proc",),budget) as parent:
            # Only numeric PID names; fixed bound includes non-PID entries.
            all_names=self._names(parent,512,budget)
            selected=tuple(x for x in all_names if x.isascii() and x.isdecimal())
            result=numeric_names(selected,MAX_PROC,1)
            require(1 in result and self._spec.capture.owner.supervisor.pid in result)
            self._pids=result
            return result

    def _proc_fields(self,parent,budget):
        data=[self._read_at(parent,k,MAX_SMALL if k=="status" else 8192,budget)[0]
              for k in ("stat","status","uid_map","gid_map","cgroup")]
        with self._subdir(parent,"ns",budget) as ns:
            links=tuple(self._link_at(ns,k,budget) for k in ("mnt","net","pid","user"))
        return data,links

    def _one_fd(self,fd_dir,info_dir,num,budget):
        name=str(num)
        target=self._link_at(fd_dir,name,budget)
        meta=self._fd_stat(fd_dir,name,budget)
        info=self._read_at(info_dir,name,8192,budget)[0]
        return target,info,meta

    def proc(self,pid,budget):
        self._allowed(budget)
        require(type(pid) is int and pid in self._pids)
        with self._dir(("proc",str(pid)),budget) as parent:
            pin=_meta(os.fstat(parent))
            before,ns_before=self._proc_fields(parent,budget)
            with self._subdir(parent,"fd",budget) as fds, self._subdir(parent,"fdinfo",budget) as info:
                fd_before=numeric_names(self._names(fds,MAX_FDS,budget),MAX_FDS,0)
                data=[]
                for num in fd_before:
                    prior=self._one_fd(fds,info,num,budget)
                    after=self._one_fd(fds,info,num,budget)
                    data.append(FDRecord(num,*prior,*after))
                fd_after=numeric_names(self._names(fds,MAX_FDS,budget),MAX_FDS,0)
            after,ns_after=self._proc_fields(parent,budget)
            require(_meta(os.fstat(parent)) == pin)
            return ProcSnapshot(before[0],after[0],before[1],after[1],ns_before,ns_after,
                                before[2],after[2],before[3],after[3],before[4],after[4],
                                fd_before,tuple(data),fd_after)

    def _raw_node(self,dev,name,volume,budget):
        # Never open an unverified raw pathname for data. Pin exact inode as
        # O_PATH and independently check type/rdev/ownership/access first.
        name_ok(name)
        budget.check()
        require(self._proof.raw_child_read_approved is True and name in RAW_NAMES
                and volume.raw_path == "/dev/"+name)
        self._proof.checked(self._spec,budget)
        pin=os.open(name,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dev)
        try:
            meta=_meta(os.fstat(pin))
            check_raw_metadata(self._spec,volume,meta)
            require(meta==self._lstat_at(dev,name,budget))
            with self._dir(("proc",str(os.getpid()),"fd"),budget) as fds:
                budget.check()
                # Kernel link of our own still-open O_PATH descriptor only.
                self._proof.checked(self._spec,budget)
                raw=os.open(str(pin),os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=fds)
                try:
                    require(_meta(os.fstat(raw))==meta)
                    flag=array("i",[0])
                    budget.check()
                    fcntl.ioctl(raw,BLKROGET,flag,True)
                    budget.check()
                    require(flag[0]==1)
                    data=os.pread(raw,128,1024)
                    budget.check()
                    require(len(data)==128)
                    fcntl.ioctl(raw,BLKROGET,flag,True)
                    budget.check()
                    require(flag[0]==1 and _meta(os.fstat(raw))==meta and self._lstat_at(dev,name,budget)==meta)
                    return meta,data
                finally:
                    os.close(raw)
        finally:
            os.close(pin)

    def _uuid_map(self,dev,volume,rawmeta,budget):
        return self._read_uuid_mapping(self._spec.capture.volumes,dev,volume,rawmeta,budget)

    def _pinned_marker(self,root,rootmeta,volume,budget):
        return self._read_pinned_marker(self._spec.capture.volumes,root,rootmeta,volume,budget)

    def volumes(self,budget):
        self._allowed(budget)
        # Prove exact immutable private block presentations before any raw
        # node open, not only after the later full observation comparison.
        topology=self._pre_raw_topology(budget)
        result=[]
        nodes=[]
        with self._dir(("dev",),budget) as dev:
            names=self._names(dev,32,budget)
            require(set(RAW_NAMES)<=set(names))
            allowed=set(RAW_NAMES)|set(CHAR_DEVICES)|set(DEV_LINKS)|{"disk"}
            require(set(names)<=allowed)
            for name in names:
                if name in RAW_NAMES:
                    continue
                m=self._lstat_at(dev,name,budget)
                if name in CHAR_DEVICES:
                    require(stat.S_ISCHR(m.mode) and m.rdev==CHAR_DEVICES[name])
                elif name in DEV_LINKS:
                    require(stat.S_ISLNK(m.mode) and self._link_at(dev,name,budget)==DEV_LINKS[name].encode())
                else:
                    require(name=="disk" and stat.S_ISDIR(m.mode))
            # Both exact raw nodes and all allowed UUID aliases proven by
            # metadata only before the FIRST raw O_PATH. No unknown path IO.
            prepared=[]
            for volume in self._spec.capture.volumes:
                name=volume.raw_path[5:]
                meta=self._lstat_at(dev,name,budget)
                check_raw_metadata(self._spec,volume,meta)
                mapping=self._uuid_map(dev,volume,meta,budget)
                prepared.append((volume,name,meta,mapping))
            def check_prepared():
                self._proof.checked(self._spec,budget)
                require(self._names(dev,32,budget)==names)
                for v,n,m,mp in prepared:
                    require(self._lstat_at(dev,n,budget)==m and self._uuid_map(dev,v,m,budget)==mp)
                require(self._pre_raw_topology(budget)==topology)
                self._proof.checked(self._spec,budget)
            for volume,name,meta,mapping_before in prepared:
                check_prepared()
                raw,data=self._raw_node(dev,name,volume,budget)
                require(raw==meta)
                label=volume.path.rsplit("/",1)[1]
                nodes.append(BlockNode(volume.raw_path,raw))
                with self._dir(("run","mounvix-r1-lab",self._spec.nonce,label),budget) as root:
                    rootmeta=_meta(os.fstat(root))
                    marker,markmeta=self._pinned_marker(root,rootmeta,volume,budget)
                mapping,mapping_meta=self._uuid_map(dev,volume,raw,budget)
                require((mapping,mapping_meta)==mapping_before)
                result.append(VolumeSnapshot(volume.path,rootmeta,markmeta,marker,volume.raw_path,
                                             raw,data,b"1\n",mapping,mapping_meta))
            check_prepared()
        return VolumeRead(tuple(result),tuple(nodes))
