"""Guest-only prelaunch read-only receipt adapter; no fake Capture or child.

Inert construction, no CLI or host fallback. An independently verified
BaselineAdmission (including real external keeper/watchdog) is required.
No actual adapter invocation in tests. No mount, signal, write or release.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import os
import stat
import time

from baseline_receipt import BaselineSpec, ProvisionFinal, BaselineAdmission, ProtectedPin
from content_receipt import DigestBudget
from fence import require
from guest_content_readonly import _Opened
from guest_linux_readonly import (
    ReadOnlyPrimitives, NamespaceIdentity, _meta, DMI, LO, RAW_NAMES, CHAR_DEVICES, DEV_LINKS,
    check_exact_guest_gate, verify_owner_namespace_pair, precheck_outer_volume_mounts,
    precheck_private_volume_mounts, check_raw_volume_metadata, check_volume_marker_metadata,
    check_marker_bytes, numeric_names,
)
from guest_observation_reader import Budget, SocketRead
from linux_observation import (
    StatMeta, PinFD, MAX_MOUNTINFO, MAX_SMALL, parse_mountinfo, parse_fdinfo,
    parse_cgroup_procs, parse_cgroup_events, parse_cgroup_membership, tcp_listeners,
    unix_socket_types, ext4_uuid,
)


@dataclass(frozen=True,slots=True)
class GroupView:
    meta: StatMeta
    kind: bytes
    procs: bytes
    threads: bytes
    events: bytes
    children: tuple
    supervisor_membership: bytes
    root_tasks: tuple


@dataclass(frozen=True,slots=True)
class RawView:
    meta: StatMeta
    uuid_target: str
    uuid_meta: StatMeta | None


@dataclass(frozen=True,slots=True)
class MarkerView:
    root: StatMeta
    marker: StatMeta
    marker_bytes: bytes


@dataclass(frozen=True,slots=True)
class ExecutableView:
    meta: StatMeta
    mount_id: int
    size: int
    no_xattrs: bool


@dataclass(frozen=True,slots=True)
class KernelView:
    own_ns: NamespaceIdentity
    outer_ns: NamespaceIdentity
    own_mounts: bytes
    outer_mounts: bytes
    group: GroupView
    sockets: SocketRead
    raws: tuple
    markers: tuple
    executable: ExecutableView
    pins: tuple


def _volumes(spec):
    return tuple(p.volume for p in spec.volumes)


def _check_exec_mount(spec,mounts):
    path="/run/mounvix-r1-lab/"+spec.nonce+"/mounvix-dedicated"
    exact=[m for m in mounts if m.point==path]
    require(len(exact)==1)
    m=exact[0]
    require(m.mount_id==spec.executable.mount_id and m.device==spec.executable.device
            and m.private and {b"ro",b"nosuid",b"nodev"}<=set(m.mount_options)
            and b"ro" in m.super_options and b"noexec" not in m.mount_options
            and b"noexec" not in m.super_options)


def _check_mounts(spec,own,outer):
    volumes=_volumes(spec)
    precheck_outer_volume_mounts(volumes,outer)
    precheck_private_volume_mounts(volumes,own)
    mounts=parse_mountinfo(own)
    _check_exec_mount(spec,mounts)
    groups=[m for m in mounts if m.fs_type=="cgroup2"]
    require(len(groups)==1 and groups[0].point=="/sys/fs/cgroup" and groups[0].root=="/"
            and groups[0].device==spec.owner.cgroup_device)
    return mounts


def _check_group(spec,g):
    require(type(g) is GroupView and type(g.meta) is StatMeta and g.meta.checked()
            and stat.S_ISDIR(g.meta.mode) and g.meta.uid==0 and not g.meta.mode&0o022
            and (g.meta.dev,g.meta.inode)==(spec.owner.cgroup_device,spec.owner.cgroup_inode)
            and g.kind==b"domain\n" and parse_cgroup_procs(g.procs)==parse_cgroup_procs(g.threads)==()
            and parse_cgroup_events(g.events)==(False,False) and g.children==()
            and g.root_tasks==(spec.owner.supervisor.pid,))
    target="/mounvix-r1-"+spec.nonce
    own=parse_cgroup_membership(g.supervisor_membership)
    require(own!=target and not own.startswith(target+"/"))


def _check_sockets(s):
    require(type(s) is SocketRead and tcp_listeners(s.tcp4)==() and tcp_listeners(s.tcp6,ipv6=True)==()
            and unix_socket_types(s.unix)=={} and len(s.tcp4.splitlines())==len(s.tcp6.splitlines())==1)


def _check_exec_meta(spec,m,mount_id,size):
    require(type(m) is StatMeta and m.checked())
    x=spec.executable
    require((m.dev,m.inode,mount_id,size)==(x.device,x.inode,x.mount_id,x.size)
            and stat.S_ISREG(m.mode) and m.uid==0 and m.gid==20001 and m.nlink==1
            and stat.S_IMODE(m.mode)==0o550)


def _check_executable(spec,e):
    require(type(e) is ExecutableView and e.no_xattrs is True)
    _check_exec_meta(spec,e.meta,e.mount_id,e.size)


def check_kernel_view(spec,final,view):
    """Pure gate for independent fixed kernel samples, not an authority source."""
    require(type(spec) is BaselineSpec and type(final) is ProvisionFinal and type(view) is KernelView)
    spec.checked()
    final.checked(spec)
    verify_owner_namespace_pair(spec.owner,view.own_ns,view.outer_ns)
    _check_mounts(spec,view.own_mounts,view.outer_mounts)
    _check_group(spec,view.group)
    _check_sockets(view.sockets)
    _check_executable(spec,view.executable)
    volumes=_volumes(spec)
    require(type(view.raws) is type(view.markers) is tuple and len(view.raws)==len(view.markers)==2
            and type(view.pins) is tuple and view.pins==spec.pins
            and all(type(p) is ProtectedPin and p.checked(spec) for p in view.pins))
    for v,f,r,m in zip(volumes,final.volumes,view.raws,view.markers):
        require(type(r) is RawView and type(m) is MarkerView)
        check_raw_volume_metadata(volumes,v,r.meta)
        require(r.meta==f.raw and r.uuid_target==f.view.uuid_target
                and ((r.uuid_target=="" and r.uuid_meta is None) or
                     (r.uuid_target==v.raw_path and type(r.uuid_meta) is StatMeta and r.uuid_meta==r.meta)))
        check_volume_marker_metadata(volumes,v,m.root,m.marker)
        check_marker_bytes(v,m.marker_bytes)
    return view


class PrelaunchLinuxReceiptReader(ReadOnlyPrimitives):
    """Explicit guest-only reader before any child exists.

    The caller must independently verify all tasks/FDs/aliases, physical hold
    and keeper. Local fixed metadata checks do not prove global completeness.
    """
    def __init__(self,spec,final):
        require(type(spec) is BaselineSpec and type(final) is ProvisionFinal)
        self._spec=spec.checked()
        self._final=final.checked(spec)
        self._busy=False
        super().__init__()

    def _now(self):
        return time.monotonic_ns()

    def _platform_check(self):
        self._platform()
        require(os.getgid()==os.getegid()==0 and os.getpid()==self._spec.owner.supervisor.pid)

    def _guest_values(self,budget):
        vendor=self._read((*DMI,"sys_vendor"),128,budget)
        dmi=self._read((*DMI,"product_uuid"),128,budget)
        instance=self._read(("var","lib","cloud","data","instance-id"),128,budget)
        boot=self._read(("proc","sys","kernel","random","boot_id"),64,budget)
        with self._dir(("sys","class","net"),budget) as parent:
            names=self._names(parent,2,budget)
            require(names==("lo",))
            target=self._link_at(parent,"lo",budget)
        lo=self._read((*LO,"type"),16,budget)
        return dict(vendor=vendor,dmi=dmi,instance=instance,boot=boot,interfaces=names,lo_target=target,lo_type=lo)

    def _group(self,budget):
        spec=self._spec
        pid=str(spec.owner.supervisor.pid)
        with self._dir(("sys","fs","cgroup","mounvix-r1-"+spec.nonce),budget) as parent:
            meta=_meta(os.fstat(parent))
            require((meta.dev,meta.inode)==(spec.owner.cgroup_device,spec.owner.cgroup_inode))
            kind,procs,threads,events=(self._read_at(parent,k,8192,budget)[0] for k in
                                      ("cgroup.type","cgroup.procs","cgroup.threads","cgroup.events"))
            children=[]
            for name in self._names(parent,256,budget):
                child=self._lstat_at(parent,name,budget)
                require(stat.S_ISREG(child.mode) or stat.S_ISDIR(child.mode))
                if stat.S_ISDIR(child.mode): children.append(name)
            require(_meta(os.fstat(parent))==meta)
        with self._dir(("proc",pid),budget) as proc:
            membership=self._read_at(proc,"cgroup",4096,budget)[0]
            with self._subdir(proc,"task",budget) as tasks:
                tids=numeric_names(self._names(tasks,64,budget),64,1)
        return GroupView(meta,kind,procs,threads,events,tuple(children),membership,tids)

    def _sockets(self,budget):
        with self._dir(("proc",str(self._spec.owner.supervisor.pid),"net"),budget) as net:
            return SocketRead(*(self._read_at(net,k,MAX_SMALL,budget)[0] for k in ("tcp","tcp6","unix")))

    def _raw_metadata(self,budget):
        volumes=_volumes(self._spec)
        with self._dir(("dev",),budget) as dev:
            names=self._names(dev,32,budget)
            require(set(RAW_NAMES)<=set(names)<=set(RAW_NAMES)|set(CHAR_DEVICES)|set(DEV_LINKS)|{"disk"})
            for name in names:
                if name in RAW_NAMES: continue
                m=self._lstat_at(dev,name,budget)
                if name in CHAR_DEVICES:
                    require(stat.S_ISCHR(m.mode) and m.rdev==CHAR_DEVICES[name])
                elif name in DEV_LINKS:
                    require(stat.S_ISLNK(m.mode) and self._link_at(dev,name,budget)==DEV_LINKS[name].encode())
                else:
                    require(name=="disk" and stat.S_ISDIR(m.mode))
            out=[]
            for v in volumes:
                m=self._lstat_at(dev,v.raw_path[5:],budget)
                check_raw_volume_metadata(volumes,v,m)
                target,meta=self._read_uuid_mapping(volumes,dev,v,m,budget)
                out.append(RawView(m,target,meta))
            require(self._names(dev,32,budget)==names)
        return tuple(out)

    def _markers(self,budget):
        volumes=_volumes(self._spec)
        out=[]
        for label,v in zip(("state","content"),volumes):
            with self._dir(("run","mounvix-r1-lab",self._spec.nonce,label),budget) as root:
                rootmeta=_meta(os.fstat(root))
                data,meta=self._read_pinned_marker(volumes,root,rootmeta,v,budget)
                out.append(MarkerView(rootmeta,meta,data))
        return tuple(out)

    def _exec_metadata(self,budget):
        spec=self._spec
        name="mounvix-dedicated"
        pid=str(spec.owner.supervisor.pid)
        with self._dir(("run","mounvix-r1-lab",spec.nonce),budget) as root:
            budget.check()
            pin=os.open(name,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root)
            try:
                native=os.fstat(pin)
                m=_meta(native)
                with self._dir(("proc",pid,"fdinfo"),budget) as info:
                    pininfo=parse_fdinfo(self._read_at(info,str(pin),8192,budget)[0])
                # Verify known executable metadata BEFORE ordinary open.
                _check_exec_meta(spec,m,pininfo.mount_id,native.st_size)
                require(pininfo.inode==m.inode and self._lstat_at(root,name,budget)==m)
                with self._dir(("proc",pid,"fd"),budget) as fds:
                    budget.check()
                    fd=os.open(str(pin),os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=fds)
                    try:
                        actual=os.fstat(fd)
                        require(_meta(actual)==m and actual.st_size==native.st_size)
                        with self._dir(("proc",pid,"fdinfo"),budget) as info:
                            real=parse_fdinfo(self._read_at(info,str(fd),8192,budget)[0])
                        require(real.mount_id==pininfo.mount_id and real.inode==pininfo.inode
                                and (real.flags&os.O_ACCMODE)==os.O_RDONLY)
                        # No executable data or capability xattr is read here;
                        # enumerate empty xattr names, fail on any uncertainty.
                        attrs=os.listxattr(fd)
                        budget.check()
                        require(attrs==[] and _meta(os.fstat(fd))==m and self._lstat_at(root,name,budget)==m)
                        return ExecutableView(m,real.mount_id,actual.st_size,attrs==[])
                    finally:
                        os.close(fd)
            finally:
                os.close(pin)

    def _pins(self,budget):
        spec=self._spec
        pid=str(spec.owner.supervisor.pid)
        rows=[]
        with self._dir(("proc",pid,"fd"),budget) as fds,self._dir(("proc",pid,"fdinfo"),budget) as infos:
            for p in spec.pins:
                name=str(p.fd.number)
                meta=self._fd_stat(fds,name,budget)
                info=parse_fdinfo(self._read_at(infos,name,8192,budget)[0])
                require(info.inode==meta.inode and self._fd_stat(fds,name,budget)==meta)
                rows.append(ProtectedPin(p.role,PinFD(p.fd.number,info.mount_id,meta),info.flags))
        return tuple(rows)

    def _kernel_snapshot(self,budget):
        spec=self._spec
        owner=spec.owner
        own=self._read_namespace_identity(owner,owner.supervisor.pid,budget)
        outer=self._read_namespace_identity(owner,1,budget)
        verify_owner_namespace_pair(owner,own,outer)
        own_mounts=self._read(("proc",str(owner.supervisor.pid),"mountinfo"),MAX_MOUNTINFO,budget)
        outer_mounts=self._read(("proc","1","mountinfo"),MAX_MOUNTINFO,budget)
        # Exact namespace/RO topology BEFORE private raw-node metadata or files.
        _check_mounts(spec,own_mounts,outer_mounts)
        group=self._group(budget); _check_group(spec,group)
        sockets=self._sockets(budget); _check_sockets(sockets)
        raws=self._raw_metadata(budget)
        markers=self._markers(budget)
        executable=self._exec_metadata(budget)
        pins=self._pins(budget)
        return KernelView(own,outer,own_mounts,outer_mounts,group,sockets,raws,markers,executable,pins)

    def _prepare(self,admission,budget):
        self._platform_check()
        spec=self._spec
        admission.checked(spec,self._final,self._now())
        before=self._guest_values(budget)
        check_exact_guest_gate(spec.dmi_uuid,spec.boot_id,spec.instance_id,**before)
        a=check_kernel_view(spec,self._final,self._kernel_snapshot(budget))
        b=check_kernel_view(spec,self._final,self._kernel_snapshot(budget))
        require(a==b and self._guest_values(budget)==before)
        admission.checked(spec,self._final,self._now())
        budget.check()
        return a

    @contextmanager
    def _open_volume(self,plan,admission,kernel,budget):
        spec=self._spec
        v=plan.volume
        raw_mount=[m.mount_id for m in parse_mountinfo(kernel.own_mounts) if m.point=="/dev"]
        require(len(raw_mount)==1)
        index=0 if plan is spec.volumes[0] else 1
        expected=kernel.raws[index].meta
        label=v.path.rsplit("/",1)[1]
        name=v.raw_path[5:]
        with self._dir(("dev",),budget) as dev,self._dir(("run","mounvix-r1-lab",spec.nonce,label),budget) as root:
            budget.check()
            admission.checked(spec,self._final,self._now())
            admission.require_current(self._now())
            pin=os.open(name,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dev)
            try:
                meta=_meta(os.fstat(pin))
                check_raw_volume_metadata(_volumes(spec),v,meta)
                require(meta==expected and self._lstat_at(dev,name,budget)==meta)
                with self._dir(("proc",str(spec.owner.supervisor.pid),"fd"),budget) as fds:
                    admission.checked(spec,self._final,self._now())
                    budget.check()
                    admission.require_current(self._now())
                    raw=os.open(str(pin),os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=fds)
                    try:
                        require(_meta(os.fstat(raw))==meta)
                        opened=_Opened(self,plan,dev,root,raw,name,meta,raw_mount[0],budget)
                        opened.check()
                        require(ext4_uuid(opened.pread(128,1024))==v.uuid)
                        yield opened
                        opened.check()
                    finally:
                        os.close(raw)
            finally:
                os.close(pin)

    @contextmanager
    def volume(self,plan,admission,budget):
        require(not self._busy and type(admission) is BaselineAdmission and type(budget) is DigestBudget
                and any(plan is p for p in self._spec.volumes))
        admission.checked(self._spec,self._final,self._now())
        budget.limit_until(admission.witness.keeper.stop_ns)
        self._busy=True
        try:
            kernel=self._prepare(admission,Budget(self._now))
            # The slow read holds exact O_RDONLY pins. Current after-admission
            # is supplied separately by collect_baseline_receipts, not relabeled.
            with self._open_volume(plan,admission,kernel,budget) as opened:
                yield opened
        finally:
            self._busy=False
