"""Read-only blocked-stub guest metadata observer; no actual guest entrypoint.

Requires independent host/hold/policy/watchdog and current volume/exec
evidence. The child-side SO_PEERCRED creator receipt is a separate original
socket-origin observation, not inferred from parent SO_PEERCRED. No raw
device, ioctl, cgroup mutation, signal, mount, process launch or VM action.
"""
from dataclasses import dataclass
import ctypes
import os
import socket
import stat
import struct
import time

from fence import Owner, Process, Endpoint, VolumeView
from guest_capture import (CapturePolicy, HeldBaseline, FDOwners, BlockedSnapshot,
                           LeaseEvidence, ListenerEvidence)
from guest_controller import WatchdogWindow
from guest_launch import Plan, VolumePlan, Preflight, ExecutableProof, _guest_strings, _fs_type, nonzero, HEX32, HEX64, UUID, need
from linux_observation import (FDRecord, StatMeta, ProcSnapshot, INITIAL_ID_MAP,
    MAX_MOUNTINFO, MAX_SMALL, parse_proc_stat, parse_status, parse_ns_link, parse_id_map,
    parse_cgroup_membership, parse_cgroup_procs, parse_cgroup_events,
    parse_mountinfo, parse_fdinfo, tcp_listeners, unix_socket_types)
from guest_linux_readonly import decode_dirents, numeric_names, name_ok, _meta

MAX_AGE_NS=250_000_000
MAX_PIDS=256
MAX_TASKS=512
MAX_FDS=256
MAX_TOTAL_FDS=4096
MAX_LINK=4096
PROC_MAGIC=0x9fa0
CGROUP2_MAGIC=0x63677270


@dataclass(frozen=True)
class BlockedReadSpec:
    plan: Plan
    owner: Owner
    preflight: Preflight
    baseline: HeldBaseline
    wire_stop_ns: int

    def checked(self):
        p,o,b,f=self.plan,self.owner,self.baseline,self.preflight
        need(type(p) is Plan and type(o) is Owner and o.checked()==o and o.boot_id==p.boot_id
             and nonzero(p.nonce,HEX32) and nonzero(p.dmi_uuid,UUID) and nonzero(p.digest,HEX64)
             and nonzero(p.binary_sha,HEX64) and type(p.binary_size) is int and 64<=p.binary_size<=32<<20
             and nonzero(p.prior_boot_id,UUID) and nonzero(p.boot_id,UUID) and p.prior_boot_id!=p.boot_id and p.instance_id=="mounvix-r1-plan-"+p.nonce+"-dedicated-r1"
             and type(f) is Preflight and f.owner==o and f.prior_boot_id==p.prior_boot_id
             and f.boot_transition_verified is True and type(b) is HeldBaseline
             and (b.plan,b.owner,b.views,b.receipts,b.executable)==(p,o,f.volumes,f.content,f.executable)
             and type(f.observed_ns) is int and type(b.started_ns) is type(b.completed_ns) is int
             and 0<=b.started_ns<b.completed_ns<=f.observed_ns
             and all(x is True for x in (f.empty_cgroup,f.nondelegated,f.migration_blocked,f.device_acl_exact,
                          f.host_admission,f.raw_child_read_approved))
             and type(self.wire_stop_ns) is int and self.wire_stop_ns>0
             and type(p.volumes) is tuple and type(b.views) is tuple and len(p.volumes)==len(b.views)==2
             and type(f.executable) is ExecutableProof and f.executable.checked(p)==f.executable)
        for v,view,role in zip(p.volumes,b.views,("state","content")):
            need(type(v) is VolumePlan and type(view) is VolumeView and view.checked().volume.wire()==v.wire()
                 and v.mount_point==p.run_dir+"/"+role and v.raw_path=="/dev/mounvix-r1-"+role
                 and view.volume.raw_path==v.raw_path and view.volume.device==v.dev)
        return self


@dataclass(frozen=True)
class BlockedVolumeWitness:
    plan: Plan
    owner: Owner
    hold_id: str
    observed_ns: int
    views: tuple
    executable: ExecutableProof


@dataclass(frozen=True)
class SocketOriginWitness:
    plan: Plan
    owner: Owner
    hold_id: str
    created_ns: int  # original actual child-side SO_PEERCRED query before fork
    lease: LeaseEvidence


class Budget:
    def __init__(self,clock,stop):
        self.clock,self.stop=clock,stop
        self.start=self.last=clock()
        need(type(self.start) is int and 0<=self.start<stop)
    def check(self):
        n=self.clock()
        need(type(n) is int and self.last<=n<self.stop and n-self.start<=MAX_AGE_NS)
        self.last=n
        return n


def _fresh(t,n):
    need(type(t) is int and 0<=n-t<=MAX_AGE_NS)


def _current_evidence(spec,policy,watchdog,volumes,now):
    p,o,b=spec.plan,spec.owner,spec.baseline
    need(type(policy) is CapturePolicy and (policy.plan,policy.owner,policy.hold_id)==(p,o,b.hold_id))
    _fresh(policy.observed_ns,now)
    need(all(x is True for x in (policy.host_admission,policy.nondelegated,policy.migration_blocked,
        policy.device_acl_exact,policy.raw_child_read_approved,policy.namespace_policy_exact,
        policy.task_inventory_complete,policy.raw_alias_inventory_complete,policy.exclusive_ro_retained,
        policy.executable_no_writers,policy.endpoint_inventory_complete)))
    need(type(watchdog) is WatchdogWindow and (watchdog.nonce,watchdog.plan_sha,watchdog.dmi_uuid,watchdog.owner)
         ==(p.nonce,p.digest,p.dmi_uuid,o) and watchdog.stop_ns==spec.wire_stop_ns and now<watchdog.stop_ns)
    _fresh(watchdog.observed_ns,now)
    need(type(volumes) is BlockedVolumeWitness and (volumes.plan,volumes.owner,volumes.hold_id,
          volumes.views,volumes.executable)==(p,o,b.hold_id,b.views,b.executable))
    _fresh(volumes.observed_ns,now)
    need(type(volumes.views) is tuple and len(volumes.views)==2
         and all(type(v) is VolumeView and v.checked()==v for v in volumes.views)
         and type(volumes.executable) is ExecutableProof and volumes.executable.checked(p)==volumes.executable)
def _external(spec,policy,watchdog,volumes,origin,now):
    _current_evidence(spec,policy,watchdog,volumes,now)
    p,o,b=spec.plan,spec.owner,spec.baseline
    # Original creator receipt is not a fresh digest/witness. Current local
    # inode/table/owner evidence below binds it to the still-exact socketpair.
    need(type(origin) is SocketOriginWitness and (origin.plan,origin.owner,origin.hold_id)==(p,o,b.hold_id)
         and type(origin.created_ns) is int and spec.baseline.completed_ns<=spec.preflight.observed_ns<=origin.created_ns<=now
         and type(origin.lease) is LeaseEvidence)


def special_keys(child,root,origin):
    """Pure target set for full task FD scan; exact roles checked by CaptureAdapter."""
    need(type(child) is ProcSnapshot and type(root) is ProcSnapshot and type(origin) is LeaseEvidence)
    c={x.number:x for x in child.fds}; r={x.number:x for x in root.fds}
    need(len(c)==len(child.fds)==9 and set(range(6))<=set(c) and origin.parent_fd in r)
    selected=tuple(x for n,x in c.items() if n>=3)+(r[origin.parent_fd],)
    keys=tuple((x.meta.dev,x.meta.inode) for x in selected)
    need(len(keys)==7 and len(set(keys))==7)
    return keys


def _signatures(proc,keys=None):
    """Exact before/after descriptor identity, excluding mutable file position."""
    out=[]
    need(type(proc) is ProcSnapshot and type(proc.fds) is tuple)
    for row in proc.fds:
        need(type(row) is FDRecord and row.meta.checked()==row.meta_after and row.target==row.target_after)
        key=(row.meta.dev,row.meta.inode)
        if keys is not None and key not in keys:
            continue
        a,z=parse_fdinfo(row.info),parse_fdinfo(row.info_after)
        need((a.flags,a.mount_id,a.inode)==(z.flags,z.mount_id,z.inode) and a.inode==row.meta.inode)
        out.append((row.number,row.target,row.meta,a.flags,a.mount_id,a.inode))
    need(len({x[0] for x in out})==len(out))
    return tuple(sorted(out,key=lambda x:x[0]))


def expected_local_owners(child,root,child_stamp,root_stamp,keys):
    out={k:set() for k in keys}
    for proc,stamp in ((child,child_stamp),(root,root_stamp)):
        for row in proc.fds:
            key=(row.meta.dev,row.meta.inode)
            if key in out:
                out[key].add((stamp,row.number))
    return {k:frozenset(v) for k,v in out.items()}


class LinuxBlockedReader:
    """Inert constructor, explicit gated collection only, no path arguments."""
    def __init__(self,spec,*,clock=time.monotonic_ns):
        need(type(spec) is BlockedReadSpec and callable(clock))
        self.spec=spec.checked(); self.clock=clock
        self._active=None; self._libc=None

    def _allowed(self,b):
        need(self._active is b)
        b.check()

    def _open_dir(self,components,b):
        flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
        b.check(); fd=os.open("/",flags)
        try:
            for name in components:
                name_ok(name); b.check()
                nxt=os.open(name,flags,dir_fd=fd)
                os.close(fd); fd=nxt
            b.check(); return fd
        except BaseException:
            os.close(fd); raise

    def _subdir(self,fd,name,b):
        name_ok(name); b.check()
        return os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)

    def _read_at(self,fd,name,limit,b):
        name_ok(name); need(type(limit) is int and 0<limit<=MAX_MOUNTINFO)
        b.check()
        r=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        try:
            before=_meta(os.fstat(r)); need(stat.S_ISREG(before.mode))
            data=bytearray()
            while len(data)<=limit:
                b.check(); x=os.read(r,min(8192,limit+1-len(data))); b.check()
                if not x: break
                data.extend(x); need(len(data)<=limit)
            need(_meta(os.fstat(r))==before)
            return bytes(data)
        finally: os.close(r)

    def _link(self,fd,name,b):
        name_ok(name); b.check()
        x=os.fsencode(os.readlink(name,dir_fd=fd)); b.check()
        need(0<len(x)<=MAX_LINK and b"\0" not in x)
        return x

    def _stat(self,fd,name,b,*,follow=False):
        name_ok(name); b.check()
        x=_meta(os.stat(name,dir_fd=fd,follow_symlinks=follow)); b.check()
        return x

    def _names(self,fd,limit,b):
        # getdents on owned dir FD avoids a listdir-created transient self fd.
        b.check()
        if self._libc is None:
            self._libc=ctypes.CDLL(None,use_errno=True)
        fn=self._libc.getdents64
        fn.argtypes=(ctypes.c_int,ctypes.c_void_p,ctypes.c_size_t)
        fn.restype=ctypes.c_ssize_t
        os.lseek(fd,0,os.SEEK_SET)
        buf=ctypes.create_string_buffer(8192); out=[]
        while True:
            b.check(); n=self._libc.getdents64(fd,buf,len(buf)); b.check()
            need(type(n) is int and 0<=n<=len(buf))
            if n==0: break
            out.extend(decode_dirents(buf.raw[:n]))
            need(len(out)<=limit and len(set(out))==len(out))
        return tuple(sorted(out))

    def _ns(self,fd,b):
        n=self._subdir(fd,"ns",b)
        try: return tuple(self._link(n,k,b) for k in ("mnt","net","pid","user"))
        finally: os.close(n)

    def _identity(self,fd,b):
        raw=self._read_at(fd,"stat",8192,b)
        status=self._read_at(fd,"status",MAX_SMALL,b)
        ns=self._ns(fd,b)
        return (parse_proc_stat(raw),parse_status(status),
                tuple(parse_ns_link(v,k) for v,k in zip(ns,("mnt","net","pid","user"))),
                parse_id_map(self._read_at(fd,"uid_map",8192,b)),
                parse_id_map(self._read_at(fd,"gid_map",8192,b)))

    def _gate(self,b):
        # Only fixed guest-identity reads before any process or FD inventory.
        p,o=self.spec.plan,self.spec.owner
        b.check()
        dmi,boot,instance=_guest_strings()
        b.check()
        need((dmi,boot,instance)==(p.dmi_uuid,p.boot_id,p.instance_id)
             and boot!=p.prior_boot_id and os.getresuid()==os.getresgid()==(0,0,0)
             and os.getpid()==o.supervisor.pid)
        net=self._open_dir(("sys","class","net"),b)
        try:
            need(self._names(net,2,b)==("lo",)
                 and self._link(net,"lo",b) in (b"../../devices/virtual/net/lo",b"/sys/devices/virtual/net/lo"))
        finally: os.close(net)
        lo=self._open_dir(("sys","devices","virtual","net","lo"),b)
        try: need(self._read_at(lo,"type",16,b) in (b"772",b"772\n"))
        finally: os.close(lo)
        proc=self._open_dir(("proc",),b)
        try:
            need(_fs_type(proc)==PROC_MAGIC)
            own=self._subdir(proc,str(o.supervisor.pid),b)
            try:
                outer=self._subdir(proc,"1",b)
                try:
                    a=self._identity(own,b); z=self._identity(outer,b)
                    need(a[0].process()==o.supervisor and a[1].uid==a[1].gid==(0,0,0,0)
                         and a[1].pid==a[1].tgid==o.supervisor.pid
                         and a[2][:3]==(o.mount_ns,o.net_ns,o.pid_ns)
                         and z[0].pid==1 and z[1].pid==z[1].tgid==1 and z[1].uid==z[1].gid==(0,0,0,0)
                         and z[2][:3]==(o.outer_mount_ns,o.outer_net_ns,o.pid_ns)
                         and a[2][3]==z[2][3] and a[3]==a[4]==z[3]==z[4]==INITIAL_ID_MAP
                         and o.mount_ns!=o.outer_mount_ns and o.net_ns!=o.outer_net_ns)
                finally: os.close(outer)
            finally: os.close(own)
        finally: os.close(proc)

    def _fields(self,fd,b):
        raw=tuple(self._read_at(fd,n,MAX_SMALL if n=="status" else 8192,b)
                  for n in ("stat","status","uid_map","gid_map","cgroup"))
        return raw,self._ns(fd,b)

    def _one_fd(self,fds,info,n,b):
        name=str(n)
        return self._link(fds,name,b),self._read_at(info,name,8192,b),self._stat(fds,name,b,follow=True)

    def _proc(self,stamp,b):
        self._allowed(b)
        fd=self._open_dir(("proc",str(stamp.pid)),b)
        try:
            pin=_meta(os.fstat(fd))
            task=self._subdir(fd,"task",b)
            try:
                tids=numeric_names(self._names(task,MAX_TASKS,b),MAX_TASKS,1)
                need(tids==(stamp.pid,))
                before,ns=self._fields(fd,b)
                need(parse_proc_stat(before[0]).process()==stamp)
                fds=self._subdir(fd,"fd",b)
                try:
                    info=self._subdir(fd,"fdinfo",b)
                    try:
                        names=numeric_names(self._names(fds,MAX_FDS,b),MAX_FDS,0)
                        rows=[]
                        for n in names:
                            a=self._one_fd(fds,info,n,b); z=self._one_fd(fds,info,n,b)
                            rows.append(FDRecord(n,*a,*z))
                        after_names=numeric_names(self._names(fds,MAX_FDS,b),MAX_FDS,0)
                    finally: os.close(info)
                finally: os.close(fds)
                after,ns_after=self._fields(fd,b)
                need(parse_proc_stat(after[0]).process()==stamp and names==after_names
                     and numeric_names(self._names(task,MAX_TASKS,b),MAX_TASKS,1)==tids
                     and _meta(os.fstat(fd))==pin)
                return ProcSnapshot(before[0],after[0],before[1],after[1],ns,ns_after,
                    before[2],after[2],before[3],after[3],before[4],after[4],names,tuple(rows),after_names),tids
            finally: os.close(task)
        finally: os.close(fd)

    def _pids(self,proc,b):
        names=self._names(proc,512,b)
        return numeric_names(tuple(x for x in names if x.isascii() and x.isdecimal()),MAX_PIDS,1)

    def _scan_owners(self,keys,child_stamp,b):
        self._allowed(b)
        # Complete task enumeration, not only TGID leaders. Kernel threads
        # are not skipped or inferred empty: actual FD directories required,
        # unavailable/unstable metadata => HOLD. No target contents opened.
        holders={k:set() for k in keys}
        count_tasks=count_fds=0; census={}
        proc=self._open_dir(("proc",),b)
        try:
            pids=self._pids(proc,b)
            need(1 in pids and self.spec.owner.supervisor.pid in pids and child_stamp.pid in pids)
            for pid in pids:
                leader=self._subdir(proc,str(pid),b)
                try:
                    stamp=parse_proc_stat(self._read_at(leader,"stat",8192,b))
                    need(stamp.pid==pid)
                    task=self._subdir(leader,"task",b)
                    try:
                        tids=numeric_names(self._names(task,MAX_TASKS,b),MAX_TASKS,1)
                        need(pid in tids)
                        if pid in (child_stamp.pid,self.spec.owner.supervisor.pid):
                            need(tids==(pid,) and stamp.process()==(child_stamp if pid==child_stamp.pid else self.spec.owner.supervisor))
                        count_tasks+=len(tids); need(count_tasks<=MAX_TASKS)
                        stamps=[]
                        for tid in tids:
                            t=self._subdir(task,str(tid),b)
                            try:
                                ts=parse_proc_stat(self._read_at(t,"stat",8192,b)); need(ts.pid==tid)
                                stamps.append((tid,ts))
                                fds=self._subdir(t,"fd",b)
                                try:
                                    nums=numeric_names(self._names(fds,MAX_FDS,b),MAX_FDS,0)
                                    count_fds+=len(nums); need(count_fds<=MAX_TOTAL_FDS)
                                    for n in nums:
                                        name=str(n)
                                        a=(self._link(fds,name,b),self._stat(fds,name,b,follow=True))
                                        z=(self._link(fds,name,b),self._stat(fds,name,b,follow=True))
                                        need(a==z)
                                        key=(a[1].dev,a[1].inode)
                                        if key in holders:
                                            # Any PID1 holder is a refusal, not an omitted owner.
                                            need(pid>1)
                                            holders[key].add((stamp.process(),n))
                                    need(numeric_names(self._names(fds,MAX_FDS,b),MAX_FDS,0)==nums)
                                finally: os.close(fds)
                                need(parse_proc_stat(self._read_at(t,"stat",8192,b))==ts)
                            finally: os.close(t)
                        need(numeric_names(self._names(task,MAX_TASKS,b),MAX_TASKS,1)==tids)
                    finally: os.close(task)
                    need(parse_proc_stat(self._read_at(leader,"stat",8192,b))==stamp)
                    census[pid]=(stamp,tuple(stamps))
                finally: os.close(leader)
            need(self._pids(proc,b)==pids)
            # Second exact identity/task census after the complete metadata
            # scan. No claim of atomic kernel snapshot; any churn is HOLD.
            for pid,(stamp,stamps) in census.items():
                leader=self._subdir(proc,str(pid),b)
                try:
                    need(parse_proc_stat(self._read_at(leader,"stat",8192,b))==stamp)
                    task=self._subdir(leader,"task",b)
                    try:
                        tids=tuple(tid for tid,_ in stamps)
                        need(numeric_names(self._names(task,MAX_TASKS,b),MAX_TASKS,1)==tids)
                        for tid,ts in stamps:
                            t=self._subdir(task,str(tid),b)
                            try: need(parse_proc_stat(self._read_at(t,"stat",8192,b))==ts)
                            finally: os.close(t)
                        need(numeric_names(self._names(task,MAX_TASKS,b),MAX_TASKS,1)==tids)
                    finally: os.close(task)
                    need(parse_proc_stat(self._read_at(leader,"stat",8192,b))==stamp)
                finally: os.close(leader)
            need(self._pids(proc,b)==pids)
        finally: os.close(proc)
        return tuple(FDOwners(dev,ino,tuple(sorted(v))) for (dev,ino),v in holders.items())

    def _cgroup(self,leader,b):
        self._allowed(b)
        p,o=self.spec.plan,self.spec.owner
        fd=self._open_dir(("sys","fs","cgroup","mounvix-r1-"+p.nonce),b)
        try:
            meta=_meta(os.fstat(fd))
            need(_fs_type(fd)==CGROUP2_MAGIC and (meta.dev,meta.inode)==(o.cgroup_device,o.cgroup_inode)
                 and meta.uid==meta.gid==0 and not meta.mode&0o022
                 and self._read_at(fd,"cgroup.type",128,b)==b"domain\n"
                 and parse_cgroup_procs(self._read_at(fd,"cgroup.procs",8192,b))==(leader.pid,)
                 and parse_cgroup_events(self._read_at(fd,"cgroup.events",256,b))==(True,False))
            for n in self._names(fd,256,b):
                need(stat.S_ISREG(self._stat(fd,n,b).mode))
            need(_meta(os.fstat(fd))==meta)
        finally: os.close(fd)

    def _tables(self,b):
        self._allowed(b)
        fd=self._open_dir(("proc",str(self.spec.owner.supervisor.pid),"net"),b)
        try:
            return (tcp_listeners(self._read_at(fd,"tcp",MAX_SMALL,b)),
                    tcp_listeners(self._read_at(fd,"tcp6",MAX_SMALL,b),ipv6=True),
                    unix_socket_types(self._read_at(fd,"unix",MAX_SMALL,b)))
        finally: os.close(fd)

    def _null(self,b):
        self._allowed(b)
        proc=self._open_dir(("proc",str(self.spec.owner.supervisor.pid)),b)
        try: mounts=parse_mountinfo(self._read_at(proc,"mountinfo",MAX_MOUNTINFO,b))
        finally: os.close(proc)
        dev=[m for m in mounts if m.point=="/dev"]
        need(len(dev)==1 and dev[0].fs_type=="tmpfs" and dev[0].root=="/" and dev[0].private
             and not any(m.point.startswith("/dev/") for m in mounts))
        fd=self._open_dir(("dev",),b)
        try:
            n=self._stat(fd,"null",b)
            need(stat.S_ISCHR(n.mode) and n.dev==dev[0].device and n.rdev==(1,3) and n.uid==n.gid==0)
            return n
        finally: os.close(fd)

    def _socket_opt(self,fd,opt,size,b):
        # Direct Linux getsockopt on existing exact root FD only. Avoid
        # socket.fromfd (constructor/default-timeout can affect flags).
        b.check()
        if self._libc is None:
            self._libc=ctypes.CDLL(None,use_errno=True)
        fn=self._libc.getsockopt
        fn.argtypes=(ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_void_p,ctypes.POINTER(ctypes.c_uint))
        fn.restype=ctypes.c_int
        buf=ctypes.create_string_buffer(size); length=ctypes.c_uint(size)
        need(fn(fd,socket.SOL_SOCKET,opt,buf,ctypes.byref(length))==0 and length.value==size)
        b.check()
        return buf.raw

    def _parent_socket(self,root,origin,b):
        self._allowed(b)
        rows={x.number:x for x in root.fds}
        need(origin.parent_fd in rows)
        row=rows[origin.parent_fd]; fd=origin.parent_fd
        # Already held exact parent endpoint, getter only. No duplicate,
        # socket constructor, recv/send, setsockopt or child descriptor
        # import. Parent SO_PEERCRED is NOT child-side origin evidence.
        b.check()
        need(_meta(os.fstat(fd))==row.meta and row.meta.inode==origin.parent_inode and stat.S_ISSOCK(row.meta.mode))
        def opt(key): return struct.unpack("=i",self._socket_opt(fd,key,4,b))[0]
        need(opt(socket.SO_DOMAIN)==socket.AF_UNIX and opt(socket.SO_TYPE)==socket.SOCK_SEQPACKET
             and opt(socket.SO_PASSCRED)==1)
        raw=self._socket_opt(fd,socket.SO_PEERCRED,12,b)
        need(len(raw)==12 and struct.unpack("=iII",raw)==(self.spec.owner.supervisor.pid,0,0)
             and _meta(os.fstat(fd))==row.meta)
        b.check()

    def observe_socket_origin(self,parent,child,*,policy,watchdog,volumes):
        # Original child endpoint SO_PEERCRED while both root-created
        # socketpair endpoints are held BEFORE fork. No data, setopt, dup,
        # close or privileged descriptor import. Future launcher must call
        # explicitly; this source never constructs/launches a socketpair.
        need(self._active is None and type(parent) is socket.socket and type(child) is socket.socket
             and parent is not child and parent.fileno()!=child.fileno())
        b=Budget(self.clock,self.spec.wire_stop_ns)
        _current_evidence(self.spec,policy,watchdog,volumes,b.check())
        self._gate(b)
        expected=(self.spec.owner.supervisor.pid,0,0)
        metas=[]; creds=[]; flags=[]
        for peer in (parent,child):
            b.check()
            m=_meta(os.fstat(peer.fileno()))
            need(stat.S_ISSOCK(m.mode) and peer.family==socket.AF_UNIX
                 and peer.getsockopt(socket.SOL_SOCKET,socket.SO_DOMAIN)==socket.AF_UNIX
                 and peer.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)==socket.SOCK_SEQPACKET
                 and peer.getsockname() in ("",b"") and peer.getpeername() in ("",b""))
            raw=peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12)
            need(len(raw)==12)
            creds.append(struct.unpack("=iII",raw))
            flags.append(peer.getsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED))
            metas.append(m)
            b.check()
        need(metas[0].dev==metas[1].dev and metas[0].inode!=metas[1].inode
             and creds==[expected,expected] and flags==[1,0])
        # Preserve the actual completion time of the endpoint metadata
        # reads, not the later local-gate recheck time.
        created=b.check()
        self._gate(b)
        now=b.check()
        _current_evidence(self.spec,policy,watchdog,volumes,now)
        lease=LeaseEvidence(metas[1].inode,metas[0].inode,parent.fileno(),socket.AF_UNIX,
                            socket.SOCK_SEQPACKET,*creds[1],flags[0]==1)
        return SocketOriginWitness(self.spec.plan,self.spec.owner,self.spec.baseline.hold_id,created,lease)

    def collect(self,leader,endpoint,*,policy,watchdog,volumes,origin):
        """One bounded actual read-only sample, no default evidence sources."""
        need(self._active is None and type(leader) is Process and leader.checked()==leader
             and leader!=self.spec.owner.supervisor and type(endpoint) is Endpoint
             and endpoint.checked()==endpoint and endpoint.net_ns==self.spec.owner.net_ns)
        b=Budget(self.clock,self.spec.wire_stop_ns)
        _external(self.spec,policy,watchdog,volumes,origin,b.check())
        self._gate(b)
        self._active=b
        try:
            self._cgroup(leader,b)
            child,ctasks=self._proc(leader,b)
            root,rtasks=self._proc(self.spec.owner.supervisor,b)
            le=origin.lease
            need(le.child_inode==endpoint.child_lease_inode and le.parent_inode!=le.child_inode
                 and (le.family,le.kind)==(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                 and (le.child_peer_pid,le.child_peer_uid,le.child_peer_gid)==(self.spec.owner.supervisor.pid,0,0)
                 and le.parent_passcred is True)
            self._parent_socket(root,le,b)
            keys=special_keys(child,root,le)
            cs,rs=_signatures(child),_signatures(root,keys)
            before=self._tables(b)
            owners=self._scan_owners(keys,leader,b)
            after=self._tables(b)
            final_child,final_ctasks=self._proc(leader,b)
            final_root,final_rtasks=self._proc(self.spec.owner.supervisor,b)
            need(final_ctasks==ctasks and final_rtasks==rtasks and special_keys(final_child,final_root,le)==keys
                 and _signatures(final_child)==cs and _signatures(final_root,keys)==rs)
            expected_owners=expected_local_owners(final_child,final_root,leader,self.spec.owner.supervisor,keys)
            need({(x.device,x.inode):frozenset(x.holders) for x in owners}==expected_owners)
            self._parent_socket(final_root,le,b)
            last=self._tables(b)
            expected=(endpoint.listener_inode,"127.0.0.1",endpoint.port)
            for t in (before,after,last):
                need(t[0]==(expected,) and t[1]==()
                     and t[2].get(le.child_inode)==(5,3) and t[2].get(le.parent_inode)==(5,3))
            self._cgroup(leader,b)
            null=self._null(b)
            self._gate(b)
            now=b.check()
            _external(self.spec,policy,watchdog,volumes,origin,now)
            # Actual LISTEN state was observed twice, not guessed from port.
            listener=ListenerEvidence(endpoint.listener_inode,socket.AF_INET,socket.SOCK_STREAM,
                                       "127.0.0.1",endpoint.port,endpoint.net_ns,True)
            return BlockedSnapshot(self.spec.plan,self.spec.owner,self.spec.baseline.hold_id,
                now,b.start,final_child,final_root,(leader,),final_ctasks,final_rtasks,null,le,listener,owners,volumes.views,volumes.executable)
        finally:
            self._active=None
