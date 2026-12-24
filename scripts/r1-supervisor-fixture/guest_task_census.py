"""Shared bounded task/FD metadata walk for independently gated guest observers.

No target content open, ioctl, mutation, credential or host admission here.
Caller must already pass its exact disposable guest/hold gate. Ownership-only
mode preserves the blocked reader contract; full mode also reads per-TID
namespace/maps/mount/FDInfo metadata and repeats the complete census.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import os
import re

from fence import Owner, Process, pair, require, number, MAX_AGE_NS
from guest_linux_readonly import numeric_names
from linux_observation import (PidStamp, Status, StatMeta, MAX_MOUNTINFO, MAX_SMALL,
    parse_proc_stat, parse_status, parse_ns_link, parse_id_map, parse_cgroup_membership,
    parse_mountinfo, parse_fdinfo)

MAX_PIDS=256
MAX_TASKS=512
MAX_FDS=256
MAX_TOTAL_FDS=4096
MAX_BYTES=16<<20
MAX_MAPS=4096
MAX_TOTAL_MAPPINGS=16384
HEX=re.compile(rb"[0-9a-fA-F]{1,16}\Z")
DEC=re.compile(rb"0|[1-9][0-9]{0,19}\Z")
PERMS=re.compile(rb"[r-][w-][x-][ps]\Z")


class _MountChecks:
    """Pure parser memo within one complete validation, never a live cache.

    Every raw mountinfo sample is still read and compared. Only exact immutable
    bytes already successfully parsed in this call skip redundant parsing.
    No digest collision, cross-observation state or unknown-value fallback.
    """
    def __init__(self):
        self._seen=set()
        self._size=0

    def check(self,raw):
        require(type(raw) is bytes and 0<len(raw)<=MAX_MOUNTINFO)
        if raw not in self._seen:
            require(len(self._seen)<MAX_TASKS and self._size+len(raw)<=MAX_BYTES)
            parse_mountinfo(raw)
            self._seen.add(raw)
            self._size+=len(raw)


@dataclass(frozen=True,slots=True)
class MappedFile:
    device: tuple
    inode: int
    perms: bytes


def parse_file_maps(raw):
    """Only numeric map metadata; never retain or open mapped paths."""
    require(type(raw) is bytes and len(raw)<=MAX_MOUNTINFO and b"\0" not in raw)
    if not raw: return ()
    require(raw.endswith(b"\n"))
    rows=[]
    prior=0
    lines=raw.splitlines()
    require(len(lines)<=MAX_MAPS)
    for line in lines:
        fields=line.split(maxsplit=5)
        require(len(fields) in (5,6))
        address,perm,offset,dev,ino=fields[:5]
        halves=address.split(b"-")
        d=dev.split(b":")
        require(len(halves)==len(d)==2 and all(HEX.fullmatch(x) for x in (*halves,*d,offset))
                and PERMS.fullmatch(perm) is not None and DEC.fullmatch(ino) is not None)
        begin,end=(int(x,16) for x in halves)
        require(prior<=begin<end)
        prior=end
        inode=int(ino)
        device=tuple(int(x,16) for x in d)
        require(pair(device) and number(inode,0))
        if inode or device!=(0,0):
            rows.append(MappedFile(device,inode,perm))
    return tuple(rows)


@dataclass(frozen=True,slots=True)
class TaskFD:
    number: int
    target: bytes
    meta: StatMeta
    flags: int | None
    mount_id: int | None

    def checked(self,full):
        require(number(self.number,0,(1<<31)-1) and type(self.target) is bytes
                and 0<len(self.target)<=4096 and b"\0" not in self.target
                and type(self.meta) is StatMeta and self.meta.checked())
        if full:
            require(number(self.flags,0) and number(self.mount_id))
        else:
            require(self.flags is self.mount_id is None)
        return self


@dataclass(frozen=True,slots=True)
class TaskContext:
    status: Status
    parent_pid: int
    namespaces: tuple
    uid_map: tuple
    gid_map: tuple
    cgroup: str
    mounts: bytes
    mappings: tuple

    def checked(self,leader,task):
        return self._checked(leader,task,_MountChecks())

    def _checked(self,leader,task,mount_checks):
        require(type(self.status) is Status and self.status.pid==task.pid and self.status.tgid==leader.pid
                and number(self.parent_pid,0,(1<<31)-1)
                and type(self.namespaces) is tuple and len(self.namespaces)==4 and all(number(x) for x in self.namespaces)
                and type(self.uid_map) is type(self.gid_map) is tuple
                and type(self.cgroup) is str and self.cgroup.startswith("/")
                and type(self.mounts) is bytes and len(self.mounts)<=MAX_MOUNTINFO
                and type(self.mappings) is tuple and len(self.mappings)<=MAX_MAPS)
        mount_checks.check(self.mounts)
        for m in self.mappings:
            require(type(m) is MappedFile and pair(m.device) and number(m.inode,0)
                    and (m.inode!=0 or m.device!=(0,0))
                    and type(m.perms) is bytes and PERMS.fullmatch(m.perms))
        return self


@dataclass(frozen=True,slots=True)
class TaskRow:
    leader: PidStamp
    task: PidStamp
    fds: tuple
    context: TaskContext | None

    def checked(self,full):
        return self._checked(full,_MountChecks())

    def _checked(self,full,mount_checks):
        require(type(self.leader) is type(self.task) is PidStamp
                and all(number(x.pid,1,(1<<31)-1) and number(x.start_ticks) for x in (self.leader,self.task))
                and type(self.fds) is tuple and len(self.fds)<=MAX_FDS
                and all(type(f) is TaskFD and f.checked(full) for f in self.fds)
                and tuple(f.number for f in self.fds)==tuple(sorted({f.number for f in self.fds})))
        if full:
            require(type(self.context) is TaskContext)
            self.context._checked(self.leader,self.task,mount_checks)
        else:
            require(self.context is None)
        return self


@dataclass(frozen=True,slots=True)
class TaskInventory:
    pids: tuple
    rows: tuple
    full: bool

    def checked(self,owner,child):
        return self._checked(owner,child,_MountChecks())

    def _checked(self,owner,child,mount_checks):
        require(type(owner) is Owner and owner.checked() and (child is None or type(child) is Process and child.checked())
                and type(self.full) is bool and type(self.pids) is tuple and 0<len(self.pids)<=MAX_PIDS
                and all(number(p,1,(1<<31)-1) for p in self.pids)
                and self.pids==tuple(sorted(set(self.pids)))
                and type(self.rows) is tuple and 0<len(self.rows)<=MAX_TASKS
                and all(type(r) is TaskRow and type(r.fds) is tuple and len(r.fds)<=MAX_FDS for r in self.rows)
                and sum(len(r.fds) for r in self.rows)<=MAX_TOTAL_FDS)
        if self.full:
            require(all(type(r.context) is TaskContext and type(r.context.mappings) is tuple
                        and type(r.context.mounts) is bytes for r in self.rows)
                    and sum(len(r.context.mappings) for r in self.rows)<=MAX_TOTAL_MAPPINGS
                    and sum(len(r.context.mounts) for r in self.rows)<=MAX_BYTES)
        require(all(r._checked(self.full,mount_checks) for r in self.rows))
        by={}
        tids=set()
        for r in self.rows:
            require(r.task.pid not in tids)
            tids.add(r.task.pid)
            by.setdefault(r.leader.pid,[]).append(r)
        require(tuple(by)==self.pids and 1 in by and owner.supervisor.pid in by)
        for pid,rows in by.items():
            stamp=rows[0].leader
            require(all(r.leader==stamp for r in rows)
                    and tuple(r.task.pid for r in rows)==tuple(sorted(r.task.pid for r in rows)))
            own=[r for r in rows if r.task.pid==pid]
            require(len(own)==1 and own[0].task==stamp)
        expected=(owner.supervisor,) if child is None else (owner.supervisor,child)
        for p in expected:
            require(p.pid in by and len(by[p.pid])==1 and by[p.pid][0].task.process()==p)
        return self


@dataclass(frozen=True,slots=True)
class MetadataCensus:
    owner: Owner
    child: Process | None
    started_ns: int
    completed_ns: int
    before: TaskInventory
    after: TaskInventory | None

    def checked(self):
        return self._checked(_MountChecks())

    def _checked(self,mount_checks):
        require(type(self.before) is TaskInventory and number(self.started_ns,0) and number(self.completed_ns,0)
                and 0<=self.completed_ns-self.started_ns<=MAX_AGE_NS)
        self.before._checked(self.owner,self.child,mount_checks)
        if self.before.full:
            require(type(self.after) is TaskInventory and self.after._checked(self.owner,self.child,mount_checks)==self.before)
        else:
            require(self.after is None)
        return self


class GuardCensusIO:
    """Adapter over exact already-gated LinuxBlockedReader private metadata API."""
    def __init__(self,reader): self.r=reader

    @contextmanager
    def proc(self,b):
        fd=self.r._open_dir(("proc",),b)
        try: yield fd
        finally: os.close(fd)

    @contextmanager
    def sub(self,parent,name,b):
        fd=self.r._subdir(parent,name,b)
        try: yield fd
        finally: os.close(fd)

    def pids(self,proc,b): return self.r._pids(proc,b)
    def names(self,fd,limit,b): return self.r._names(fd,limit,b)
    def read(self,fd,name,limit,b): return self.r._read_at(fd,name,limit,b)
    def link(self,fd,name,b): return self.r._link(fd,name,b)
    def stat(self,fd,name,b): return self.r._stat(fd,name,b,follow=True)


class PrimitiveCensusIO:
    """Adapter over exact already-gated ReadOnlyPrimitives metadata API."""
    def __init__(self,reader): self.r=reader
    def proc(self,b): return self.r._dir(("proc",),b)
    def sub(self,parent,name,b): return self.r._subdir(parent,name,b)
    def pids(self,proc,b):
        names=self.r._names(proc,512,b)
        return numeric_names(tuple(x for x in names if x.isascii() and x.isdecimal()),MAX_PIDS,1)
    def names(self,fd,limit,b): return self.r._names(fd,limit,b)
    def read(self,fd,name,limit,b): return self.r._read_at(fd,name,limit,b)[0]
    def link(self,fd,name,b): return self.r._link_at(fd,name,b)
    def stat(self,fd,name,b): return self.r._fd_stat(fd,name,b)


def _scan(io,proc,owner,child,b,full,mount_checks):
    pids=io.pids(proc,b)
    require(1 in pids and owner.supervisor.pid in pids and (child is None or child.pid in pids))
    rows=[]
    count_fds=0
    total=0
    def read(fd,name,limit):
        nonlocal total
        b.check()
        raw=io.read(fd,name,limit,b)
        require(type(raw) is bytes and len(raw)<=limit)
        total+=len(raw); require(total<=MAX_BYTES)
        b.check()
        return raw
    def stamp(fd): return parse_proc_stat(read(fd,"stat",8192))
    def context(t,leader,ts):
        raw_stat=read(t,"stat",8192)
        require(parse_proc_stat(raw_stat)==ts)
        tail=raw_stat[raw_stat.rfind(b") ")+2:-1].split(b" ")
        require(len(tail)>1 and DEC.fullmatch(tail[1]) is not None)
        parent=int(tail[1]); require(number(parent,0,(1<<31)-1))
        status=parse_status(read(t,"status",MAX_SMALL))
        with io.sub(t,"ns",b) as ns:
            ids=tuple(parse_ns_link(io.link(ns,k,b),k) for k in ("mnt","net","pid","user"))
        c=TaskContext(status,parent,ids,parse_id_map(read(t,"uid_map",8192)),parse_id_map(read(t,"gid_map",8192)),
            parse_cgroup_membership(read(t,"cgroup",4096)),read(t,"mountinfo",MAX_MOUNTINFO),
            parse_file_maps(read(t,"maps",MAX_MOUNTINFO)))
        return c._checked(leader,ts,mount_checks)
    for pid in pids:
        with io.sub(proc,str(pid),b) as leaderfd:
            leader=stamp(leaderfd)
            require(leader.pid==pid)
            with io.sub(leaderfd,"task",b) as task:
                tids=numeric_names(io.names(task,MAX_TASKS,b),MAX_TASKS,1)
                require(pid in tids and len(rows)+len(tids)<=MAX_TASKS)
                if pid==owner.supervisor.pid or (child is not None and pid==child.pid):
                    require(tids==(pid,) and leader.process()==(owner.supervisor if pid==owner.supervisor.pid else child))
                for tid in tids:
                    with io.sub(task,str(tid),b) as t:
                        ts=stamp(t); require(ts.pid==tid)
                        before=context(t,leader,ts) if full else None
                        with io.sub(t,"fd",b) as fds:
                            def one(n,infos=None):
                                nonlocal total
                                name=str(n)
                                target=io.link(fds,name,b)
                                total+=len(target); require(total<=MAX_BYTES)
                                meta=io.stat(fds,name,b)
                                if full:
                                    info=parse_fdinfo(read(infos,name,8192))
                                    require(info.inode==meta.inode)
                                    return TaskFD(n,target,meta,info.flags,info.mount_id).checked(True)
                                return TaskFD(n,target,meta,None,None).checked(False)
                            def all_fds(infos=None):
                                nonlocal count_fds
                                # Open owned metadata fdinfo directory before
                                # enumerating own FD numbers; do not omit it.
                                nums=numeric_names(io.names(fds,MAX_FDS,b),MAX_FDS,0)
                                count_fds+=len(nums); require(count_fds<=MAX_TOTAL_FDS)
                                out=[]
                                for n in nums:
                                    a=one(n,infos); require(one(n,infos)==a); out.append(a)
                                require(numeric_names(io.names(fds,MAX_FDS,b),MAX_FDS,0)==nums)
                                return out
                            if full:
                                with io.sub(t,"fdinfo",b) as infos:
                                    frows=all_fds(infos)
                            else:
                                frows=all_fds()
                        if full: require(context(t,leader,ts)==before)
                        require(stamp(t)==ts)
                        rows.append(TaskRow(leader,ts,tuple(frows),before))
                require(numeric_names(io.names(task,MAX_TASKS,b),MAX_TASKS,1)==tids)
            require(stamp(leaderfd)==leader)
    require(io.pids(proc,b)==pids)
    return TaskInventory(pids,tuple(rows),full)._checked(owner,child,mount_checks)


def _confirm_task_stamps(io,proc,first,b):
    # Ownership-only blocked mode retains the original second global
    # identity/task census. It does NOT claim full namespace/FDInfo evidence.
    by={}
    for r in first.rows: by.setdefault(r.leader.pid,[]).append(r)
    for pid,rows in by.items():
        with io.sub(proc,str(pid),b) as leader:
            require(parse_proc_stat(io.read(leader,"stat",8192,b))==rows[0].leader)
            with io.sub(leader,"task",b) as task:
                tids=tuple(r.task.pid for r in rows)
                require(numeric_names(io.names(task,MAX_TASKS,b),MAX_TASKS,1)==tids)
                for r in rows:
                    with io.sub(task,str(r.task.pid),b) as t:
                        require(parse_proc_stat(io.read(t,"stat",8192,b))==r.task)
                require(numeric_names(io.names(task,MAX_TASKS,b),MAX_TASKS,1)==tids)
            require(parse_proc_stat(io.read(leader,"stat",8192,b))==rows[0].leader)
    require(io.pids(proc,b)==first.pids)


def scan_task_fds(io,owner,child,b,*,full):
    """Private caller-gated walk. No target opens or implied host authority."""
    require(type(owner) is Owner and owner.checked() and type(full) is bool
            and (child is None or type(child) is Process and child.checked()))
    started=b.check()
    mount_checks=_MountChecks()
    with io.proc(b) as proc:
        first=_scan(io,proc,owner,child,b,full,mount_checks)
        if full:
            second=_scan(io,proc,owner,child,b,True,mount_checks)
            require(second==first)
        else:
            _confirm_task_stamps(io,proc,first,b)
            second=None
    return MetadataCensus(owner,child,started,b.check(),first,second)._checked(mount_checks)


def special_owners(census,keys):
    census.checked()
    require(type(keys) is tuple and len(set(keys))==len(keys))
    holders={k:set() for k in keys}
    for r in census.before.rows:
        for fd in r.fds:
            key=(fd.meta.dev,fd.meta.inode)
            if key in holders:
                require(r.leader.pid>1)  # PID1 holder is a refusal, never omitted
                holders[key].add((r.leader.process(),fd.number))
    return tuple((dev,ino,tuple(sorted(v))) for (dev,ino),v in holders.items())
