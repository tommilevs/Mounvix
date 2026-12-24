"""Pre-launch Capture admission for the disposable guest model only.

No live reader, privileged operation, process, mount or receipt generator here.
Only reviewed independent sources may produce these typed observations. Exact
types/values are not authentication or proof that any guest is isolated.
"""
from dataclasses import dataclass
import os
import socket
import stat
import time

from fence import Capture, ContentReceipt, Credentials, Endpoint, Observation, Owner, Process, VolumeView
from guest_launch import ExecutableProof, Plan, Preflight, UID, GID, CHILD, START_NS, RUN_NS, Refused, need
from linux_observation import (FDRecord, StatMeta, ProcSnapshot, INITIAL_ID_MAP,
    parse_proc_stat, parse_status, parse_ns_link, parse_id_map, parse_cgroup_membership,
    parse_fdinfo)
from supervisor import HEX64

MAX_AGE_NS = 250_000_000
EXPECTED_CREDS = Credentials(UID,GID,(),(0,0,0,0,0),True)


@dataclass(frozen=True)
class HeldBaseline:
    plan: Plan
    owner: Owner
    hold_id: str
    executable: ExecutableProof
    views: tuple
    receipts: tuple
    started_ns: int
    completed_ns: int


@dataclass(frozen=True)
class CapturePolicy:
    # These are mandatory independent observations, never inferred from
    # paths or successful reads. No default, true-by-construction adapter.
    plan: Plan
    owner: Owner
    hold_id: str
    observed_ns: int
    host_admission: bool
    nondelegated: bool
    migration_blocked: bool
    device_acl_exact: bool
    raw_child_read_approved: bool
    namespace_policy_exact: bool
    task_inventory_complete: bool
    raw_alias_inventory_complete: bool
    exclusive_ro_retained: bool
    executable_no_writers: bool
    endpoint_inventory_complete: bool


@dataclass(frozen=True)
class FDOwners:
    device: tuple
    inode: int
    holders: tuple  # exact tuple of (Process, fd-number), independent full scan


@dataclass(frozen=True)
class LeaseEvidence:
    child_inode: int
    parent_inode: int
    parent_fd: int
    family: int
    kind: int
    child_peer_pid: int  # SO_PEERCRED of root creator from child endpoint
    child_peer_uid: int
    child_peer_gid: int
    parent_passcred: bool  # already armed before fork, NOT a received record


@dataclass(frozen=True)
class ListenerEvidence:
    inode: int
    family: int
    kind: int
    address: str
    port: int
    net_ns: int
    accepting: bool


@dataclass(frozen=True)
class BlockedSnapshot:
    plan: Plan
    owner: Owner
    hold_id: str
    observed_ns: int
    started_ns: int
    child: ProcSnapshot
    root: ProcSnapshot
    members: tuple
    child_tasks: tuple
    root_tasks: tuple
    null: StatMeta
    lease: LeaseEvidence
    listener: ListenerEvidence
    owners: tuple
    views: tuple
    executable: ExecutableProof


def _current(observed, now):
    need(type(observed) is int and 0 <= now-observed <= MAX_AGE_NS)


def _records(proc):
    need(type(proc) is ProcSnapshot and type(proc.fds) is tuple and len(proc.fds) <= 256
         and type(proc.fd_before) is tuple and type(proc.fd_after) is tuple
         and proc.fd_before == proc.fd_after)
    records = {}
    for rec in proc.fds:
        need(type(rec) is FDRecord and type(rec.number) is int and 0 <= rec.number < 1<<31
             and rec.number not in records and type(rec.target) is bytes and 0 < len(rec.target) <= 4096
             and b"\0" not in rec.target and rec.target == rec.target_after
             and type(rec.meta) is StatMeta and type(rec.meta_after) is StatMeta and rec.meta.checked() == rec.meta_after)
        info, after = parse_fdinfo(rec.info), parse_fdinfo(rec.info_after)
        need((info.flags,info.mount_id,info.inode) == (after.flags,after.mount_id,after.inode)
             and info.inode == rec.meta.inode)
        records[rec.number] = (rec, info)
    need(tuple(sorted(records)) == tuple(sorted(proc.fd_before)) and len(records) == len(proc.fd_before))
    return records


def _proc(proc, stamp, owner, *, child, cgroup, blocked=True):
    need(type(proc) is ProcSnapshot and parse_proc_stat(proc.stat_before).process() == stamp
         and parse_proc_stat(proc.stat_after).process() == stamp)
    status = parse_status(proc.status)
    need(status == parse_status(proc.status_after) and status.pid == status.tgid == stamp.pid)
    if child:
        # Trusted stub must be asleep on its still-unreleased gate. D-state
        # and a running/unknown process are not an accepted blocked snapshot.
        need(all(raw.rsplit(b") ",1)[-1].split(b" ",1)[0] in ((b"S",) if blocked else (b"R",b"S"))
                 for raw in (proc.stat_before,proc.stat_after)))
        need(status.credentials() == EXPECTED_CREDS)
    else:
        need(status.uid == status.gid == (0,0,0,0))
    need(type(proc.namespaces) is tuple and len(proc.namespaces) == 4
         and proc.namespaces == proc.namespaces_after)
    ns = tuple(parse_ns_link(v,k) for k,v in zip(("mnt","net","pid","user"),proc.namespaces))
    need(ns[:3] == (owner.mount_ns, owner.net_ns, owner.pid_ns)
         and all(parse_id_map(v) == INITIAL_ID_MAP for v in
                 (proc.uid_map,proc.uid_map_after,proc.gid_map,proc.gid_map_after)))
    group = parse_cgroup_membership(proc.cgroup)
    need(group == parse_cgroup_membership(proc.cgroup_after))
    need(group == cgroup if child else group != cgroup and not group.startswith(cgroup+"/"))
    return _records(proc),ns[3]


def _key(row):
    return row[0].meta.dev,row[0].meta.inode


def _mode(row, access, cloexec):
    flags = row[1].flags
    need(flags & os.O_ACCMODE == access and bool(flags & os.O_CLOEXEC) is cloexec
         and not flags & (os.O_PATH | os.O_APPEND | os.O_ASYNC))


def _named(row, kind, access, cloexec):
    rec,info = row
    _mode(row,access,cloexec)
    if kind == "pipe":
        need(stat.S_ISFIFO(rec.meta.mode) and rec.target == b"pipe:[%d]" % rec.meta.inode)
    else:
        need(kind=="socket" and stat.S_ISSOCK(rec.meta.mode)
             and rec.target == b"socket:[%d]" % rec.meta.inode)


def _counterpart(root, row, kind, access):
    found = [n for n,r in root.items() if _key(r) == _key(row)]
    need(len(found)==1)
    n=found[0]
    need(root[n][0].meta==row[0].meta and root[n][1].mount_id==row[1].mount_id)
    if kind=="pipe":
        _named(root[n],"pipe",access,True)
    else:
        _mode(root[n],access,True)
        need(root[n][0].target == row[0].target and root[n][1].mount_id == row[1].mount_id)
    return n


def _ownership(expected, observed):
    need(type(observed) is tuple and len(observed)==len(expected))
    actual={}
    for record in observed:
        need(type(record) is FDOwners and (record.device,record.inode) not in actual
             and type(record.device) is tuple and len(record.device)==2 and all(type(x) is int for x in record.device)
             and type(record.inode) is int and record.inode>0
             and type(record.holders) is tuple and len(set(record.holders))==len(record.holders)
             and all(type(x) is tuple and len(x)==2 and type(x[0]) is Process
                     and x[0].checked()==x[0] and type(x[1]) is int and x[1]>=0 for x in record.holders))
        actual[(record.device,record.inode)]=set(record.holders)
    need(actual==expected)


class CaptureAdapter:
    """Single-use typed adapter for before-fork then after-drop evidence.

    No actual read callback is supplied by this module. The slow original
    raw/tree digest has its own timestamp, and is carried only while the same
    independently retained immutable RO hold is proved currently.
    """
    def __init__(self, *, plan, owner, preflight, baseline, policy, watchdog,
                 read_blocked, clock=time.monotonic_ns):
        need(type(plan) is Plan and type(owner) is Owner and owner.checked().boot_id==plan.boot_id
             and type(preflight) is Preflight and type(baseline) is HeldBaseline
             and all(callable(x) for x in (policy,watchdog,read_blocked,clock)))
        self.plan,self.owner,self.preflight,self.baseline=plan,owner,preflight,baseline
        self.policy,self.watchdog,self.read_blocked,self.clock=policy,watchdog,read_blocked,clock
        self.state="idle"; self.last=-1; self.stop_ns=None; self.admitted_ns=None
        self.capture=None

    def now(self):
        now=self.clock()
        need(type(now) is int and now>=0 and now>=self.last)
        self.last=now
        return now

    def _fresh_hold(self):
        from guest_controller import WatchdogWindow
        owner,plan,baseline=self.owner,self.plan,self.baseline
        evidence=self.policy()
        window=self.watchdog()
        now=self.now()
        need(type(evidence) is CapturePolicy and (evidence.plan,evidence.owner,evidence.hold_id)==(plan,owner,baseline.hold_id))
        _current(evidence.observed_ns,now)
        need(all(x is True for x in (evidence.host_admission,evidence.nondelegated,evidence.migration_blocked,
                evidence.device_acl_exact,evidence.raw_child_read_approved,evidence.namespace_policy_exact,
                evidence.task_inventory_complete,evidence.raw_alias_inventory_complete,evidence.exclusive_ro_retained,
                evidence.executable_no_writers,evidence.endpoint_inventory_complete)))
        need(type(window) is WatchdogWindow and (window.nonce,window.plan_sha,window.dmi_uuid,window.owner)
             ==(plan.nonce,plan.digest,plan.dmi_uuid,owner) and type(window.stop_ns) is int and now<window.stop_ns)
        _current(window.observed_ns,now)
        if self.stop_ns is None:
            need(now+START_NS < window.stop_ns <= now+START_NS+RUN_NS+5_000_000_000)
            self.stop_ns=window.stop_ns
        else:
            need(window.stop_ns==self.stop_ns)
        return now

    def prepare(self):
        need(self.state=="idle")
        try:
            from guest_observer_binding import BlockedObserverBinding
            if type(self.read_blocked) is BlockedObserverBinding:
                need(self.read_blocked.matches_adapter(self) and self.read_blocked.state=="idle")
            b,p=self.baseline,self.preflight
            now=self._fresh_hold()
            need((b.plan,b.owner,b.executable,b.views,b.receipts)==(self.plan,self.owner,p.executable,p.volumes,p.content)
                 and p.owner==self.owner and p.prior_boot_id==self.plan.prior_boot_id
                 and p.boot_transition_verified is True and self.plan.prior_boot_id!=self.plan.boot_id
                 and self.plan.instance_id=="mounvix-r1-plan-"+self.plan.nonce+"-dedicated-r1"
                 and type(b.hold_id) is str and HEX64.fullmatch(b.hold_id)
                 and b.hold_id!="0"*64 and type(b.started_ns) is int and type(b.completed_ns) is int
                 and 0<=b.started_ns<=b.completed_ns<=p.observed_ns<=now)
            _current(p.observed_ns,now)
            need(type(p.executable) is ExecutableProof and p.executable.checked(self.plan)==p.executable
                 and all(x is True for x in (p.empty_cgroup,p.nondelegated,p.migration_blocked,
                    p.device_acl_exact,p.host_admission,p.raw_child_read_approved))
                 and type(b.views) is tuple and type(b.receipts) is tuple and len(b.views)==len(b.receipts)==2)
            for view,receipt,volume in zip(b.views,b.receipts,self.plan.volumes):
                need(type(view) is VolumeView and view.checked().volume.wire()==volume.wire()
                     and view.volume.device==volume.dev and view.volume.raw_path==volume.raw_path
                     and type(receipt) is ContentReceipt and receipt.checked().device==volume.dev and receipt.size_bytes==volume.size)
            self.admitted_ns=now
            self.state="prepared"
            return True
        except Exception:
            self.state="quarantined"
            if type(self.read_blocked) is BlockedObserverBinding: self.read_blocked.hold()
            raise Refused("prelaunch independent evidence unavailable") from None

    def __call__(self, leader, endpoint):
        need(self.state=="prepared")
        try:
            self._fresh_hold()
            s=self.read_blocked(leader,endpoint)
            now=self._fresh_hold()
            need(now<self.admitted_ns+START_NS and type(s) is BlockedSnapshot
                 and (s.plan,s.owner,s.hold_id,s.views,s.executable)==(self.plan,self.owner,self.baseline.hold_id,
                         self.baseline.views,self.baseline.executable))
            _current(s.observed_ns,now)
            need(type(s.started_ns) is int and self.admitted_ns<=s.started_ns<=s.observed_ns
                 and s.observed_ns-s.started_ns<=MAX_AGE_NS
                 and type(leader) is Process and leader.checked()==leader and leader!=self.owner.supervisor
                 and type(endpoint) is Endpoint and endpoint.checked()==endpoint and endpoint.net_ns==self.owner.net_ns
                 and s.members==(leader,) and s.child_tasks==(leader.pid,) and s.root_tasks==(self.owner.supervisor.pid,))
            child,user=_proc(s.child,leader,self.owner,child=True,cgroup=self.plan.membership)
            root,root_user=_proc(s.root,self.owner.supervisor,self.owner,child=False,cgroup=self.plan.membership)
            need(user==root_user)
            need(set(range(6))<=set(child) and len(child)==9 and all(n>=10 for n in set(child)-set(range(6))))
            need(type(s.null) is StatMeta and stat.S_ISCHR(s.null.checked().mode) and s.null.rdev==(1,3)
                 and s.null.uid==s.null.gid==0)
            for n in range(3):
                _mode(child[n],os.O_RDWR,False)
                need(child[n][0].target==b"/dev/null" and child[n][0].meta==s.null)
            _named(child[3],"pipe",os.O_RDONLY,False)
            _named(child[4],"socket",os.O_RDWR,False)
            _named(child[5],"socket",os.O_RDWR,False)
            extra={n:r for n,r in child.items() if n>=10}
            ef=[n for n,row in extra.items() if stat.S_ISREG(row[0].meta.mode)]
            need(len(ef)==1)
            en=ef[0]; er=child[en]; ex=s.executable
            _mode(er,os.O_RDONLY,True)
            need(_key(er)==(ex.device,ex.inode) and er[1].mount_id==ex.mount_id
                 and er[0].target==(self.plan.run_dir+"/"+CHILD).encode()
                 and (er[0].meta.uid,er[0].meta.gid,er[0].meta.nlink)==(0,GID,1)
                 and stat.S_IMODE(er[0].meta.mode)==0o550)
            gn=[n for n in extra if n!=en and child[n][1].flags&os.O_ACCMODE==os.O_RDONLY]
            rn=[n for n in extra if n!=en and child[n][1].flags&os.O_ACCMODE==os.O_WRONLY]
            need(len(gn)==len(rn)==1)
            g,r=gn[0],rn[0]
            _named(child[g],"pipe",os.O_RDONLY,True)
            _named(child[r],"pipe",os.O_WRONLY,True)
            pairs=((3,_counterpart(root,child[3],"pipe",os.O_WRONLY)),
                   (g,_counterpart(root,child[g],"pipe",os.O_WRONLY)),
                   (r,_counterpart(root,child[r],"pipe",os.O_RDONLY)),
                   (en,_counterpart(root,er,"exec",os.O_RDONLY)))
            l=s.lease
            need(type(l) is LeaseEvidence and (l.family,l.kind)==(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                 and l.child_inode==endpoint.child_lease_inode==child[4][0].meta.inode
                 and l.parent_inode!=l.child_inode and l.parent_fd in root
                 and l.parent_inode==root[l.parent_fd][0].meta.inode
                 and (l.child_peer_pid,l.child_peer_uid,l.child_peer_gid)==(self.owner.supervisor.pid,0,0)
                 and l.parent_passcred is True)
            _named(root[l.parent_fd],"socket",os.O_RDWR,True)
            t=s.listener
            need(type(t) is ListenerEvidence and (t.family,t.kind)==(socket.AF_INET,socket.SOCK_STREAM)
                 and (t.inode,t.address,t.port,t.net_ns)==(endpoint.listener_inode,"127.0.0.1",endpoint.port,endpoint.net_ns)
                 and t.inode==child[5][0].meta.inode and t.accepting is True)
            expected={}
            for cn,pn in pairs:
                need(_key(child[cn]) not in expected)
                expected[_key(child[cn])]={(leader,cn),(self.owner.supervisor,pn)}
            for row,holder in ((child[4],(leader,4)),(child[5],(leader,5)),
                               (root[l.parent_fd],(self.owner.supervisor,l.parent_fd))):
                need(_key(row) not in expected)
                expected[_key(row)]={holder}
            _ownership(expected,s.owners)
            self.null=s.null; self.user_ns=user
            self.capture=Capture(self.owner,leader,EXPECTED_CREDS,endpoint,
                                 tuple(v.volume for v in self.baseline.views),self.baseline.receipts).checked()
            self.state="captured"
            from guest_observer_binding import BlockedObserverBinding
            if type(self.read_blocked) is BlockedObserverBinding:
                need(self.read_blocked.accept_capture(self,s,self.capture) is True)
            return self.capture
        except Exception:
            self.state="quarantined"; self.capture=None
            from guest_observer_binding import BlockedObserverBinding
            if type(self.read_blocked) is BlockedObserverBinding: self.read_blocked.hold()
            raise Refused("blocked capture independent proof unavailable") from None


@dataclass(frozen=True)
class PostExecInventory:
    plan: Plan
    owner: Owner
    hold_id: str
    sequence: int
    started_ns: int
    observed_ns: int
    child: ProcSnapshot
    task_ids: tuple
    views: tuple
    executable: ExecutableProof
    proc_mount_id: int
    proc_device: tuple


@dataclass(frozen=True)
class PostExecSample:
    observation: Observation
    inventory: PostExecInventory | None


def _ro(row):
    flags=row[1].flags
    need(flags & os.O_ACCMODE==os.O_RDONLY and flags & os.O_CLOEXEC
         and not flags & (os.O_APPEND|os.O_ASYNC))


def _known_postexec(records, capture, null, phase, proc_mount_id, proc_device):
    # Quiescent exact source roles. Unknown accepted sockets/transient FDs
    # HOLD. No broad /proc, /dev, directory or socket wildcard.
    need(set(range(3))<=set(records) and type(proc_mount_id) is int and proc_mount_id>0
         and type(proc_device) is tuple and len(proc_device)==2 and all(type(x) is int and x>=0 for x in proc_device))
    lease_count=listener_count=0
    runtime=set()
    for n,row in records.items():
        rec,info=row
        meta=rec.meta
        if n<3:
            _mode(row,os.O_RDWR,False)
            need(rec.target==b"/dev/null" and meta==null)
            continue
        if stat.S_ISSOCK(meta.mode):
            _named(row,"socket",os.O_RDWR,True)
            if meta.inode==capture.endpoint.child_lease_inode:
                lease_count+=1
            elif meta.inode==capture.endpoint.listener_inode:
                listener_count+=1
            else:
                need(False)
            continue
        # Exact Go1.27.4 runtime/netpoll_epoll.go netpollinit roles.
        if rec.target in (b"anon_inode:[eventpoll]",b"anon_inode:[eventfd]"):
            need(stat.S_IFMT(meta.mode)==0 and rec.target not in runtime)
            _mode(row,os.O_RDWR,True)
            runtime.add(rec.target)
            continue
        admitted=False
        for index,v in enumerate(capture.volumes):
            path=v.path.encode()
            if rec.target==v.raw_path.encode():
                _ro(row)
                need(stat.S_ISBLK(meta.mode) and (meta.dev,meta.inode,meta.rdev)==(v.raw_node_fs,v.raw_node_inode,v.device)
                     and (meta.uid,meta.gid,meta.nlink)==(0,GID,1) and stat.S_IMODE(meta.mode)==0o440)
                admitted=True; break
            if rec.target==path:
                _ro(row)
                need(stat.S_ISDIR(meta.mode) and _key(row)==(v.device,v.root_inode) and info.mount_id==v.mount_id
                     and (meta.uid,meta.gid)==(UID,GID) and stat.S_IMODE(meta.mode)==(0o700 if index==0 else 0o500))
                admitted=True; break
            if rec.target==path+b"/.mounvix-volume-id":
                _ro(row)
                need(stat.S_ISREG(meta.mode) and _key(row)==(v.device,v.marker_inode) and info.mount_id==v.mount_id
                     and (meta.uid,meta.gid,meta.nlink)==(UID,GID,1) and stat.S_IMODE(meta.mode)==0o400)
                admitted=True; break
            names=(b"config.json",b"users.json",b"shares.json") if index==0 else (b"file.txt",)
            if rec.target in tuple(path+b"/"+name for name in names):
                _ro(row)
                need(stat.S_ISREG(meta.mode) and meta.dev==v.device and info.mount_id==v.mount_id
                     and (meta.uid,meta.gid,meta.nlink)==(UID,GID,1) and stat.S_IMODE(meta.mode)==(0o600 if index==0 else 0o400))
                admitted=True; break
        if admitted:
            continue
        # Go VolumeGuard current mount and pinned fdMountID read only.
        prefix=f"/proc/{capture.leader.pid}/".encode()
        proc_paths=(prefix+b"mountinfo",)+tuple(prefix+b"fdinfo/"+str(x).encode() for x in records)
        need(rec.target in proc_paths and stat.S_ISREG(meta.mode) and meta.dev==proc_device
             and info.mount_id==proc_mount_id)
        _ro(row)
    need(lease_count==1 and listener_count==(1 if phase=="live" else 0))


def validate_postexec(adapter, sample, phase):
    """Mandatory supplied complete raw inventory, only actual source roles.

    No reader is provided. A TLS accepted connection or other unknown
    legitimate descriptor currently refuses, pending a reviewed exact
    ownership adapter. Nothing here proves ongoing host isolation.
    """
    need(type(adapter) is CaptureAdapter and adapter.state=="captured" and phase in ("live","drain")
         and type(sample) is PostExecSample and type(sample.observation) is Observation
         and type(sample.inventory) is PostExecInventory)
    try:
        now=adapter._fresh_hold()
        inv,obs=sample.inventory,sample.observation
        need((inv.plan,inv.owner,inv.hold_id,inv.views,inv.executable)==(adapter.plan,adapter.owner,
             adapter.baseline.hold_id,adapter.baseline.views,adapter.baseline.executable)
             and inv.sequence==obs.sequence and inv.observed_ns==obs.observed_ns)
        _current(inv.observed_ns,now)
        need(type(inv.started_ns) is int and adapter.admitted_ns<=inv.started_ns<=inv.observed_ns
             and inv.observed_ns-inv.started_ns<=MAX_AGE_NS
             and type(inv.task_ids) is tuple and 0<len(inv.task_ids)<=256
             and all(type(x) is int and x>1 for x in inv.task_ids)
             and len(set(inv.task_ids))==len(inv.task_ids) and adapter.capture.leader.pid in inv.task_ids)
        child,user=_proc(inv.child,adapter.capture.leader,adapter.owner,child=True,cgroup=adapter.plan.membership,blocked=False)
        need(user==adapter.user_ns and obs.owner==adapter.owner and obs.complete is True
             and obs.leader_now==adapter.capture.leader and obs.credentials==EXPECTED_CREDS
             and obs.volumes==adapter.baseline.views and obs.members==(adapter.capture.leader,)
             and obs.endpoint==(adapter.capture.endpoint if phase=="live" else None))
        _known_postexec(child,adapter.capture,adapter.null,phase,inv.proc_mount_id,inv.proc_device)
        now=adapter._fresh_hold()
        _current(inv.observed_ns,now)
        return obs
    except Exception:
        adapter.state="quarantined"
        raise Refused("postexec independent descriptor proof unavailable") from None
