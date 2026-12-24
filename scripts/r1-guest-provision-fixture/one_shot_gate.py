"""One-shot guest provisioning *permit gate*, not a mutation executor.

No mkfs, mount, namespace, raw I/O, command invocation, or real adapter.
A reviewed independent guest/hypervisor evidence producer must drive the
fixed plan. Durable journal existence is terminal, even on torn records,
failed verification, reboot or changed nonce. Never retry or resume.
"""
from dataclasses import dataclass
import json
import os
import stat
import sys
import time

from provision import (Action, Expected, FileDigest, GIB, MAX_AGE_NS, Observation,
    Plan, Refused, Role, SHA, UUID, Step, ZeroProof, admit, canonical, digest,
    exact_hex, number, pair, require)

JOURNAL_DIR = ("var","lib","mounvix-r1-lab")
JOURNAL_NAME = "provision-attempt-v1"
BOOTSTRAP_PHASE = "dedicated-r1-bootstrap-complete"


@dataclass(frozen=True)
class HostAdmission:
    expected: Expected
    prior_boot_id: str  # exact independently verified actual first-bootstrap receipt
    plan_digest: str
    vmid: int
    hypervisor_config_sha: str
    hold_id: str
    artifact_sha: str
    artifact_size: int
    journal_dir_inode: int
    observed_ns: int
    hard_deadline_ns: int
    phase: str
    exact_owned_vm: bool
    host_one_shot_reserved: bool  # independent persistent host reservation, not the guest journal
    boot_transition_verified: bool
    no_nic: bool
    no_passthrough: bool
    exact_new_synthetic_disks: bool
    root_seed_excluded: bool
    pin_generation_retained: bool
    watchdog_current: bool
    namespace_policy_exact: bool
    device_acl_exact: bool
    no_migration: bool
    task_inventory_complete: bool


@dataclass(frozen=True)
class RawNode:
    path: str
    device: tuple
    node_fs: tuple
    inode: int
    uid: int
    gid: int
    mode: int
    nlink: int


@dataclass(frozen=True)
class Mount:
    path: str
    source: str
    device: tuple
    inode: int
    mount_id: int
    uuid: str
    private: bool
    mount_ro: bool
    superblock_ro: bool
    nosuid: bool
    nodev: bool
    noexec: bool


@dataclass(frozen=True)
class FileEvidence:
    receipt: FileDigest
    uid: int
    gid: int
    mode: int
    nlink: int


@dataclass(frozen=True)
class LostFound:
    name: str
    uid: int
    gid: int
    mode: int
    empty: bool


@dataclass(frozen=True)
class DeviceWitness:
    role: Role
    device: tuple
    serial: str
    size: int
    pin: str
    whole_disk: bool
    pin_held: bool
    alias_inventory_complete: bool
    mount_inventory_complete: bool
    aliases: tuple
    mounts: tuple
    signatures: tuple
    partitions: tuple
    holders: tuple
    other_writers: tuple
    zero: ZeroProof | None
    filesystem_uuid: str | None
    block_ro: bool
    raw: RawNode | None
    mount: Mount | None
    root_uid: int | None
    root_gid: int | None
    root_mode: int | None
    lost_found: LostFound | None
    files: tuple
    readback_verified: bool
    ro_verified: bool
    final_verified: bool


@dataclass(frozen=True)
class ExecutableWitness:
    path: str
    device: tuple
    inode: int
    mount_id: int
    sha: str
    size: int
    uid: int
    gid: int
    mode: int
    nlink: int
    mount_ro: bool
    superblock_ro: bool
    private: bool
    exec_enabled: bool
    nosuid: bool
    nodev: bool
    no_writers: bool
    no_file_caps: bool


@dataclass(frozen=True)
class ChildAccess:
    uid: int
    gid: int
    state_read: bool
    content_read: bool
    raw_read: bool
    raw_write_denied: bool
    metadata_denied: bool
    traversal_listing_denied: bool
    no_probe_tasks: bool


@dataclass(frozen=True)
class RuntimeWitness:
    reserved: bool
    run_dir: str | None
    meta_dir: str | None
    meta_uid: int | None
    meta_gid: int | None
    meta_mode: int | None
    traversal_uid: int | None
    traversal_gid: int | None
    traversal_mode: int | None
    mount_ns: int
    net_ns: int
    private_propagation: bool
    lo_only: bool
    private_dev_fs: tuple | None
    cgroup_path: str | None
    cgroup_device: tuple | None
    cgroup_inode: int | None
    cgroup_empty: bool
    nondelegated: bool
    executable: ExecutableWitness | None
    child_access: ChildAccess | None


@dataclass(frozen=True)
class StageSnapshot:
    host: HostAdmission
    observed_ns: int
    devices: tuple
    runtime: RuntimeWitness


@dataclass(frozen=True)
class StepPermit:
    plan_digest: str
    index: int
    step_digest: str
    intent_digest: str
    issued_ns: int
    step: Step


@dataclass(frozen=True)
class StepReceipt:
    plan_digest: str
    index: int
    step_digest: str
    intent_digest: str
    snapshot: StageSnapshot


def _fresh(observed, now):
    require(number(now) and number(observed) and 0<=now-observed<=MAX_AGE_NS)


def _host(host,plan,now,baseline=None):
    require(type(host) is HostAdmission and type(host.expected) is Expected and host.expected==plan.expected
            and type(host.plan_digest) is str and host.plan_digest==digest(plan)
            and exact_hex(host.prior_boot_id,UUID) and host.prior_boot_id==plan.expected.prior_boot_id
            and host.prior_boot_id!=plan.expected.boot_id
            and plan.expected.instance_id=="mounvix-r1-plan-"+plan.expected.nonce+"-dedicated-r1")
    _fresh(host.observed_ns,now)
    require(number(host.hard_deadline_ns) and now<host.hard_deadline_ns)
    require(number(host.vmid,100,999999999) and exact_hex(host.hypervisor_config_sha,SHA)
            and exact_hex(host.hold_id,SHA) and exact_hex(host.artifact_sha,SHA)
            and number(host.artifact_size,64,32<<20) and number(host.journal_dir_inode)
            and host.phase==BOOTSTRAP_PHASE and all(x is True for x in
                (host.exact_owned_vm,host.host_one_shot_reserved,host.boot_transition_verified,host.no_nic,host.no_passthrough,host.exact_new_synthetic_disks,
                 host.root_seed_excluded,host.pin_generation_retained,host.watchdog_current,
                host.namespace_policy_exact,host.device_acl_exact,host.no_migration,host.task_inventory_complete)))
    if baseline is not None:
        # Exact identity/hold/artifact/boot path, only observation timestamp refreshes.
        require(tuple(getattr(host,k) for k in ("expected","prior_boot_id","plan_digest","vmid","hypervisor_config_sha","hold_id",
            "artifact_sha","artifact_size","journal_dir_inode","hard_deadline_ns","phase"))==
            tuple(getattr(baseline,k) for k in ("expected","prior_boot_id","plan_digest","vmid","hypervisor_config_sha","hold_id",
            "artifact_sha","artifact_size","journal_dir_inode","hard_deadline_ns","phase")))


def _fs_pair(dev):
    return type(dev) is tuple and len(dev)==2 and all(number(x,0,(1<<32)-1) for x in dev)


def _st_dev(st):
    return (os.major(st.st_dev),os.minor(st.st_dev))


def _open_dir(components):
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    fd=os.open("/",flags)
    try:
        for name in components:
            nxt=os.open(name,flags,dir_fd=fd)
            os.close(fd); fd=nxt
        return fd
    except BaseException:
        os.close(fd); raise


def _fixed_read(parts,maximum=128):
    d=_open_dir(parts[:-1])
    try:
        fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=d)
        try:
            require(stat.S_ISREG(os.fstat(fd).st_mode))
            data=bytearray()
            while len(data)<=maximum:
                part=os.read(fd,maximum+1-len(data))
                if not part: break
                data.extend(part)
                require(len(data)<=maximum)
            return bytes(data)
        finally: os.close(fd)
    finally: os.close(d)


def _local_gate(expected):
    """Fixed local read-only gate. Never invoked by fixture tests."""
    require(sys.platform=="linux" and os.uname().machine=="x86_64"
            and os.getresuid()==os.getresgid()==(0,0,0)
            and exact_hex(expected.prior_boot_id,UUID) and expected.prior_boot_id!=expected.boot_id
            and expected.instance_id=="mounvix-r1-plan-"+expected.nonce+"-dedicated-r1")
    def eq(parts,value):
        raw=value.encode("ascii")
        require(_fixed_read(parts) in (raw,raw+b"\n"))
    dmi=("sys","devices","virtual","dmi","id")
    eq(dmi+("sys_vendor",),"QEMU")
    eq(dmi+("product_uuid",),expected.dmi_uuid)
    eq(("proc","sys","kernel","random","boot_id"),expected.boot_id)
    eq(("var","lib","cloud","data","instance-id"),expected.instance_id)
    net=_open_dir(("sys","class","net"))
    try:
        require(tuple(os.listdir(net))==("lo",)
                and os.readlink("lo",dir_fd=net) in ("../../devices/virtual/net/lo","/sys/devices/virtual/net/lo"))
    finally: os.close(net)
    eq(("sys","devices","virtual","net","lo","type"),"772")
    require(_st_dev(os.stat("/"))==expected.root_device)


def _journal_dir(expected,host):
    # Fixed boot-volume ancestors, no symlinks, no alternate filesystem.
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    fd=os.open("/",flags)
    try:
        for name in JOURNAL_DIR:
            st=os.fstat(fd)
            require(_st_dev(st)==expected.root_device and st.st_uid==st.st_gid==0
                    and stat.S_ISDIR(st.st_mode) and not st.st_mode&0o022)
            nxt=os.open(name,flags,dir_fd=fd)
            os.close(fd); fd=nxt
        st=os.fstat(fd)
        require(_st_dev(st)==expected.root_device and st.st_ino==host.journal_dir_inode
                and stat.S_ISDIR(st.st_mode) and st.st_uid==st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o700)
        return fd
    except BaseException:
        os.close(fd); raise


class RootJournal:
    """Fixed append-only, exclusive durable journal on verified guest boot FS.

    No open-existing, truncate, rename, delete, resume, or repair API.
    A torn/empty/existing file is a terminal HOLD for future attempts.
    """
    @classmethod
    def reserve(cls,plan,host,now):
        require(cls is RootJournal)
        _host(host,plan,now)
        _local_gate(plan.expected)
        d=_journal_dir(plan.expected,host)
        fd=None
        try:
            fd=os.open(JOURNAL_NAME,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                       0o600,dir_fd=d)
            j=object.__new__(cls)
            j.dirfd,j.fd=d,fd
            j.expected,j.host=plan.expected,host
            j.parent=os.fstat(d); j.identity=os.fstat(fd)
            j.previous="0"*64; j.closed=False
            j._record("reserve",-1,digest(plan),digest(host))
            return j
        except BaseException:
            if fd is not None: os.close(fd)
            os.close(d)
            raise Refused("journal exists or durable reservation uncertain") from None

    def _record(self,event,index,step_sha,proof_sha):
        require(not self.closed and event in ("reserve","intent","verified","hold")
                and type(index) is int and -1<=index<64 and exact_hex(step_sha,SHA)
                and exact_hex(proof_sha,SHA))
        st=os.fstat(self.fd); path=os.stat(JOURNAL_NAME,dir_fd=self.dirfd,follow_symlinks=False)
        parent=os.fstat(self.dirfd)
        # Do not keep writing through a renamed/unlinked journal directory.
        current=_journal_dir(self.expected,self.host)
        try:
            check=os.fstat(current)
            require((check.st_dev,check.st_ino)==(parent.st_dev,parent.st_ino))
        finally: os.close(current)
        require((parent.st_dev,parent.st_ino,parent.st_uid,parent.st_gid,stat.S_IMODE(parent.st_mode))
                ==(self.parent.st_dev,self.parent.st_ino,0,0,0o700)
                and (st.st_dev,st.st_ino)==(self.identity.st_dev,self.identity.st_ino)==(path.st_dev,path.st_ino)
                and st.st_dev==parent.st_dev and stat.S_ISREG(st.st_mode) and stat.S_ISREG(path.st_mode)
                and st.st_uid==st.st_gid==path.st_uid==path.st_gid==0
                and stat.S_IMODE(st.st_mode)==stat.S_IMODE(path.st_mode)==0o600 and st.st_nlink==path.st_nlink==1)
        raw=json.dumps({"event":event,"index":index,"step":step_sha,"proof":proof_sha,
                        "previous":self.previous},sort_keys=True,separators=(",",":")).encode("ascii")+b"\n"
        require(len(raw)<=512)
        at=0
        while at<len(raw):
            n=os.write(self.fd,raw[at:])
            require(type(n) is int and 0<n<=len(raw)-at)
            at+=n
        os.fsync(self.fd)
        os.fsync(self.dirfd)
        import hashlib
        self.previous=hashlib.sha256(raw).hexdigest()
        return self.previous

    def close(self):
        if not self.closed:
            self.closed=True
            try: os.close(self.fd)
            finally: os.close(self.dirfd)


def _device(w,v,original,done,rt,layout,observed_ns,prior_ns,fresh_recheck,previous=None):
    require(type(w) is DeviceWitness and (w.role,w.device,w.serial,w.size,w.pin)==(v.role,v.device,v.serial,v.size,v.pin)
            and type(w.role) is Role and type(w.size) is int and w.size==GIB and w.whole_disk is w.pin_held is w.alias_inventory_complete is w.mount_inventory_complete is True
            and w.partitions==w.holders==w.other_writers==())
    node=Action.PRIVATE_RAW_NODE in done
    formatted=Action.INITIAL_EXT4 in done
    mounted=Action.PRIVATE_MOUNT in done
    written=Action.WRITE_FIXTURE in done
    mro=Action.REMOUNT_RO in done
    bro=Action.BLOCK_RO in done
    acl=Action.FINAL_RAW_ACL in done
    require(w.aliases==tuple(sorted(original.raw_nodes+((v.raw,) if node else ())))
            and w.mounts==((v.mount,) if mounted else ())
            and w.signatures==(("ext4",) if formatted else ())
            and w.filesystem_uuid==(v.uuid if formatted else None)
            and w.block_ro is bro)
    if formatted:
        require(w.zero is None)
    elif fresh_recheck:
        # Distinct complete pinned zero readback after the durable intent.
        # Subsequent stages retain timestamp/generation; never retimestamp it.
        require(type(w.zero) is ZeroProof and w.zero.pin==v.pin
                and w.zero.completed_ns>prior_ns)
        w.zero.checked(original.spec,observed_ns)
    elif Action.PIN_RECHECK_BLANK in done:
        require(previous is not None and w.zero==previous.zero)
    else:
        require(w.zero==original.zero)
    if node:
        x=w.raw
        require(type(x) is RawNode and (x.path,x.device,x.node_fs,x.uid,x.gid,x.mode,x.nlink)==
                (v.raw,v.device,rt.private_dev_fs,0,layout.raw_gid if acl else 0,
                 layout.raw_mode if acl else layout.raw_init_mode,1) and number(x.inode)
                 and all(type(y) is int for y in (x.uid,x.gid,x.mode,x.nlink)))
        if previous is not None and previous.raw is not None:
            require((x.path,x.device,x.node_fs,x.inode)==(previous.raw.path,previous.raw.device,previous.raw.node_fs,previous.raw.inode))
    else: require(w.raw is None)
    if mounted:
        x=w.mount
        require(type(x) is Mount and (x.path,x.source,x.device,x.uuid)==(v.mount,v.raw,v.device,v.uuid)
                and number(x.inode) and number(x.mount_id) and x.private is x.nosuid is x.nodev is x.noexec is True
                and x.mount_ro is x.superblock_ro is mro)
        if previous is not None and previous.mount is not None:
            require((x.device,x.inode,x.mount_id)==(previous.mount.device,previous.mount.inode,previous.mount.mount_id))
        require(type(w.root_uid) is type(w.root_gid) is type(w.root_mode) is int)
        if written:
            require((w.root_uid,w.root_gid,w.root_mode)==(layout.child_uid,layout.child_gid,
                    layout.state_dir_mode if v.role is Role.STATE else layout.content_dir_mode))
        if Action.VERIFY_LOST_FOUND in done:
            require(type(w.lost_found) is LostFound and all(type(y) is int for y in (w.lost_found.uid,w.lost_found.gid,w.lost_found.mode))
                    and w.lost_found.empty is True and w.lost_found==LostFound(layout.lost_found_name,layout.lost_found_uid,
                    layout.lost_found_gid,layout.lost_found_mode,True))
        else:
            require(w.lost_found is None)
    else:
        require(w.mount is None and w.root_uid is w.root_gid is w.root_mode is w.lost_found is None)
    if written:
        require(type(w.files) is tuple and len(w.files)==len(v.files))
        for actual,expected in zip(w.files,v.files):
            mode=layout.marker_mode if expected.name==".mounvix-volume-id" else (
                layout.state_file_mode if v.role is Role.STATE else layout.content_file_mode)
            require(type(actual) is FileEvidence and type(actual.receipt) is FileDigest and actual.receipt.checked(expected.name)==expected
                    and all(type(y) is int for y in (actual.uid,actual.gid,actual.mode,actual.nlink))
                    and (actual.uid,actual.gid,actual.mode,actual.nlink)==(layout.child_uid,layout.child_gid,mode,1))
    else: require(w.files==())
    require(w.readback_verified is (Action.READBACK_FIXTURE in done)
            and w.ro_verified is (Action.VERIFY_RO in done)
            and w.final_verified is (Action.VERIFY_FINAL in done))


def _runtime(rt,plan,observed,done,host,previous=None):
    require(type(rt) is RuntimeWitness)
    layout=plan.layout
    reserve=Action.RESERVE_RUNTIME in done
    private=Action.PRIVATE_NAMESPACES in done
    traverse=Action.PRIVATE_TRAVERSAL in done
    cg=Action.NONDELEGATED_CGROUP in done
    require(rt.reserved is reserve and rt.lo_only is True)
    if reserve:
        require((rt.run_dir,rt.meta_dir,rt.meta_uid,rt.meta_gid,rt.meta_mode)==
                (layout.run_dir,layout.private_dir,0,0,layout.private_mode)
                and (rt.traversal_uid,rt.traversal_gid,rt.traversal_mode)==
                (0,layout.traversal_gid if traverse else 0,layout.traversal_mode if traverse else layout.private_mode))
    else:
        require(all(x is None for x in (rt.run_dir,rt.meta_dir,rt.meta_uid,rt.meta_gid,rt.meta_mode,
                                        rt.traversal_uid,rt.traversal_gid,rt.traversal_mode)))
    if private:
        require(number(rt.mount_ns) and number(rt.net_ns) and rt.mount_ns!=observed.runtime.outer_mount_ns
                and rt.net_ns!=observed.runtime.outer_net_ns and rt.private_propagation is True
                and _fs_pair(rt.private_dev_fs) and rt.private_dev_fs[0]==0 and rt.private_dev_fs[1]>0
                and rt.private_dev_fs not in tuple(d.device for d in plan.expected.disks)+(plan.expected.root_device,))
        if previous is not None and previous.private_propagation:
            require((rt.mount_ns,rt.net_ns,rt.private_dev_fs)==(previous.mount_ns,previous.net_ns,previous.private_dev_fs))
    else:
        require((rt.mount_ns,rt.net_ns)==(observed.runtime.outer_mount_ns,observed.runtime.outer_net_ns)
                and rt.private_propagation is False and rt.private_dev_fs is None)
    if cg:
        require(rt.cgroup_path==layout.cgroup and _fs_pair(rt.cgroup_device) and number(rt.cgroup_inode)
                and rt.cgroup_empty is rt.nondelegated is True)
        if previous is not None and previous.cgroup_path is not None:
            require((rt.cgroup_device,rt.cgroup_inode)==(previous.cgroup_device,previous.cgroup_inode))
    else:
        require(rt.cgroup_path is rt.cgroup_device is rt.cgroup_inode is None
                and rt.cgroup_empty is rt.nondelegated is False)
    if Action.VERIFY_EXECUTABLE in done:
        x=rt.executable
        require(type(x) is ExecutableWitness and (x.path,x.sha,x.size,x.uid,x.gid,x.mode,x.nlink)==
                (layout.executable_path,host.artifact_sha,host.artifact_size,0,layout.child_gid,0o550,1)
                and _fs_pair(x.device) and x.device not in tuple(d.device for d in plan.expected.disks)+(plan.expected.root_device,rt.private_dev_fs)
                and all(type(y) is int for y in (x.uid,x.gid,x.mode,x.nlink,x.size))
                and number(x.mount_id) and number(x.inode) and all(y is True for y in
                (x.mount_ro,x.superblock_ro,x.private,x.exec_enabled,x.nosuid,x.nodev,x.no_writers,x.no_file_caps)))
        if previous is not None and previous.executable is not None: require(x==previous.executable)
    else: require(rt.executable is None)
    if Action.VERIFY_CHILD_ACCESS in done:
        x=rt.child_access
        require(type(x) is ChildAccess and (x.uid,x.gid)==(layout.child_uid,layout.child_gid)
                and all(y is True for y in (x.state_read,x.content_read,x.raw_read,x.raw_write_denied,
                      x.metadata_denied,x.traversal_listing_denied,x.no_probe_tasks)))
    else: require(rt.child_access is None)


class OneShotGate:
    """Fixed permits only. No operation adapter and no actual mutation method."""
    @classmethod
    def begin(cls,*,plan,initial,first,clock=time.monotonic_ns):
        require(cls is OneShotGate and type(plan) is Plan and type(initial) is Observation
                and callable(clock) and type(first) is StageSnapshot)
        now=clock()
        require(plan==admit(plan.expected,initial,now))
        _host(first.host,plan,now)
        g=object.__new__(cls)
        g.plan,g.initial,g.host,g.clock=plan,initial,first.host,clock
        g.index=0; g.active=None; g.state="admitted"; g.last_observed=-1; g.last_now=now
        g.last_snapshot=None
        g._snapshot(first,0)
        # Exclusive persistent reservation precedes every permit, including
        # reserve-runtime. Existing/torn journal => no start, ever.
        g.journal=RootJournal.reserve(plan,first.host,now)
        return g

    def _snapshot(self,s,index):
        now=self.clock()
        require(number(now) and now>=self.last_now and type(s) is StageSnapshot
                and s.observed_ns>self.last_observed)
        _fresh(s.observed_ns,now)
        _host(s.host,self.plan,now,self.host)
        done=self.plan.steps[:index]
        gd=tuple(x.action for x in done if x.volume is None)
        prev=self.last_snapshot
        _runtime(s.runtime,self.plan,self.initial,gd,self.host,None if prev is None else prev.runtime)
        require(type(s.devices) is tuple and len(s.devices)==2)
        for i,v in enumerate((self.plan.state,self.plan.content)):
            vd=tuple(x.action for x in done if x.volume==v)
            recheck=(self.state=="intent" and index>0 and self.plan.steps[index-1].action is Action.PIN_RECHECK_BLANK
                     and self.plan.steps[index-1].volume==v)
            prior_ns=max(self.last_observed,self.active.issued_ns) if recheck and self.active is not None else self.last_observed
            _device(s.devices[i],v,self.initial.disks[i+1],vd,s.runtime,self.plan.layout,s.observed_ns,
                    prior_ns,recheck,None if prev is None else prev.devices[i])
        raw=[(d.raw.node_fs,d.raw.inode) for d in s.devices if d.raw is not None]
        mounts=[d.mount.mount_id for d in s.devices if d.mount is not None]
        require(len(raw)==len(set(raw)) and len(mounts)==len(set(mounts)))
        self.last_now,self.last_observed,self.last_snapshot=now,s.observed_ns,s

    def hold(self):
        if self.state!="quarantined":
            try:
                step=self.plan.steps[self.index] if self.index<len(self.plan.steps) else self.plan.steps[-1]
                self.journal._record("hold",min(self.index,len(self.plan.steps)-1),digest(step),digest(self.last_snapshot))
            except Exception:
                pass  # existing/torn journal still blocks every later attempt
        self.state="quarantined"; self.active=None
        try: self.journal.close()
        except Exception: pass

    def permit(self,snapshot):
        try:
            require(self.state=="admitted" and self.active is None and self.index<len(self.plan.steps))
            self._snapshot(snapshot,self.index)
            step=self.plan.steps[self.index]
            if step.action is Action.INITIAL_EXT4:
                require(all(any(x.action is Action.PIN_RECHECK_BLANK and x.volume==v for x in self.plan.steps[:self.index])
                            for v in (self.plan.state,self.plan.content)))
            intent=self.journal._record("intent",self.index,digest(step),digest(snapshot))
            issued=self.clock()
            require(exact_hex(intent,SHA) and number(issued) and self.last_now<=issued<self.host.hard_deadline_ns)
            self.last_now=issued
            self.active=StepPermit(digest(self.plan),self.index,digest(step),intent,issued,step)
            self.state="intent"
            return self.active
        except BaseException:
            self.hold()
            raise Refused("one-shot permit uncertain; retain") from None

    def complete(self,permit,receipt):
        try:
            require(self.state=="intent" and permit is self.active and type(receipt) is StepReceipt
                    and (receipt.plan_digest,receipt.index,receipt.step_digest,receipt.intent_digest)==
                        (permit.plan_digest,permit.index,permit.step_digest,permit.intent_digest)
                    and type(receipt.snapshot) is StageSnapshot and receipt.snapshot.observed_ns>permit.issued_ns)
            self._snapshot(receipt.snapshot,self.index+1)
            self.journal._record("verified",self.index,permit.step_digest,digest(receipt.snapshot))
            self.index+=1; self.active=None
            self.state="complete-advisory" if self.index==len(self.plan.steps) else "admitted"
            if self.state=="complete-advisory": self.journal.close()
            return self.state
        except BaseException:
            self.hold()
            raise Refused("one-shot postcondition uncertain; retain") from None
