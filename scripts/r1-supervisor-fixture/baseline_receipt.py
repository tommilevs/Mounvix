"""Prelaunch baseline digest contract; no child/Capture and no live reader.

Only an independently admitted retained disposable guest reader may supply
the typed snapshots/reads. Mock plans and fake tests are not host authority.
No kernel/device/VM operations, no default reader or release in this module.
"""
from dataclasses import dataclass
import json
import re
import stat
import time
import uuid

from content_receipt import (EntryPlan, VolumePlan, RAW_SIZE, DigestBudget, hash_raw,
                             canonical_tree, digest, hex64)
from fence import Owner, Process, Volume, VolumeView, ContentReceipt, pair, require, number, MAX_AGE_NS, MAX_DIGEST_NS
from linux_observation import PinFD, StatMeta
from supervisor import UUID

NONCE=re.compile(r"[0-9a-f]{32}\Z")
ROOT="/run/mounvix-r1-lab"


def nonzero(value,pattern):
    return type(value) is str and pattern.fullmatch(value) is not None and any(x not in "0-" for x in value)


def fixture_config(state,content):
    # Exact provision.py config_bytes schema (source-reviewed); any source
    # drift is a refusal, not permission to guess a different runtime config.
    cfg={"data_dir":state.path,"lang":"en","feeds":{"enabled":False},
         "host_capacity_sampling_disabled":True,
         "roots":[{"name":"content","path":content.path,"read_only":True,
                   "volume_guard":{"mount_point":content.path,"uuid":content.uuid,"marker":content.marker}}]}
    return json.dumps(cfg,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")


def baseline_entries(volumes,users,shares):
    require(type(volumes) is tuple and len(volumes)==2 and all(type(v) is Volume for v in volumes))
    require(type(users) is type(shares) is tuple and len(users)==len(shares)==3
            and users[0]=="users.json" and shares[0]=="shares.json")
    config=fixture_config(*volumes)
    result=[]
    for label,v in zip(("state","content"),volumes):
        state=label=="state"
        root=EntryPlan("","dir",0o700 if state else 0o500,20001,20001,0,"")
        lost=EntryPlan("lost+found","dir",0o700,0,0,0,"")
        marker=v.marker.encode("ascii")
        files=[EntryPlan(".mounvix-volume-id","file",0o400,20001,20001,len(marker),digest(marker))]
        payload=b"dedicated disposable R1 readonly fixture\n"
        pairs=(("config.json",digest(config),len(config)),users,shares) if state else (("file.txt",digest(payload),len(payload)),)
        for name,sha,size in pairs:
            files.append(EntryPlan(name,"file",0o600 if state else 0o400,20001,20001,size,sha))
        result.append(VolumePlan(v,RAW_SIZE,(root,lost,*files)).checked())
    return tuple(result)


@dataclass(frozen=True,slots=True)
class ExecutableIdentity:
    mount_id: int
    device: tuple
    inode: int
    sha256: str
    size: int

    def checked(self):
        require(number(self.mount_id) and pair(self.device) and self.device!=(0,0)
                and number(self.inode) and hex64(self.sha256) and self.sha256!="0"*64
                and number(self.size,64,32<<20))
        return self


@dataclass(frozen=True,slots=True)
class ProtectedPin:
    role: str
    fd: PinFD
    flags: int

    def checked(self,spec):
        require(type(self.role) is str and type(self.fd) is PinFD and type(self.fd.meta) is StatMeta and self.fd.meta.checked()
                and number(self.fd.number,3,(1<<31)-1) and number(self.fd.mount_id)
                and type(self.flags) is int and self.flags>=0
                and self.flags&3==0 and bool(self.flags&0o2000000)
                and not self.flags&~(0o2000000|0o10000000|0o400000|0o4000|0o200000|0o100000))
        m=self.fd.meta
        if self.role=="executable":
            x=spec.executable
            require((self.fd.mount_id,m.dev,m.inode)==(x.mount_id,x.device,x.inode)
                    and stat.S_ISREG(m.mode) and m.nlink==1 and m.uid==0 and not m.mode&0o222)
            return self
        require(type(self.role) is str and self.role in
                ("state-root","state-marker","state-raw","content-root","content-marker","content-raw"))
        label,kind=self.role.split("-")
        v=spec.volumes[0 if label=="state" else 1].volume
        if kind=="raw":
            require(stat.S_ISBLK(m.mode) and (m.dev,m.inode,m.rdev)==(v.raw_node_fs,v.raw_node_inode,v.device)
                    and m.uid==0 and m.gid==20001 and m.nlink==1 and stat.S_IMODE(m.mode)==0o440
                    and self.fd.mount_id not in {p.volume.mount_id for p in spec.volumes})
        else:
            require(self.fd.mount_id==v.mount_id and m.dev==v.device and m.uid==m.gid==20001)
            if kind=="root":
                require(stat.S_ISDIR(m.mode) and m.inode==v.root_inode
                        and stat.S_IMODE(m.mode)==(0o700 if label=="state" else 0o500))
            else:
                require(stat.S_ISREG(m.mode) and m.inode==v.marker_inode and m.nlink==1 and stat.S_IMODE(m.mode)==0o400)
        return self


@dataclass(frozen=True,slots=True)
class BaselineSpec:
    nonce: str
    dmi_uuid: str
    boot_id: str
    launcher_plan_sha: str
    provision_plan_sha: str
    owner: Owner
    volumes: tuple
    executable: ExecutableIdentity
    pins: tuple  # exact independently approved retained protected supervisor FDs
    prior_boot_id: str

    @property
    def instance_id(self):
        return "mounvix-r1-plan-"+self.nonce+"-dedicated-r1"

    def checked(self):
        require(nonzero(self.nonce,NONCE) and nonzero(self.dmi_uuid,UUID) and nonzero(self.boot_id,UUID)
                and nonzero(self.prior_boot_id,UUID) and self.boot_id!=self.prior_boot_id
                and hex64(self.launcher_plan_sha) and self.launcher_plan_sha!="0"*64
                and hex64(self.provision_plan_sha) and self.provision_plan_sha!="0"*64
                and type(self.owner) is Owner and self.owner.checked().boot_id==self.boot_id
                and type(self.volumes) is tuple and len(self.volumes)==2
                and type(self.executable) is ExecutableIdentity)
        self.executable.checked()
        for label,p in zip(("state","content"),self.volumes):
            require(type(p) is VolumePlan)
            v=p.checked().volume
            seed="mounvix-r1-lab/v1/"+self.nonce+"/"+label
            require(v.path==ROOT+"/"+self.nonce+"/"+label and v.raw_path=="/dev/mounvix-r1-"+label
                    and v.uuid==str(uuid.uuid5(uuid.NAMESPACE_URL,seed))
                    and v.marker==digest(seed.encode("ascii")))
        vv=tuple(p.volume for p in self.volumes)
        require(all(len({getattr(v,k) for v in vv})==2 for k in ("path","raw_path","uuid","marker","device","mount_id"))
                and len({(v.raw_node_fs,v.raw_node_inode) for v in vv})==2
                and self.executable.device not in {v.device for v in vv}
                and self.executable.mount_id not in {v.mount_id for v in vv})
        config=fixture_config(*vv)
        state={e.path:e for e in self.volumes[0].entries}
        require((state["config.json"].size,state["config.json"].sha256)==(len(config),digest(config))
                and state["users.json"].sha256!="0"*64 and state["shares.json"].sha256!="0"*64)
        require(type(self.pins) is tuple and len(self.pins)<=7 and all(type(p) is ProtectedPin and p.checked(self) for p in self.pins)
                and len({p.role for p in self.pins})==len(self.pins)
                and len({p.fd.number for p in self.pins})==len(self.pins))
        return self


@dataclass(frozen=True,slots=True)
class FinalVolume:
    view: VolumeView
    raw: StatMeta
    entries: tuple  # independently verified final readback canonical tree
    lost_found_empty: bool
    no_xattrs: bool
    identity_verified: bool

    def checked(self,plan):
        require(type(self.view) is VolumeView and self.view.checked().volume==plan.volume
                and type(self.raw) is StatMeta and self.raw.checked()
                and self.lost_found_empty is self.no_xattrs is self.identity_verified is True)
        v=plan.volume
        m=self.raw
        require(stat.S_ISBLK(m.mode) and (m.dev,m.inode,m.rdev)==(v.raw_node_fs,v.raw_node_inode,v.device)
                and m.uid==0 and m.gid==20001 and m.nlink==1 and stat.S_IMODE(m.mode)==0o440)
        canonical_tree(plan,self.entries)
        return self


@dataclass(frozen=True,slots=True)
class ProvisionFinal:
    spec: BaselineSpec
    volumes: tuple
    completed_ns: int
    verified: bool
    executable_private_ro: bool
    executable_no_file_caps: bool

    def checked(self,spec):
        require(type(self.spec) is BaselineSpec and self.spec.checked()==spec
                and number(self.completed_ns,0) and self.verified is self.executable_private_ro is self.executable_no_file_caps is True
                and type(self.volumes) is tuple and len(self.volumes)==2)
        for v,p in zip(self.volumes,spec.volumes):
            require(type(v) is FinalVolume)
            v.checked(p)
        return self


@dataclass(frozen=True,slots=True)
class BaselineHold:
    spec: BaselineSpec
    hold_id: str
    held_since_ns: int

    def checked(self,spec):
        require(type(self.spec) is BaselineSpec and self.spec.checked()==spec
                and hex64(self.hold_id) and self.hold_id!="0"*64 and number(self.held_since_ns,0))
        return self


@dataclass(frozen=True,slots=True)
class BaselineKeeperWindow:
    """Independent external predeclared hard-stop witness, not a local PID.

    No source in this module creates or authenticates this. Exact generation,
    authority identity, phase and nonextendable deadline must be independently
    checked. The actual keeper/watchdog and physical exclusion remain mandatory.
    """
    hold: BaselineHold
    authority_id: str
    phase: str
    armed_ns: int
    stop_ns: int
    observed_ns: int
    exclusive_ro_retained: bool
    no_writers: bool
    hard_stop_armed: bool

    @property
    def binding(self):
        return self.hold,self.authority_id,self.phase,self.armed_ns,self.stop_ns

    def checked(self,spec,now):
        require(type(self.hold) is BaselineHold and self.hold.checked(spec)
                and hex64(self.authority_id) and self.authority_id!="0"*64
                and type(self.phase) is str and self.phase=="prelaunch-baseline"
                and all(number(x,0) for x in (self.armed_ns,self.stop_ns,self.observed_ns,now))
                and self.hold.held_since_ns<=self.armed_ns<=self.observed_ns<=now<self.stop_ns
                and 0<self.stop_ns-self.armed_ns<=MAX_DIGEST_NS
                and 0<=now-self.observed_ns<=MAX_AGE_NS
                and self.exclusive_ro_retained is self.no_writers is self.hard_stop_armed is True)
        return self


@dataclass(frozen=True,slots=True)
class BaselineWitness:
    hold: BaselineHold
    observed_ns: int
    valid_until_ns: int
    host_admission: bool
    nondelegated: bool
    migration_blocked: bool
    device_acl_exact: bool
    raw_child_read_approved: bool
    namespace_policy_exact: bool
    task_inventory_complete: bool
    raw_alias_inventory_complete: bool
    fd_inventory_complete: bool
    endpoint_inventory_complete: bool
    exclusive_ro_retained: bool
    no_writers: bool
    keeper_current: bool
    watchdog_current: bool
    provision_final_verified: bool
    executable_no_writers: bool
    boot_transition_verified: bool
    keeper: BaselineKeeperWindow

    def checked(self,spec,final,now):
        require(type(self.hold) is BaselineHold and self.hold.checked(spec)
                and number(now,0) and number(self.observed_ns,0) and number(self.valid_until_ns,0)
                and type(self.keeper) is BaselineKeeperWindow and self.keeper.checked(spec,now).hold==self.hold
                and self.hold.held_since_ns<=final.completed_ns<=self.observed_ns<=now<=self.valid_until_ns
                and 0<=self.valid_until_ns-self.observed_ns<=MAX_AGE_NS
                and all(x is True for x in (self.host_admission,self.nondelegated,self.migration_blocked,
                    self.device_acl_exact,self.raw_child_read_approved,self.namespace_policy_exact,
                    self.task_inventory_complete,self.raw_alias_inventory_complete,self.fd_inventory_complete,
                    self.endpoint_inventory_complete,self.exclusive_ro_retained,self.no_writers,
                    self.keeper_current,self.watchdog_current,self.provision_final_verified,self.executable_no_writers,
                    self.boot_transition_verified)))
        return self


@dataclass(frozen=True,slots=True)
class BaselineTopology:
    spec: BaselineSpec
    sequence: int
    observed_ns: int
    views: tuple
    pins: tuple
    namespace_members: tuple
    cgroup_members: tuple
    children: tuple
    listeners: tuple
    leases: tuple
    foreign_fd_holders: tuple
    complete: bool

    def checked(self,spec,final,now):
        require(type(self.spec) is BaselineSpec and self.spec.checked()==spec and self.complete is True
                and number(self.sequence,1,8192) and number(self.observed_ns,0) and number(now,0)
                and final.completed_ns<=self.observed_ns<=now and now-self.observed_ns<=MAX_AGE_NS
                and type(self.views) is tuple and all(type(v) is VolumeView for v in self.views)
                and self.views==tuple(v.view for v in final.volumes)
                and type(self.pins) is tuple and all(type(p) is ProtectedPin and p.checked(spec) for p in self.pins)
                and self.pins==spec.pins and self.namespace_members==(spec.owner.supervisor,)
                and self.cgroup_members==self.children==self.listeners==self.leases==self.foreign_fd_holders==())
        return self


@dataclass(frozen=True,slots=True)
class BaselineAdmission:
    topology: BaselineTopology
    witness: BaselineWitness
    census: "PrelaunchCensusReceipt"

    def checked(self,spec,final,now):
        require(type(self.topology) is BaselineTopology and type(self.witness) is BaselineWitness)
        self.topology.checked(spec,final,now)
        self.witness.checked(spec,final,now)
        from prelaunch_census import PrelaunchCensusReceipt
        require(type(self.census) is PrelaunchCensusReceipt)
        local=self.census.checked(spec,final,self.witness.hold,now)
        require(self.census.sequence==self.topology.sequence and self.census.observed_ns<=self.topology.observed_ns
                and self.census.authority.keeper.binding==self.witness.keeper.binding
                and (local.pins,local.namespace_members,local.cgroup_members,local.children,local.foreign_fd_holders)
                ==(self.topology.pins,self.topology.namespace_members,self.topology.cgroup_members,
                   self.topology.children,self.topology.foreign_fd_holders))
        return self


    def require_current(self,now):
        """Cheap clock-only recheck AFTER full validation of immutable evidence."""
        w=self.witness
        a=self.census.authority
        require(number(now,0) and max(self.topology.observed_ns,w.observed_ns,w.keeper.observed_ns,
                    self.census.observed_ns,a.observed_ns,a.keeper.observed_ns)<=now
                and now<=min(self.topology.observed_ns+MAX_AGE_NS,w.valid_until_ns,
                    w.keeper.observed_ns+MAX_AGE_NS,w.keeper.stop_ns-1,
                    self.census.census.started_ns+MAX_AGE_NS,a.valid_until_ns,
                    a.keeper.observed_ns+MAX_AGE_NS,a.keeper.stop_ns-1))
        return self


@dataclass(frozen=True,slots=True)
class BaselineSample:
    admission: BaselineAdmission
    checked_ns: int

    def checked(self,spec,final,hold):
        require(type(self.admission) is BaselineAdmission)
        self.admission.checked(spec,final,self.checked_ns)
        require(self.admission.witness.hold==hold)
        return self


@dataclass(frozen=True,slots=True)
class BaselineWindow:
    before: BaselineSample
    after: BaselineSample
    receipt: ContentReceipt


@dataclass(frozen=True,slots=True)
class BaselineProof:
    spec: BaselineSpec
    final: ProvisionFinal
    hold: BaselineHold
    started_ns: int
    completed_ns: int
    windows: tuple

    @property
    def receipts(self):
        return tuple(w.receipt for w in self.windows)

    def checked(self):
        require(type(self.spec) is BaselineSpec and type(self.final) is ProvisionFinal and type(self.hold) is BaselineHold)
        self.spec.checked()
        self.final.checked(self.spec)
        self.hold.checked(self.spec)
        require(number(self.started_ns,0) and number(self.completed_ns,0)
                and self.hold.held_since_ns<=self.final.completed_ns<=self.started_ns<self.completed_ns
                and self.completed_ns-self.started_ns<=MAX_DIGEST_NS
                and type(self.windows) is tuple and len(self.windows)==2)
        last=None
        keeper_binding=None
        for w,p,f in zip(self.windows,self.spec.volumes,self.final.volumes):
            require(type(w) is BaselineWindow and type(w.receipt) is ContentReceipt
                    and w.receipt.checked().device==p.volume.device and w.receipt.size_bytes==RAW_SIZE
                    and w.receipt.tree_sha256==canonical_tree(p,f.entries))
            for s in (w.before,w.after):
                require(type(s) is BaselineSample)
                s.checked(self.spec,self.final,self.hold)
                topo=s.admission.topology
                keeper=s.admission.witness.keeper
                if keeper_binding is None: keeper_binding=keeper.binding
                require(keeper.binding==keeper_binding and keeper.armed_ns<=self.started_ns<self.completed_ns<keeper.stop_ns)
                require(self.started_ns<=topo.observed_ns<=s.checked_ns<=self.completed_ns)
                if last is not None:
                    prev=last.admission.topology
                    require(topo.sequence==prev.sequence+1 and topo.observed_ns>prev.observed_ns
                            and topo.observed_ns>=last.checked_ns
                            and s.admission.witness.observed_ns>last.admission.witness.observed_ns
                            and s.admission.witness.keeper.observed_ns>last.admission.witness.keeper.observed_ns)
                last=s
        return self


def collect_baseline_receipts(spec,final,reader,fresh_admission,*,clock=time.monotonic_ns):
    """No child, no Capture, no default reader, no partial result."""
    require(type(spec) is BaselineSpec and type(final) is ProvisionFinal and callable(fresh_admission))
    spec.checked()
    final.checked(spec)
    budget=DigestBudget(clock)
    last=None
    hold=None
    keeper_binding=None
    def fresh():
        nonlocal last,hold,keeper_binding
        budget.check()
        a=fresh_admission()
        require(type(a) is BaselineAdmission)
        now=budget.check()
        a.checked(spec,final,now)
        if hold is None:
            hold=a.witness.hold
            keeper_binding=a.witness.keeper.binding
            require(a.witness.keeper.armed_ns<=budget._start)
            budget.limit_until(a.witness.keeper.stop_ns)
        require(a.witness.keeper.binding==keeper_binding)
        require(a.witness.hold==hold)
        s=BaselineSample(a,budget.check()).checked(spec,final,hold)
        if last is not None:
            require(s.admission.topology.sequence==last.admission.topology.sequence+1
                    and s.admission.topology.observed_ns>last.admission.topology.observed_ns
                    and s.admission.topology.observed_ns>=last.checked_ns
                    and s.admission.witness.observed_ns>last.admission.witness.observed_ns
                            and s.admission.witness.keeper.observed_ns>last.admission.witness.keeper.observed_ns)
        last=s
        return s
    windows=[]
    for p,f in zip(spec.volumes,final.volumes):
        before=fresh()
        before.admission.checked(spec,final,budget.check())
        before.admission.require_current(budget.check())
        # The supplied actual reader (source in guest_baseline_readonly) MUST independently
        # enforce guest identity/RO exact pins/current admission before opening;
        # fake tests use memory only. Do not construct a fake Capture to use
        # the final-phase Linux reader in this prelaunch phase.
        with reader.volume(p,before.admission,budget) as opened:
            opened.check()
            raw=hash_raw(opened,budget)
            tree=canonical_tree(p,opened.tree(p,budget))
            opened.check()
        after=fresh()
        require(tree==canonical_tree(p,f.entries))
        windows.append(BaselineWindow(before,after,ContentReceipt(p.volume.device,RAW_SIZE,raw,tree).checked()))
    return BaselineProof(spec,final,hold,budget._start,budget.check(),tuple(windows)).checked()


def build_baseline_spec(*,launch_raw,expected_launch_sha,provision_plan,expected_provision_sha,
                        owner,views,executable_proof,pins):
    """Exact source-plan bridge, only after both reviewed modules are installed.

    Provision.Plan is inert planned input, NOT evidence that its steps ran.
    The separate ProvisionFinal and admission source remain mandatory.
    """
    import guest_launch
    import provision
    require(type(provision_plan) is provision.Plan and provision_plan.plan_only is True
            and hex64(expected_provision_sha) and expected_provision_sha!="0"*64
            and provision.digest(provision_plan)==expected_provision_sha)
    expected=provision_plan.expected.checked()
    launch=guest_launch.checked_plan(launch_raw,expected_launch_sha,expected.nonce)
    require((launch.nonce,launch.dmi_uuid,launch.boot_id,launch.instance_id,launch.prior_boot_id)
            ==(expected.nonce,expected.dmi_uuid,expected.boot_id,expected.instance_id,expected.prior_boot_id)
            and launch.instance_id=="mounvix-r1-plan-"+launch.nonce+"-dedicated-r1"
            and launch.boot_id!=launch.prior_boot_id)
    require(type(owner) is Owner and owner.checked().boot_id==launch.boot_id
            and type(views) is tuple and len(views)==2 and all(type(v) is VolumeView and v.checked() for v in views)
            and type(executable_proof) is guest_launch.ExecutableProof and executable_proof.checked(launch)==executable_proof)
    require(provision_plan.layout==provision.Layout(provision.RUN_PARENT,expected.runtime_dir,
                                                    expected.runtime_dir+"/meta",expected.cgroup))
    pv=(provision_plan.state,provision_plan.content)
    for role,planned,lp,view in zip((provision.Role.STATE,provision.Role.CONTENT),pv,launch.volumes,views):
        require(type(planned) is provision.Volume and planned.role is role
                and (planned.mount,planned.raw,planned.uuid,planned.marker,planned.device,planned.size)
                    ==(lp.mount_point,lp.raw_path,lp.uuid,lp.marker,lp.dev,lp.size)
                and lp.size==RAW_SIZE and view.volume.wire()==lp.wire()
                and view.volume.raw_path==lp.raw_path and view.volume.device==lp.dev)
        steps=tuple(s.action for s in provision_plan.steps if s.volume==planned)
        require(steps[-6:]==(provision.Action.READBACK_FIXTURE,provision.Action.REMOUNT_RO,
                             provision.Action.BLOCK_RO,provision.Action.VERIFY_RO,
                             provision.Action.FINAL_RAW_ACL,provision.Action.VERIFY_FINAL)
                and provision.Action.VERIFY_LOST_FOUND in steps)
    require(tuple(s.action for s in provision_plan.steps[-2:])==
            (provision.Action.VERIFY_EXECUTABLE,provision.Action.VERIFY_CHILD_ACCESS))
    u,s=expected.users,expected.shares
    plans=baseline_entries(tuple(v.volume for v in views),(u.name,u.sha256,u.size),(s.name,s.sha256,s.size))
    for p,v in zip(plans,pv):
        require(type(v.files) is tuple and all(type(f) is provision.FileDigest for f in v.files))
        actual=tuple((f.name,f.sha256,f.size) for f in v.files)
        required=tuple((e.path,e.sha256,e.size) for e in p.entries if e.kind=="file")
        require(actual==required)
    e=executable_proof
    return BaselineSpec(launch.nonce,launch.dmi_uuid,launch.boot_id,launch.digest,expected_provision_sha,
        owner,plans,ExecutableIdentity(e.mount_id,e.device,e.inode,e.sha256,e.size),pins,launch.prior_boot_id).checked()


def to_held_baseline(proof,*,launch_raw,expected_launch_sha,provision_plan,expected_provision_sha,executable_proof):
    """Historical handoff only. Never mint a fresh Preflight/Capture."""
    from guest_capture import HeldBaseline
    from guest_launch import checked_plan
    require(type(proof) is BaselineProof)
    proof.checked()
    views=tuple(v.view for v in proof.final.volumes)
    spec=build_baseline_spec(launch_raw=launch_raw,expected_launch_sha=expected_launch_sha,
        provision_plan=provision_plan,expected_provision_sha=expected_provision_sha,owner=proof.spec.owner,
        views=views,executable_proof=executable_proof,pins=proof.spec.pins)
    require(spec==proof.spec)
    plan=checked_plan(launch_raw,expected_launch_sha,spec.nonce)
    return HeldBaseline(plan,spec.owner,proof.hold.hold_id,executable_proof,views,proof.receipts,
                        proof.started_ns,proof.completed_ns)
