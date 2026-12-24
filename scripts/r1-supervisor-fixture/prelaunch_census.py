"""Prelaunch local no-writer metadata evidence. Not host authority.

Full task/FD/mount/mapping census plus exact private raw node alias metadata.
No target open, raw ioctl or mutation here. Independent host/keeper, unopened
outer alias/device-creation policy and whole endpoint proof remain mandatory.
"""
from dataclasses import dataclass
import stat
import time

from baseline_receipt import BaselineSpec, ProvisionFinal, BaselineHold, BaselineKeeperWindow, ProtectedPin
from fence import require, number, MAX_AGE_NS
from guest_task_census import MetadataCensus, PrimitiveCensusIO, scan_task_fds
from guest_linux_readonly import (check_exact_guest_gate, precheck_private_volume_mounts,
    precheck_outer_volume_mounts, check_raw_volume_metadata)
from guest_baseline_readonly import PrelaunchLinuxReceiptReader, RawView
from guest_observation_reader import Budget
from linux_observation import INITIAL_ID_MAP, PinFD, StatMeta, parse_mountinfo


@dataclass(frozen=True,slots=True)
class LocalSummary:
    pins: tuple
    namespace_members: tuple
    cgroup_members: tuple
    children: tuple
    foreign_fd_holders: tuple


def _pin_target(spec,p):
    if p.role=="executable":
        return ("/run/mounvix-r1-lab/"+spec.nonce+"/mounvix-dedicated").encode()
    role,kind=p.role.split("-")
    v=spec.volumes[0 if role=="state" else 1].volume
    if kind=="raw": return v.raw_path.encode()
    if kind=="marker": return (v.path+"/.mounvix-volume-id").encode()
    return v.path.encode()


def analyze_prelaunch(spec,census):
    """Pure fail-closed local census analysis. No external completeness claim."""
    require(type(spec) is BaselineSpec and spec.checked() and type(census) is MetadataCensus and census.checked()
            and census.owner==spec.owner and census.child is None and census.before.full is True)
    owner=spec.owner
    volumes=tuple(p.volume for p in spec.volumes)
    devices={v.device for v in volumes}
    raw_keys={(v.raw_node_fs,v.raw_node_inode) for v in volumes}
    raw_filesystems={v.raw_node_fs for v in volumes}
    exe_key=(spec.executable.device,spec.executable.inode)
    exec_path="/run/mounvix-r1-lab/"+spec.nonce+"/mounvix-dedicated"
    mount_ids={v.mount_id for v in volumes}|{spec.executable.mount_id}
    target="/mounvix-r1-"+spec.nonce
    rows=census.before.rows
    outer=next(r for r in rows if r.leader.pid==r.task.pid==1)
    root=next(r for r in rows if r.task.pid==owner.supervisor.pid and r.leader.pid==owner.supervisor.pid)
    on=outer.context.namespaces
    rn=root.context.namespaces
    require(root.task.process()==owner.supervisor and root.context.status.uid==root.context.status.gid==(0,0,0,0)
            and outer.context.status.uid==outer.context.status.gid==(0,0,0,0)
            and rn[:3]==(owner.mount_ns,owner.net_ns,owner.pid_ns)
            and on[:2]==(owner.outer_mount_ns,owner.outer_net_ns) and rn[3]==on[3])
    precheck_private_volume_mounts(volumes,root.context.mounts)
    precheck_outer_volume_mounts(volumes,outer.context.mounts)
    own_mounts=parse_mountinfo(root.context.mounts)
    execs=[m for m in own_mounts if m.point==exec_path]
    require(len(execs)==1 and execs[0].mount_id==spec.executable.mount_id and execs[0].device==spec.executable.device
            and execs[0].private and {b"ro",b"nosuid",b"nodev"}<=set(execs[0].mount_options)
            and b"ro" in execs[0].super_options and b"noexec" not in execs[0].mount_options
            and b"noexec" not in execs[0].super_options)
    require(not any(m.device==spec.executable.device or m.point==exec_path for m in parse_mountinfo(outer.context.mounts)))
    approved={p.fd.number:p for p in spec.pins}
    found={}
    for row in rows:
        ctx=row.context
        is_root=row.leader.pid==row.task.pid==owner.supervisor.pid
        # Reject unreviewed private/extra namespaces and user namespaces;
        # actual minimal guest may be incompatible, honestly HOLD.
        require(ctx.namespaces==(rn if is_root else on)
                and ctx.uid_map==ctx.gid_map==INITIAL_ID_MAP
                and ctx.mounts==(root.context.mounts if is_root else outer.context.mounts)
                and ctx.cgroup!=target and not ctx.cgroup.startswith(target+"/")
                and ctx.parent_pid!=owner.supervisor.pid)
        for mapping in ctx.mappings:
            key=(mapping.device,mapping.inode)
            # Even closed-FD file mappings are not permitted. A raw alias
            # mapping may hide rdev, so reject any nonanonymous mapping on the
            # raw-node filesystem(s), not merely known raw inode.
            require(mapping.device not in devices and mapping.device not in raw_filesystems
                    and key not in raw_keys and key!=exe_key)
        for fd in row.fds:
            m=fd.meta
            key=(m.dev,m.inode)
            protected=(m.dev in devices or key in raw_keys or key==exe_key
                       or (stat.S_ISBLK(m.mode) and m.rdev in devices)
                       or (is_root and fd.mount_id in mount_ids))
            # Contradictory lexical protected target is also a refusal; actual
            # raw alias recognition above is by rdev, not by pathname.
            named=(fd.target==exec_path.encode() or any(fd.target==v.raw_path.encode()
                    or fd.target==v.path.encode() or fd.target.startswith(v.path.encode()+b"/") for v in volumes))
            if not protected and not named: continue
            require(is_root and fd.number in approved and fd.number not in found)
            p=approved[fd.number]
            require(fd.meta==p.fd.meta and fd.mount_id==p.fd.mount_id and fd.flags==p.flags
                    and fd.target==_pin_target(spec,p))
            found[fd.number]=p
    require(set(found)==set(approved))
    return LocalSummary(tuple(found[p.fd.number] for p in spec.pins),(owner.supervisor,),(),(),())


@dataclass(frozen=True,slots=True)
class PrelaunchCensusAuthority:
    """Independent host/keeper/visibility policy, NOT a prior scan result.

    No task/FD inventory-result booleans are required to start the actual
    metadata walk. Host admission, raw alias/device creation and complete
    visibility cannot be established by this walk and remain independent.
    """
    hold: BaselineHold
    keeper: BaselineKeeperWindow
    observed_ns: int
    valid_until_ns: int
    host_admission: bool
    nondelegated: bool
    migration_blocked: bool
    device_acl_exact: bool
    raw_child_read_approved: bool
    namespace_policy_exact: bool
    proc_visibility_complete: bool
    unopened_raw_alias_policy_exact: bool
    exclusive_ro_retained: bool
    no_writers: bool
    boot_transition_verified: bool
    provision_final_verified: bool
    executable_no_writers: bool

    def checked(self,spec,final,now):
        require(type(self.hold) is BaselineHold and self.hold.checked(spec)
                and type(self.keeper) is BaselineKeeperWindow and self.keeper.checked(spec,now).hold==self.hold
                and all(number(x,0) for x in (self.observed_ns,self.valid_until_ns,now))
                and self.hold.held_since_ns<=final.completed_ns<=self.observed_ns<=now<=self.valid_until_ns
                and 0<=self.valid_until_ns-self.observed_ns<=MAX_AGE_NS
                and all(x is True for x in (self.host_admission,self.nondelegated,self.migration_blocked,
                    self.device_acl_exact,self.raw_child_read_approved,self.namespace_policy_exact,
                    self.proc_visibility_complete,self.unopened_raw_alias_policy_exact,
                    self.exclusive_ro_retained,self.no_writers,self.boot_transition_verified,
                    self.provision_final_verified,self.executable_no_writers)))
        return self


@dataclass(frozen=True,slots=True)
class PrelaunchCensusReceipt:
    spec: BaselineSpec
    hold: BaselineHold
    sequence: int
    observed_ns: int
    census: MetadataCensus
    private_raws: tuple
    private_raws_after: tuple
    authority: PrelaunchCensusAuthority

    def checked(self,spec,final,hold,now):
        require(type(self.spec) is BaselineSpec and self.spec.checked()==spec
                and type(self.hold) is BaselineHold and self.hold.checked(spec)==hold
                and type(final) is ProvisionFinal and final.checked(spec)
                and number(self.sequence,1,8192) and number(self.observed_ns,0) and number(now,0)
                and type(self.census) is MetadataCensus
                and type(self.authority) is PrelaunchCensusAuthority
                and self.authority.checked(spec,final,now).hold==hold
                and final.completed_ns<=self.authority.observed_ns<=self.census.started_ns<=self.census.completed_ns<=self.observed_ns<=now
                and now-self.census.started_ns<=MAX_AGE_NS
                and type(self.private_raws) is type(self.private_raws_after) is tuple
                and len(self.private_raws)==2 and self.private_raws==self.private_raws_after)
        summary=analyze_prelaunch(spec,self.census)
        volumes=tuple(p.volume for p in spec.volumes)
        for v,f,r in zip(volumes,final.volumes,self.private_raws):
            require(type(r) is RawView)
            check_raw_volume_metadata(volumes,v,r.meta)
            require(r.meta==f.raw and r.uuid_target==f.view.uuid_target
                    and ((r.uuid_target=="" and r.uuid_meta is None) or
                         (r.uuid_target==v.raw_path and type(r.uuid_meta) is StatMeta and r.uuid_meta==r.meta)))
        return summary


class _CensusBudget:
    """The local 250ms window is additionally bounded by external admission."""
    def __init__(self,clock,authority):
        self._inner=Budget(clock)
        self._stop=min(authority.keeper.stop_ns,authority.valid_until_ns+1)
        self.check()

    def check(self):
        now=self._inner.check()
        require(now<self._stop)
        return now


class PrelaunchCensusCollector:
    """Actual source-only local census; never executed here.

    Independent PrelaunchCensusAuthority (including host authorization, keeper deadline,
    external alias/device/namespace policy) must exist before any metadata read.
    This collector cannot establish that witness, whole endpoint completeness,
    unreadable kernel tasks, or unopened aliases anywhere in the guest.
    """
    def __init__(self,spec,final):
        require(type(spec) is BaselineSpec and type(final) is ProvisionFinal)
        self.spec=spec.checked()
        self.final=final.checked(spec)
        self._reader=PrelaunchLinuxReceiptReader(spec,final)
        self._busy=False

    def _now(self): return time.monotonic_ns()

    def collect(self,sequence,authority):
        require(not self._busy and type(authority) is PrelaunchCensusAuthority and number(sequence,1,8192))
        spec=self.spec
        authority.checked(spec,self.final,self._now())
        self._busy=True
        try:
            from guest_launch import _fs_type
            b=_CensusBudget(self._now,authority)
            reader=self._reader
            reader._platform_check()
            first=reader._guest_values(b)
            check_exact_guest_gate(spec.dmi_uuid,spec.boot_id,spec.instance_id,**first)
            # Only fixed /proc metadata after the exact guest gate.
            with reader._dir(("proc",),b) as proc:
                require(_fs_type(proc)==0x9fa0)
            census=scan_task_fds(PrimitiveCensusIO(reader),spec.owner,None,b,full=True)
            analyze_prelaunch(spec,census)
            root=next(r for r in census.before.rows if r.task.pid==spec.owner.supervisor.pid)
            outer=next(r for r in census.before.rows if r.task.pid==1)
            def same_mounts():
                own=reader._read(("proc",str(spec.owner.supervisor.pid),"mountinfo"),256*1024,b)
                out=reader._read(("proc","1","mountinfo"),256*1024,b)
                require(own==root.context.mounts and out==outer.context.mounts)
            # Metadata-only private /dev lstat/readlink of exact admitted nodes
            # and optional UUID map. No raw target O_PATH/O_RDONLY or ioctl.
            same_mounts()
            raws=reader._raw_metadata(b)
            same_mounts()
            after=reader._raw_metadata(b)
            same_mounts()
            require(reader._guest_values(b)==first)
            now=b.check()
            authority.checked(spec,self.final,now)
            result=PrelaunchCensusReceipt(spec,authority.hold,sequence,now,census,raws,after,authority)
            result.checked(spec,self.final,authority.hold,b.check())
            authority.checked(spec,self.final,b.check())
            b.check()
            return result
        finally:
            self._busy=False
