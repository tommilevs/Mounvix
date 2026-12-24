"""Review-only distinct historical task/FD census and quick sample architecture.

Never retimestamps MetadataCensus, changes its 250ms rule, or admits raw/GO.
The needed authenticated continuity/exclusion and keeper-inclusive analyzer
have no actual producer or accepted policy. No I/O.
"""
from dataclasses import dataclass, fields, is_dataclass
import hashlib

from fence import Process, VolumeView, MAX_AGE_NS, require, number
from guest_task_census import TaskInventory
from linux_observation import PidStamp, Status
from guest_controller import WatchdogWindow
from guest_launch import START_NS
from keeper_protocol import HostScope, GuestKeeperScope, ReviewWindow, hexid

# Proposed independent historical phase cap, NOT the current census timeout.
HISTORICAL_CAP_NS=10_000_000_000
DIGEST_CAP_BYTES=64<<20


def inventory_digest(inv):
    """Bounded deterministic encoding of complete frozen typed rows, no paths opened."""
    require(type(inv) is TaskInventory and inv.full is True)
    h=hashlib.sha256()
    remaining=DIGEST_CAP_BYTES
    def add(data):
        nonlocal remaining
        require(type(data) is bytes and len(data)<=remaining)
        remaining-=len(data); h.update(data)
    def atom(tag,data):
        add(tag); add(len(data).to_bytes(8,"big")); add(data)
    def visit(x,depth=0):
        require(depth<=16)
        if x is None: add(b"N")
        elif type(x) is bool: add(b"T" if x else b"F")
        elif type(x) is int: atom(b"I",str(x).encode("ascii"))
        elif type(x) is str: atom(b"S",x.encode("utf-8"))
        elif type(x) is bytes: atom(b"B",x)
        elif type(x) is tuple:
            add(b"U"); add(len(x).to_bytes(8,"big"))
            for y in x: visit(y,depth+1)
        elif is_dataclass(x):
            atom(b"D",type(x).__name__.encode("ascii"))
            for f in fields(x):
                atom(b"K",f.name.encode("ascii")); visit(getattr(x,f.name),depth+1)
        else: raise ValueError("unsupported census metadata")
    add(b"mounvix-r1-historical-census-candidate-v1\0")
    visit(inv)
    return h.hexdigest()


@dataclass(frozen=True)
class CensusScope:
    host: HostScope
    keeper: GuestKeeperScope
    phase: str
    child: Process | None
    generation_id: str
    policy_id: str
    historical_armed_ns: int
    historical_stop_ns: int
    operation_stop_ns: int
    go_started_ns: int | None
    wire_watchdog: WatchdogWindow | None

    def checked(self):
        require(type(self.host) is HostScope and self.host.checked()
                and type(self.keeper) is GuestKeeperScope and self.keeper.checked(self.host)
                and self.phase in ("prelaunch-read","blocked-before-go")
                and hexid(self.generation_id) and hexid(self.policy_id)
                and all(number(x,0) for x in (self.historical_armed_ns,self.historical_stop_ns,self.operation_stop_ns))
                and self.host.hold.held_since_ns<=self.historical_armed_ns<self.historical_stop_ns<=self.operation_stop_ns
                and self.historical_stop_ns-self.historical_armed_ns<=HISTORICAL_CAP_NS)
        owner=self.host.hold.spec.owner
        if self.phase=="prelaunch-read":
            require(self.child is self.go_started_ns is self.wire_watchdog is None and self.operation_stop_ns<=self.keeper.baseline_stop_guest_ns
                    and self.historical_armed_ns>=self.keeper.baseline_armed_guest_ns)
        else:
            require(type(self.child) is Process and self.child.checked()
                    and self.child.pid not in (owner.supervisor.pid,self.keeper.keeper.pid)
                    and number(self.go_started_ns,0) and self.go_started_ns<=self.historical_armed_ns
                    and self.operation_stop_ns<=self.go_started_ns+START_NS
                    and type(self.wire_watchdog) is WatchdogWindow
                    and self._wire_binding(self.wire_watchdog)
                    and self.wire_watchdog.observed_ns<=self.historical_armed_ns
                    and self.historical_armed_ns-self.wire_watchdog.observed_ns<=MAX_AGE_NS)
        return self

    def _wire_binding(self,w):
        spec=self.host.hold.spec
        return ((w.nonce,w.plan_sha,w.dmi_uuid,w.owner)==(spec.nonce,spec.launcher_plan_sha,spec.dmi_uuid,spec.owner)
                and number(w.stop_ns) and number(w.observed_ns,0) and self.operation_stop_ns<=w.stop_ns)


@dataclass(frozen=True)
class ContinuityCandidate:
    # Separate enforcement receipt, not inferred from equal before/after rows.
    scope: CensusScope
    authority_window: ReviewWindow
    coverage_since_ns: int
    observed_ns: int
    valid_until_ns: int
    evidence_sha: str
    no_task_birth_exit_or_reuse: bool
    no_fd_open_close_dup_transfer_or_change: bool
    no_mapping_or_credential_change: bool
    no_namespace_mount_alias_or_device_change: bool
    no_membership_migration_or_delegation: bool
    exclusive_ro_no_writers: bool
    complete_visibility: bool
    hard_watchdog_armed: bool
    wire_watchdog: WatchdogWindow | None

    def checked(self,scope,since,now):
        w=self.authority_window
        require(type(self.scope) is CensusScope and self.scope==scope
                and type(w) is ReviewWindow and w.host.scope==scope.host and w.guest.scope==scope.keeper
                and hexid(self.evidence_sha) and all(number(x,0) for x in
                    (since,now,self.coverage_since_ns,self.observed_ns,self.valid_until_ns))
                and scope.historical_armed_ns<=self.coverage_since_ns<=since<=self.observed_ns<=now
                and now<self.valid_until_ns<=scope.operation_stop_ns
                and 0<self.valid_until_ns-self.observed_ns<=MAX_AGE_NS
                and w.host.challenge==w.guest.challenge and w.host.sequence==w.guest.sequence
                and number(w.host.sequence,1,8192)
                and w.sent_guest_ns<=w.received_guest_ns<=w.reviewed_guest_ns<=self.observed_ns<=now<w.candidate_valid_until_guest_ns
                and self.valid_until_ns<=w.candidate_valid_until_guest_ns
                and all(x is True for x in (self.no_task_birth_exit_or_reuse,
                    self.no_fd_open_close_dup_transfer_or_change,self.no_mapping_or_credential_change,
                    self.no_namespace_mount_alias_or_device_change,self.no_membership_migration_or_delegation,
                    self.exclusive_ro_no_writers,self.complete_visibility,self.hard_watchdog_armed)))
        if scope.phase=="blocked-before-go":
            require(type(self.wire_watchdog) is WatchdogWindow and scope._wire_binding(self.wire_watchdog)
                    and self.wire_watchdog.stop_ns==scope.wire_watchdog.stop_ns
                    and 0<=now-self.wire_watchdog.observed_ns<=MAX_AGE_NS)
        else: require(self.wire_watchdog is None)
        return self


@dataclass(frozen=True)
class HistoricalTaskCensus:
    scope: CensusScope
    started_ns: int
    completed_ns: int
    before: TaskInventory
    after: TaskInventory
    sha256: str
    # Current independent proof before/after full scan, original clock times.
    admission: ContinuityCandidate
    completion: ContinuityCandidate

    def checked(self):
        require(type(self.scope) is CensusScope and self.scope.checked()
                and all(number(x,0) for x in (self.started_ns,self.completed_ns))
                and self.scope.historical_armed_ns<=self.started_ns<self.completed_ns<self.scope.historical_stop_ns
                and type(self.before) is type(self.after) is TaskInventory
                and self.before.full is self.after.full is True
                and self.before==self.after and hexid(self.sha256))
        owner=self.scope.host.hold.spec.owner
        self.before.checked(owner,self.scope.child)
        # Equality is exact typed field equality (including FD flags, mappings
        # and raw mountinfo), not merely PID count or a compressed digest.
        require(inventory_digest(self.before)==self.sha256)
        require(type(self.admission) is type(self.completion) is ContinuityCandidate)
        self.admission.checked(self.scope,self.started_ns,self.started_ns)
        self.completion.checked(self.scope,self.started_ns,self.completed_ns)
        require(self.admission.observed_ns==self.started_ns and self.completion.observed_ns==self.completed_ns
                and self.admission.coverage_since_ns==self.completion.coverage_since_ns
                and self.admission.observed_ns<self.completion.observed_ns
                and self.admission.authority_window.host.sequence<self.completion.authority_window.host.sequence)
        keeper=self.scope.keeper
        rows=tuple(r for r in self.before.rows if r.leader.pid==keeper.keeper.pid)
        require(len(rows)==1 and rows[0].task.process()==keeper.keeper
                and rows[0].context.namespaces==(keeper.mount_ns,keeper.net_ns,keeper.pid_ns,keeper.user_ns)
                and rows[0].context.uid_map==keeper.uid_map and rows[0].context.gid_map==keeper.gid_map)
        # Narrow candidate: keeper exposes exactly the seven approved pins,
        # no additional FD (even stdio/control) without a new reviewed policy.
        expected=tuple(sorted((p.fd.number,p.fd.meta,p.flags,p.fd.mount_id) for p in keeper.pins))
        require(tuple((f.number,f.meta,f.flags,f.mount_id) for f in rows[0].fds)==expected)
        return self


@dataclass(frozen=True)
class QuickTaskIdentity:
    leader: PidStamp
    task: PidStamp
    namespaces: tuple
    parent_pid: int
    cgroup: str
    status: Status
    uid_map: tuple
    gid_map: tuple


def quick_projection(inv):
    return tuple(QuickTaskIdentity(r.leader,r.task,r.context.namespaces,r.context.parent_pid,
            r.context.cgroup,r.context.status,r.context.uid_map,r.context.gid_map) for r in inv.rows)


def actor_projection(scope,inv):
    actors={scope.host.hold.spec.owner.supervisor.pid,scope.keeper.keeper.pid}
    if scope.child is not None: actors.add(scope.child.pid)
    return tuple((r.task,r.fds) for r in inv.rows if r.leader.pid in actors)


@dataclass(frozen=True)
class PolicyCandidate:
    """Missing keeper-inclusive full analyzer output, bound to exact census.

    A digest alone does not establish analysis or policy authenticity.
    """
    scope: CensusScope
    historical_sha: str
    analyzer_sha: str
    analysis_receipt_sha: str
    full_policy_reviewed: bool
    exact_keeper_inclusion: bool
    no_foreign_protected_fds_or_mappings: bool
    exact_alias_and_endpoint_policy: bool


@dataclass(frozen=True)
class QuickSnapshot:
    scope: CensusScope
    historical_sha: str
    sequence: int
    started_ns: int
    observed_ns: int
    checked_ns: int
    tasks: tuple
    actor_fds: tuple
    volumes: tuple
    continuity: ContinuityCandidate


@dataclass(frozen=True)
class CensusReview:
    historical: HistoricalTaskCensus
    policy: PolicyCandidate
    first: QuickSnapshot
    second: QuickSnapshot
    valid_until_ns: int

    @property
    def admissible(self):
        return False


class CensusReviewSession:
    """Inert candidate review, never a current MetadataCensus/authorization."""

    def __init__(self,historical,policy):
        require(type(historical) is HistoricalTaskCensus and historical.checked()
                and type(policy) is PolicyCandidate and policy.scope==historical.scope
                and policy.historical_sha==historical.sha256 and hexid(policy.analyzer_sha)
                and hexid(policy.analysis_receipt_sha)
                and all(x is True for x in (policy.full_policy_reviewed,policy.exact_keeper_inclusion,
                    policy.no_foreign_protected_fds_or_mappings,policy.exact_alias_and_endpoint_policy)))
        self.historical=historical
        self.policy=policy
        self.first=None
        self.state="candidate"
        self.tasks=quick_projection(historical.before)
        self.actor_fds=actor_projection(historical.scope,historical.before)

    def sample(self,s):
        try:
            h=self.historical; scope=h.scope
            require(self.state=="candidate" and type(s) is QuickSnapshot and s.scope==scope
                    and s.historical_sha==h.sha256 and type(s.sequence) is int
                    and s.sequence==(1 if self.first is None else 2)
                    and all(number(x,0) for x in (s.started_ns,s.observed_ns,s.checked_ns))
                    and h.completed_ns<s.started_ns<=s.observed_ns<=s.checked_ns<scope.operation_stop_ns
                    and s.checked_ns-s.started_ns<=MAX_AGE_NS
                    and type(s.tasks) is tuple and s.tasks==self.tasks
                    and type(s.actor_fds) is tuple and s.actor_fds==self.actor_fds
                    and type(s.volumes) is tuple and len(s.volumes)==2
                    and type(s.continuity) is ContinuityCandidate)
            for view,v in zip(s.volumes,scope.host.hold.spec.volumes):
                require(type(view) is VolumeView and view.checked().volume==v.volume)
            c=s.continuity
            c.checked(scope,h.started_ns,s.checked_ns)
            prev=h.completion if self.first is None else self.first.continuity
            require(c.observed_ns==s.checked_ns and c.coverage_since_ns==h.admission.coverage_since_ns
                    and c.observed_ns>prev.observed_ns and c.authority_window.host.sequence>prev.authority_window.host.sequence
                    and s.started_ns>(h.completed_ns if self.first is None else self.first.checked_ns))
            if self.first is None:
                self.first=s
                return None
            # The first quick sample must still be fresh at the second check;
            # never extend freshness by the time spent in the historical scan.
            until=min(self.first.started_ns+MAX_AGE_NS,self.first.continuity.valid_until_ns,
                      s.started_ns+MAX_AGE_NS,c.valid_until_ns,scope.operation_stop_ns)
            require(s.checked_ns<until)
            self.state="reviewed-not-admitted"
            return CensusReview(h,self.policy,self.first,s,until)
        except BaseException:
            self.state="quarantined"; self.first=None
            raise ValueError("historical census candidate uncertain; retain") from None

    def admit_raw_or_go(self,review):
        self.state="quarantined"; self.first=None
        raise ValueError("no actual continuity enforcement or keeper-inclusive authority; retain")
