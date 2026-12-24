"""Pure synthetic ownership/receipt model for a future disposable VM harness.

No kernel reads, mounts, disk access, process control, network or actual release.
The caller supplies complete independent observations; this cannot create them.
"""
from dataclasses import dataclass
import posixpath
import time

from supervisor import HEX64, MARKER, UUID, SyntheticLease, binding_digest

MAX_PROCESSES = 64
MAX_SAMPLES = 8192
MAX_AGE_NS = 250_000_000


def require(wanted):
    if not wanted:
        raise ValueError("synthetic fence observation rejected")


def number(value, lower=1, upper=(1 << 64) - 1):
    return type(value) is int and lower <= value <= upper


def hex_value(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def pair(value):
    return type(value) is tuple and len(value) == 2 and all(number(x, 0, (1 << 32) - 1) for x in value)


@dataclass(frozen=True, slots=True, order=True)
class Process:
    pid: int
    start_ticks: int

    def checked(self):
        require(number(self.pid, 2, (1 << 31) - 1) and number(self.start_ticks))
        return self


@dataclass(frozen=True, slots=True)
class Owner:
    boot_id: str
    supervisor: Process
    mount_ns: int
    net_ns: int
    pid_ns: int
    outer_mount_ns: int
    outer_net_ns: int
    cgroup_device: tuple
    cgroup_inode: int

    def checked(self):
        require(hex_value(self.boot_id, UUID) and self.boot_id != "00000000-0000-0000-0000-000000000000")
        require(type(self.supervisor) is Process)
        self.supervisor.checked()
        require(all(number(n) for n in (self.mount_ns, self.net_ns, self.pid_ns,
                                        self.outer_mount_ns, self.outer_net_ns, self.cgroup_inode)))
        require(self.mount_ns != self.outer_mount_ns and self.net_ns != self.outer_net_ns)
        require(pair(self.cgroup_device) and self.cgroup_device != (0, 0))
        return self


@dataclass(frozen=True, slots=True)
class Volume:
    path: str
    uuid: str
    marker: str
    mount_id: int
    device: tuple
    root_inode: int
    marker_inode: int
    raw_node_fs: tuple
    raw_node_inode: int
    raw_path: str

    def wire(self):
        return {"mount_point": self.path, "uuid": self.uuid, "marker": self.marker}

    def checked(self):
        require(hex_value(self.uuid, UUID) and self.uuid != "00000000-0000-0000-0000-000000000000"
                and hex_value(self.marker, MARKER))
        require(all(number(n) for n in (self.mount_id, self.root_inode, self.marker_inode, self.raw_node_inode)))
        require(self.root_inode != self.marker_inode and pair(self.device) and self.device != (0, 0)
                and pair(self.raw_node_fs) and self.raw_node_fs != (0, 0))
        require(type(self.raw_path) is str and 5 < len(self.raw_path) <= 4096
                and self.raw_path.startswith("/dev/") and "\0" not in self.raw_path
                and posixpath.normpath(self.raw_path) == self.raw_path)
        return self


@dataclass(frozen=True, slots=True)
class VolumeView:
    volume: Volume
    mount_ro: bool
    superblock_ro: bool
    raw_block_ro: bool
    private_propagation: bool
    aliases: tuple
    nested_mounts: tuple
    raw_aliases: tuple
    uuid_target: str  # "" means independently verified absent; None is unknown

    def checked(self):
        require(type(self.volume) is Volume)
        self.volume.checked()
        require(self.mount_ro is True and self.superblock_ro is True and self.raw_block_ro is True
                and self.private_propagation is True)
        require(type(self.aliases) is tuple and len(self.aliases) == 1
                and number(self.aliases[0]) and self.aliases == (self.volume.mount_id,)
                and type(self.nested_mounts) is tuple and self.nested_mounts == ()
                and type(self.raw_aliases) is tuple and self.raw_aliases == (self.volume.raw_path,)
                and type(self.uuid_target) is str and self.uuid_target in ("", self.volume.raw_path))
        return self


@dataclass(frozen=True, slots=True)
class ContentReceipt:
    device: tuple
    size_bytes: int
    raw_sha256: str
    tree_sha256: str

    def checked(self):
        require(pair(self.device) and self.device != (0, 0) and number(self.size_bytes)
                and hex_value(self.raw_sha256, HEX64) and hex_value(self.tree_sha256, HEX64))
        return self


@dataclass(frozen=True, slots=True)
class Credentials:
    uid: int
    gid: int
    supplementary: tuple
    caps: tuple  # inheritable, permitted, effective, bounding, ambient
    no_new_privs: bool

    def checked(self):
        require(number(self.uid, 1, (1 << 32) - 2) and number(self.gid, 1, (1 << 32) - 2))
        require(type(self.supplementary) is tuple and self.supplementary == ())
        require(type(self.caps) is tuple and len(self.caps) == 5
                and all(type(x) is int and x == 0 for x in self.caps)
                and self.no_new_privs is True)
        return self


@dataclass(frozen=True, slots=True)
class Endpoint:
    listener_inode: int
    port: int
    address: str
    net_ns: int
    child_lease_inode: int

    def checked(self):
        require(number(self.listener_inode) and number(self.port, 1, 65535)
                and type(self.address) is str and self.address in ("127.0.0.1", "::1")
                and number(self.net_ns) and number(self.child_lease_inode)
                and self.listener_inode != self.child_lease_inode)
        return self


@dataclass(frozen=True, slots=True)
class Capture:
    owner: Owner
    leader: Process
    credentials: Credentials
    endpoint: Endpoint
    volumes: tuple  # exact ordered state and content
    content: tuple  # independently captured exact raw + tree receipts

    def checked(self):
        require(type(self.owner) is Owner and type(self.leader) is Process
                and type(self.credentials) is Credentials and type(self.endpoint) is Endpoint)
        self.owner.checked()
        self.leader.checked()
        self.credentials.checked()
        self.endpoint.checked()
        require(self.owner.supervisor.pid != self.leader.pid and self.endpoint.net_ns == self.owner.net_ns)
        require(type(self.volumes) is tuple and 2 <= len(self.volumes) <= 33
                and type(self.content) is tuple and len(self.content) == len(self.volumes))
        for volume, receipt in zip(self.volumes, self.content):
            require(type(volume) is Volume and type(receipt) is ContentReceipt)
            volume.checked()
            receipt.checked()
            require(volume.device == receipt.device)
        for key in ("mount_id", "device", "uuid", "path", "raw_path"):
            require(len({getattr(v, key) for v in self.volumes}) == len(self.volumes))
        require(len({(v.raw_node_fs, v.raw_node_inode) for v in self.volumes}) == len(self.volumes))
        binding_digest(self.volumes[0].wire(), [v.wire() for v in self.volumes[1:]])
        return self


@dataclass(frozen=True, slots=True)
class Observation:
    sequence: int
    observed_ns: int
    owner: Owner
    volumes: tuple
    complete: bool
    populated: bool
    nondelegated: bool
    migration_blocked: bool
    device_acl_exact: bool
    tracked: tuple
    members: tuple
    reaped: tuple
    leader_now: Process | None
    credentials: Credentials | None
    endpoint: Endpoint | None
    fd_holders: tuple  # excludes only supervisor's independently pinned fence handles
    listener_owners: tuple
    lease_owners: tuple
    lease_inode: int | None
    content: tuple  # empty during use; exact complete baseline receipts after reap


@dataclass(frozen=True, slots=True)
class EligibilityReceipt:
    """Synthetic evidence, never authority or an instruction to release."""
    capture: Capture
    first_sequence: int
    final_sequence: int
    first_observed_ns: int
    observed_ns: int
    reaped: tuple
    final_content: tuple
    historical: object | None = None
    hold_witness: object | None = None


def process_set(value):
    require(type(value) is tuple and len(value) <= MAX_PROCESSES)
    require(all(type(p) is Process for p in value))
    for p in value:
        p.checked()
    require(len({p.pid for p in value}) == len(value))
    return frozenset(value)


MAX_DIGEST_NS = 180_000_000_000


@dataclass(frozen=True, slots=True)
class HeldGeneration:
    """Identity of an independently continuously retained baseline fence."""
    hold_id: str
    owner: Owner
    volumes: tuple
    baseline_content: tuple
    baseline_started_ns: int
    baseline_completed_ns: int

    def checked(self,capture):
        require(type(capture) is Capture and capture.checked()==capture
                and hex_value(self.hold_id,HEX64) and self.hold_id!="0"*64
                and type(self.owner) is Owner and self.owner.checked()==capture.owner
                and type(self.volumes) is tuple and all(type(v) is Volume for v in self.volumes)
                and self.volumes==capture.volumes
                and type(self.baseline_content) is tuple and all(type(r) is ContentReceipt for r in self.baseline_content)
                and self.baseline_content==capture.content
                and number(self.baseline_started_ns,0) and number(self.baseline_completed_ns,0)
                and 0<self.baseline_completed_ns-self.baseline_started_ns<=MAX_DIGEST_NS)
        return self


@dataclass(frozen=True, slots=True)
class HoldWitness:
    """Current independent external evidence, never manufactured by this model."""
    generation: HeldGeneration
    observed_ns: int
    valid_until_ns: int
    continuous_since_ns: int
    exclusive_ro_retained: bool
    no_writers: bool
    keeper_current: bool
    watchdog_current: bool

    def checked(self,capture,generation,now):
        require(type(self.generation) is HeldGeneration and self.generation.checked(capture)==generation
                and number(now,0) and number(self.observed_ns,0) and number(self.valid_until_ns,0)
                and generation.baseline_completed_ns<=self.observed_ns<=now<=self.valid_until_ns
                and 0<=self.valid_until_ns-self.observed_ns<=MAX_AGE_NS
                and type(self.continuous_since_ns) is int
                and self.continuous_since_ns==generation.baseline_started_ns
                and all(x is True for x in (self.exclusive_ro_retained,self.no_writers,
                                              self.keeper_current,self.watchdog_current)))
        return self


@dataclass(frozen=True, slots=True)
class HeldTopology:
    """Original quiescent topology observation and witness at its actual check."""
    observation: Observation
    witness: HoldWitness
    checked_ns: int

    def checked(self,capture,generation):
        require(type(self.witness) is HoldWitness and type(self.observation) is Observation
                and number(self.checked_ns,0))
        self.witness.checked(capture,generation,self.checked_ns)
        o=self.observation
        require(number(o.sequence,1,MAX_SAMPLES) and number(o.observed_ns,0)
                and 0<=self.checked_ns-o.observed_ns<=MAX_AGE_NS
                and type(o.owner) is Owner and o.owner.checked()==capture.owner
                and o.complete is True and o.populated is False and o.nondelegated is True
                and o.migration_blocked is True and o.device_acl_exact is True
                and o.content==o.members==o.fd_holders==o.listener_owners==o.lease_owners==()
                and o.leader_now is o.credentials is o.endpoint is o.lease_inode is None)
        tracked=process_set(o.tracked)
        require(tracked==process_set(o.reaped) and capture.leader in tracked
                and capture.owner.supervisor.pid not in {p.pid for p in tracked}
                and type(o.volumes) is tuple and len(o.volumes)==len(capture.volumes))
        for view,volume in zip(o.volumes,capture.volumes):
            require(type(view) is VolumeView and view.checked().volume==volume)
        return self


@dataclass(frozen=True, slots=True)
class DigestVolumeWindow:
    before: HeldTopology
    after: HeldTopology
    receipt: ContentReceipt


@dataclass(frozen=True, slots=True)
class HistoricalContentProof:
    """Completed slow digests with original topology times, not current freshness."""
    capture: Capture
    generation: HeldGeneration
    started_ns: int
    completed_ns: int
    windows: tuple

    @property
    def receipts(self):
        return tuple(w.receipt for w in self.windows)

    def checked(self,capture,generation):
        require(type(self.capture) is Capture and self.capture.checked()==capture
                and type(self.generation) is HeldGeneration and self.generation.checked(capture)==generation
                and number(self.started_ns,0) and number(self.completed_ns,0)
                and generation.baseline_completed_ns<=self.started_ns<=self.completed_ns
                and self.completed_ns-self.started_ns<=MAX_DIGEST_NS
                and type(self.windows) is tuple and len(self.windows)==len(capture.volumes))
        last=None
        for w,v,baseline in zip(self.windows,capture.volumes,capture.content):
            require(type(w) is DigestVolumeWindow and type(w.receipt) is ContentReceipt
                    and w.receipt.checked().device==v.device and w.receipt.size_bytes==baseline.size_bytes)
            for s in (w.before,w.after):
                require(type(s) is HeldTopology)
                s.checked(capture,generation)
                o=s.observation
                require(self.started_ns<=o.observed_ns<=s.checked_ns<=self.completed_ns)
                if last is not None:
                    require(o.sequence==last.observation.sequence+1
                            and o.observed_ns>last.observation.observed_ns
                            and o.observed_ns>=last.checked_ns
                            and s.witness.observed_ns>last.witness.observed_ns
                            and process_set(o.tracked)==process_set(last.observation.tracked))
                last=s
        return self


class SyntheticFence:
    """Observation-only fixture. No process action and no real release method."""

    def __init__(self, *, fixture=False, capture, clock=time.monotonic_ns, hold_generation=None):
        require(fixture is True and type(capture) is Capture and callable(clock))
        self._capture = capture.checked()
        require(hold_generation is None or (type(hold_generation) is HeldGeneration and hold_generation.checked(capture)))
        self._hold_generation=hold_generation
        self._hold_witness=None
        self._historical=None
        self._clock = clock
        self._state = "serving"
        self._last_now = -1
        self._last_at = -1
        self._last_seq = 0
        self._tracked = frozenset((capture.leader,))
        self._reaped = frozenset()
        self._first = None
        self._receipt = None
        self._clean_wire = False
        self._wire = None
        self._drain_verified = False

    @property
    def state(self):
        return self._state

    @property
    def fence_held(self):
        return True

    @property
    def clean_wire(self):
        # A recorded advisory ACK cannot outlive subsequent uncertainty on
        # its exact bound wire. Physical reconciliation is independent.
        if self._clean_wire and (self._wire is None or self._wire.protocol_state != "drained-wire-only"
                                 or self._wire.clean_receipt is not True):
            self._clean_wire = False
        return self._clean_wire

    @property
    def receipt(self):
        # An old immutable receipt retained elsewhere is not current authority.
        if self._receipt is not None:
            try:
                now=self._now()
                if self._hold_generation is not None:
                    require(type(self._hold_witness) is HoldWitness)
                    self._hold_witness.checked(self._capture,self._hold_generation,now)
                if now - self._receipt.observed_ns > MAX_AGE_NS:
                    self._clear_final()
            except Exception:
                self._quarantine()
        return self._receipt

    def _now(self):
        now = self._clock()
        require(number(now, 0) and now >= self._last_now)
        self._last_now = now
        return now

    def _clear_final(self):
        self._first = None
        self._receipt = None
        self._drain_verified = False
        if self._state != "quarantined":
            self._state = "reconciling"

    def _quarantine(self):
        self._clear_final()
        self._historical=None
        self._hold_witness=None
        self._state = "quarantined"

    def begin_reconcile(self):
        if self._state != "quarantined":
            self._clear_final()

    def make_wire(self, *, key, observation):
        """One exact synthetic wire session; the source itself is not authority."""
        require(self._state == "serving" and self._wire is None and callable(observation))
        bound = binding_digest(self._capture.volumes[0].wire(), [v.wire() for v in self._capture.volumes[1:]])

        def observe(kind):
            # Kind is already authenticated by the existing wire MAC. Never
            # consume a numbered observation through a revoked operation.
            if self._state == "serving":
                if kind not in ("acquire", "verify"):
                    self.begin_reconcile()
                    return False
                check = self.verify_live
            elif self._state == "draining":
                if kind != "drain":
                    # Go can tick verify during a slow Shutdown. Denial means
                    # uncertainty, never renewal after the owner's stop.
                    self.begin_reconcile()
                    return False
                check = self.verify_drain
            else:
                return False
            try:
                return check(observation())
            except Exception:
                self._quarantine()
                return False

        self._wire = SyntheticLease(fixture=True, key=key, binding=bound,
                                    operation_observation=observe, clock=self._clock)
        return self._wire

    def note_wire(self, lease):
        # A terminal wire receipt is advisory only. Clean needs the explicit
        # root-marked phase and its independent retained-fence drain proof.
        if self._state not in ("serving", "draining") or self._wire is None or lease is not self._wire:
            return False
        if lease.protocol_state not in ("drained-wire-only", "reconcile-required"):
            return False
        self._clean_wire = (self._state == "draining" and self._drain_verified
                            and lease.protocol_state == "drained-wire-only" and lease.clean_receipt is True)
        self.begin_reconcile()
        return True

    def _common(self, obs):
        require(type(obs) is Observation and obs.complete is True)
        now = self._now()
        require(number(obs.sequence, 1, MAX_SAMPLES) and obs.sequence == self._last_seq + 1
                and number(obs.observed_ns, 0) and obs.observed_ns > self._last_at
                and 0 <= now - obs.observed_ns <= MAX_AGE_NS)
        require(type(obs.owner) is Owner and obs.owner.checked() == self._capture.owner)
        require(type(obs.volumes) is tuple and len(obs.volumes) == len(self._capture.volumes))
        for view, expected in zip(obs.volumes, self._capture.volumes):
            require(type(view) is VolumeView and view.checked().volume == expected)
        require(obs.nondelegated is True and obs.migration_blocked is True and obs.device_acl_exact is True)
        tracked, members, reaped = (process_set(x) for x in (obs.tracked, obs.members, obs.reaped))
        fds, listeners, leases = (process_set(x) for x in (obs.fd_holders, obs.listener_owners, obs.lease_owners))
        # Never accept a reused numeric PID or a disappearing tracked member.
        require(self._tracked <= tracked and self._reaped <= reaped
                and (self._first is None or tracked == self._tracked)
                and self._capture.owner.supervisor.pid not in {p.pid for p in tracked}
                and members <= tracked and reaped <= tracked and not members & reaped
                and fds <= members and listeners <= fds and leases <= fds and obs.populated is bool(members))
        if obs.lease_inode is not None:
            require(number(obs.lease_inode) and obs.lease_inode == self._capture.endpoint.child_lease_inode
                    and bool(leases))
        else:
            require(not leases)
        if obs.leader_now is not None:
            require(type(obs.leader_now) is Process and obs.leader_now.checked() == self._capture.leader
                    and obs.leader_now in members)
        else:
            require(self._capture.leader not in members)
        if obs.credentials is not None:
            require(type(obs.credentials) is Credentials and obs.credentials.checked() == self._capture.credentials
                    and obs.leader_now is not None)
        else:
            require(obs.leader_now is None)
        if obs.endpoint is not None:
            require(type(obs.endpoint) is Endpoint and obs.endpoint.checked() == self._capture.endpoint
                    and bool(fds) and bool(listeners))
        else:
            require(not listeners)
        require(type(obs.content) is tuple and len(obs.content) <= len(self._capture.content))
        self._tracked, self._reaped = tracked, reaped
        self._last_seq, self._last_at = obs.sequence, obs.observed_ns
        return members, reaped, fds, listeners, leases

    def verify_live(self, obs):
        if self._state != "serving":
            return False
        try:
            members, reaped, fds, listeners, leases = self._common(obs)
            expected = frozenset((self._capture.leader,))
            if self._tracked != expected:
                # A known extra process is not allowed to continue serving.
                # It must be tracked and independently reaped before eligibility.
                self.begin_reconcile()
                return False
            require(members == expected and obs.leader_now == self._capture.leader
                    and obs.credentials == self._capture.credentials and obs.endpoint == self._capture.endpoint
                    and fds == listeners == leases == expected and not reaped and obs.content == ())
            return True
        except Exception:
            self._quarantine()
            return False

    def begin_graceful_stop(self, obs):
        """Independent owner mark before asking the child to shut down.

        The fixture has no host signalling API. A fresh complete serving
        observation and the existing active wire session must precede the
        transition; the stop itself is a separate trusted owner's operation.
        """
        if self._state != "serving" or self._wire is None:
            return False
        self._wire.check_expiry()
        if self._wire.protocol_state != "active":
            if self._wire.protocol_state == "reconcile-required":
                self.begin_reconcile()
            return False
        if not self.verify_live(obs):
            return False
        self._state = "draining"
        return True

    def verify_drain(self, obs):
        """Only explicit graceful-stop state permits a listener-less proof."""
        if self._state != "draining" or self._drain_verified:
            return False
        try:
            members, reaped, fds, listeners, leases = self._common(obs)
            expected = frozenset((self._capture.leader,))
            if self._tracked != expected:
                self.begin_reconcile()
                return False
            require(members == expected and obs.leader_now == self._capture.leader
                    and obs.credentials == self._capture.credentials and obs.endpoint is None
                    and not listeners and fds == leases == expected and not reaped and obs.content == ())
            self._drain_verified = True
            return True
        except Exception:
            self._quarantine()
            return False

    def _checked_hold(self,witness,now):
        require(self._hold_generation is not None and type(witness) is HoldWitness)
        witness.checked(self._capture,self._hold_generation,now)
        require(self._hold_witness is None or witness.observed_ns>self._hold_witness.observed_ns)
        return witness

    def admit_historical_content(self,proof,current_witness):
        """One completed slow digest, no rehash/relabel in a fresh sample."""
        if self._hold_generation is None:
            return False
        if self._state!="reconciling" or self._historical is not None:
            self._quarantine()
            return False
        try:
            now=self._now()
            current=self._checked_hold(current_witness,now)
            require(type(proof) is HistoricalContentProof)
            proof.checked(self._capture,self._hold_generation)
            first,last=proof.windows[0].before,proof.windows[-1].after
            require(proof.completed_ns<=current.observed_ns<=now
                    and current.observed_ns>last.witness.observed_ns
                    and proof.started_ns>=self._last_at
                    and first.observation.sequence==self._last_seq+1
                    and first.observation.observed_ns>self._last_at
                    and proof.receipts==self._capture.content)
            tracked=process_set(last.observation.tracked)
            require(self._tracked<=tracked and self._reaped<=tracked)
            current.checked(self._capture,self._hold_generation,self._now())
            # Consume exact consecutive historical sequence without calling
            # _common: old observations must NEVER acquire current timestamps.
            self._tracked=self._reaped=tracked
            self._last_seq=last.observation.sequence
            self._last_at=last.observation.observed_ns
            self._historical=proof
            self._hold_witness=current
            self._clear_final()
            return True
        except Exception:
            self._quarantine()
            return False

    def reconcile(self, obs, *, witness=None):
        if self._state not in ("reconciling", "eligible-synthetic"):
            return None
        try:
            if self._hold_generation is not None:
                current=self._checked_hold(witness,self._now())
                require(type(obs) is Observation and obs.content==())
                if self._historical is not None:
                    require(obs.observed_ns>self._historical.completed_ns
                            and process_set(obs.tracked)==self._tracked)
            else:
                require(witness is None)
                current=None
            members, reaped, fds, listeners, leases = self._common(obs)
            if current is not None:
                # The sample and independent hold proof must both still be
                # current after validation. No stale proof may enter eligibility.
                current.checked(self._capture,self._hold_generation,self._now())
                self._hold_witness=current
            if members or fds or listeners or leases or obs.endpoint is not None or reaped != self._tracked:
                require(obs.content == () and self._historical is None)
                # Complete known-but-not-drained observation, not a fresh receipt.
                self._clear_final()
                return None
            require(obs.leader_now is None and obs.credentials is None and obs.populated is False)
            if self._hold_generation is not None:
                if self._historical is None:
                    # Fresh topology alone cannot relabel absent historical content.
                    self._clear_final()
                    return None
                final_content=self._historical.receipts
            else:
                require(len(obs.content) == len(self._capture.content))
                for actual, expected in zip(obs.content, self._capture.content):
                    require(type(actual) is ContentReceipt and actual.checked() == expected)
                final_content=obs.content
            if self._first is None or obs.observed_ns - self._first[1] > MAX_AGE_NS:
                self._first = (obs.sequence, obs.observed_ns)
                self._receipt = None
                self._state = "reconciling"
                return None
            self._receipt = EligibilityReceipt(self._capture, self._first[0], obs.sequence, self._first[1],
                                                obs.observed_ns, tuple(sorted(reaped)), final_content,
                                                self._historical,current)
            self._state = "eligible-synthetic"
            return self.receipt
        except Exception:
            self._quarantine()
            return None
