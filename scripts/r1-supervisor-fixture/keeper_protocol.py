"""Inert independent keeper protocol review; never an authority producer.

No I/O, signing, transport, verifier, process or mutation adapter. Typed
receipts below are merely candidate data, not evidence that claims are true.
"""
from dataclasses import dataclass
import re

from baseline_receipt import BaselineHold, BaselineProof, ProtectedPin
from fence import Capture, HeldGeneration, Process, VolumeView, MAX_AGE_NS, MAX_DIGEST_NS, number, require

HEX64=re.compile(r"[0-9a-f]{64}",re.ASCII)
UUID=re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",re.ASCII)
TOKEN=re.compile(r"[A-Za-z0-9_.:-]{1,128}",re.ASCII)
ROLES=("state-root","state-marker","state-raw","content-root","content-marker","content-raw","executable")
GIB=1<<30
MAX_HOST_NS=480_000_000_000


def hexid(x,pattern=HEX64):
    return type(x) is str and pattern.fullmatch(x) is not None and any(c not in "0-" for c in x)


def token(x):
    return type(x) is str and TOKEN.fullmatch(x) is not None


@dataclass(frozen=True)
class SyntheticAllocation:
    role: str
    storage_identity: str
    serial: str
    device: tuple
    size: int


@dataclass(frozen=True)
class HostScope:
    hold: BaselineHold
    vmid: int
    hypervisor_boot_id: str
    host_config_sha: str
    host_authority: str
    phase: str
    initial_user_ns: int
    qemu: Process
    boot_allocation: str
    seed_allocation: str
    allocations: tuple
    reservation_id: str
    reservation_record_sha: str
    native_watchdog_id: str
    native_watchdog_receipt_sha: str
    armed_host_ns: int
    stop_host_ns: int

    def checked(self):
        require(type(self.hold) is BaselineHold and self.hold.checked(self.hold.spec)
                and number(self.vmid,100,999999999) and hexid(self.hypervisor_boot_id,UUID)
                and self.hypervisor_boot_id not in (self.hold.spec.boot_id,self.hold.spec.prior_boot_id)
                and all(hexid(x) for x in (self.host_config_sha,self.host_authority,self.reservation_id,
                    self.reservation_record_sha,self.native_watchdog_id,self.native_watchdog_receipt_sha))
                and self.phase=="dedicated-r1-readonly-held" and number(self.initial_user_ns)
                and type(self.qemu) is Process and self.qemu.checked()
                and token(self.boot_allocation) and token(self.seed_allocation)
                and self.boot_allocation!=self.seed_allocation
                and number(self.armed_host_ns,0) and number(self.stop_host_ns)
                and 0<self.stop_host_ns-self.armed_host_ns<=MAX_HOST_NS
                and type(self.allocations) is tuple and len(self.allocations)==2)
        for a,label,v in zip(self.allocations,("state","content"),self.hold.spec.volumes):
            require(type(a) is SyntheticAllocation and a.role==label and token(a.storage_identity)
                    and token(a.serial) and a.device==v.volume.device and type(a.size) is int and a.size==GIB)
        require(len({a.serial for a in self.allocations})==2
                and len({a.storage_identity for a in self.allocations}|
                        {self.boot_allocation,self.seed_allocation})==4)
        return self


@dataclass(frozen=True)
class HostCandidate:
    scope: HostScope
    challenge: str
    sequence: int
    observed_host_ns: int
    envelope_sha: str
    durable_reservation_present: bool
    watchdog_independently_armed: bool
    exact_qemu_owner: bool
    exact_synthetic_allocations: bool
    no_other_host_writers: bool
    no_nic_or_passthrough: bool
    no_migration_snapshot_hotplug: bool
    boot_transition_verified: bool


@dataclass(frozen=True)
class GuestKeeperScope:
    hold: BaselineHold
    host_reservation_id: str
    keeper_authority: str
    keeper: Process
    pid_ns: int
    mount_ns: int
    net_ns: int
    user_ns: int
    uid_map: tuple
    gid_map: tuple
    pins: tuple  # actual equivalent protected identities, keeper's own FD numbers
    keeper_since_ns: int
    baseline_authority_id: str
    baseline_armed_guest_ns: int
    baseline_stop_guest_ns: int

    def checked(self,host):
        spec=self.hold.spec
        require(type(self.hold) is BaselineHold and self.hold.checked(host.hold.spec)
                and self.hold==host.hold and self.host_reservation_id==host.reservation_id
                and hexid(self.keeper_authority) and self.keeper_authority!=host.host_authority
                and type(self.keeper) is Process and self.keeper.checked()
                and self.keeper.pid!=spec.owner.supervisor.pid and self.pid_ns==spec.owner.pid_ns
                and self.mount_ns==spec.owner.outer_mount_ns and self.net_ns==spec.owner.outer_net_ns
                and number(self.user_ns) and self.user_ns==host.initial_user_ns
                and self.uid_map==self.gid_map==((0,0,4294967295),)
                and number(self.keeper_since_ns,0) and self.keeper_since_ns<=self.hold.held_since_ns
                and hexid(self.baseline_authority_id)
                and self.baseline_authority_id not in (host.host_authority,self.keeper_authority)
                and number(self.baseline_armed_guest_ns,0) and number(self.baseline_stop_guest_ns)
                and self.hold.held_since_ns<=self.baseline_armed_guest_ns
                and 0<self.baseline_stop_guest_ns-self.baseline_armed_guest_ns<=MAX_DIGEST_NS
                and type(self.pins) is tuple and len(self.pins)==len(ROLES))
        require(tuple(p.role for p in self.pins)==ROLES and
                len({p.fd.number for p in self.pins})==len(self.pins))
        for p in self.pins:
            require(type(p) is ProtectedPin and p.checked(spec))
        # Exact identities, not matching only FD integers or PIDs. The existing
        # BaselineSpec pin list may be a subset in fixtures.
        protected={p.role:(p.fd.mount_id,p.fd.meta) for p in self.pins}
        require(all(protected.get(p.role)==(p.fd.mount_id,p.fd.meta) for p in spec.pins))
        return self


@dataclass(frozen=True)
class GuestCandidate:
    scope: GuestKeeperScope
    challenge: str
    sequence: int
    observed_guest_ns: int
    inventory_sha: str
    views: tuple
    exact_keeper_pins: bool
    continuous_hold: bool
    no_guest_writers: bool
    namespace_policy_exact: bool
    raw_alias_inventory_complete: bool
    task_fd_inventory_complete: bool
    no_delegation_or_migration: bool
    no_unknown_fds: bool


@dataclass(frozen=True)
class ReviewWindow:
    host: HostCandidate
    guest: GuestCandidate
    sent_guest_ns: int
    received_guest_ns: int
    reviewed_guest_ns: int
    candidate_valid_until_guest_ns: int

    @property
    def admissible(self):
        # No authenticated receipt source, native watchdog, live keeper,
        # explicit keeper-aware topology policy, or release path here.
        return False


class KeeperProtocol:
    """Bounded structural candidate matching; never mint authority witnesses."""

    def __init__(self,host,guest):
        require(type(host) is HostScope and host.checked()
                and type(guest) is GuestKeeperScope and guest.checked(host))
        self.host=host
        self.guest=guest
        self.state="candidate"
        self.last_host_ns=-1
        self.last_guest_ns=-1
        self.last_review_ns=-1
        self.sequence=0
        self.challenges=set()
        self.generation=None

    def quarantine(self):
        self.state="quarantined"

    def review(self,*,challenge,sent_guest_ns,received_guest_ns,now,host,guest):
        try:
            require(self.state=="candidate" and self.sequence<8192 and hexid(challenge)
                    and challenge not in self.challenges
                    and all(number(x,0) for x in (sent_guest_ns,received_guest_ns,now))
                    and self.last_review_ns<sent_guest_ns<=received_guest_ns<=now
                    and now-sent_guest_ns<=MAX_AGE_NS
                    and type(host) is HostCandidate and type(guest) is GuestCandidate
                    and host.scope==self.host and guest.scope==self.guest
                    and host.challenge==guest.challenge==challenge
                    and type(host.sequence) is type(guest.sequence) is int
                    and host.sequence==guest.sequence==self.sequence+1
                    and number(host.observed_host_ns,0)
                    and self.host.armed_host_ns<=host.observed_host_ns<self.host.stop_host_ns
                    and self.last_host_ns<host.observed_host_ns
                    and number(guest.observed_guest_ns,0)
                    and self.guest.keeper_since_ns<=sent_guest_ns<=guest.observed_guest_ns<=received_guest_ns
                    and self.last_guest_ns<guest.observed_guest_ns
                    and hexid(host.envelope_sha) and hexid(guest.inventory_sha)
                    and all(x is True for x in (host.durable_reservation_present,host.watchdog_independently_armed,
                        host.exact_qemu_owner,host.exact_synthetic_allocations,host.no_other_host_writers,
                        host.no_nic_or_passthrough,host.no_migration_snapshot_hotplug,host.boot_transition_verified,
                        guest.exact_keeper_pins,guest.continuous_hold,guest.no_guest_writers,guest.namespace_policy_exact,
                        guest.raw_alias_inventory_complete,guest.task_fd_inventory_complete,
                        guest.no_delegation_or_migration,guest.no_unknown_fds)))
            require(type(guest.views) is tuple and len(guest.views)==2)
            for view,v in zip(guest.views,self.host.hold.spec.volumes):
                require(type(view) is VolumeView and view.checked().volume==v.volume)
            # Never compare foreign monotonic epochs. With a future authenticated
            # challenge reply, conservatively subtract guest round-trip and
            # processing time from the host's reported remaining interval.
            remaining=self.host.stop_host_ns-host.observed_host_ns
            until=min(sent_guest_ns+remaining,sent_guest_ns+MAX_AGE_NS)
            require(now<until)
            self.sequence+=1
            self.challenges.add(challenge)
            self.last_host_ns=host.observed_host_ns
            self.last_guest_ns=guest.observed_guest_ns
            self.last_review_ns=now
            return ReviewWindow(host,guest,sent_guest_ns,received_guest_ns,now,until)
        except BaseException:
            self.quarantine()
            raise ValueError("keeper candidate uncertain; retain") from None

    def bind_generation(self,generation,capture,baseline):
        """Check exact historical identity only; not a current witness."""
        try:
            require(self.state=="candidate" and self.sequence>0 and self.generation is None
                    and type(generation) is HeldGeneration and type(capture) is Capture
                    and generation.checked(capture)==generation
                    and type(baseline) is BaselineProof and baseline.checked()==baseline
                    and baseline.hold==self.host.hold
                    and (generation.baseline_started_ns,generation.baseline_completed_ns)==(baseline.started_ns,baseline.completed_ns)
                    and generation.baseline_content==baseline.receipts
                    and generation.hold_id==self.host.hold.hold_id
                    and generation.owner==self.host.hold.spec.owner
                    and generation.volumes==tuple(p.volume for p in self.host.hold.spec.volumes)
                    and self.host.hold.held_since_ns<=generation.baseline_started_ns
                    and generation.baseline_completed_ns<=self.last_review_ns)
            for w in baseline.windows:
                for sample in (w.before,w.after):
                    k=sample.admission.witness.keeper
                    require(k.binding==(self.host.hold,self.guest.baseline_authority_id,"prelaunch-baseline",
                                        self.guest.baseline_armed_guest_ns,self.guest.baseline_stop_guest_ns))
            self.generation=generation
        except BaseException:
            self.quarantine()
            raise ValueError("keeper generation uncertain; retain") from None

    def baseline_binding(self, window):
        """No conversion to BaselineKeeperWindow: actual source/policy absent."""
        self.quarantine()
        raise ValueError("no independent keeper authority; retain")

    def historical_binding(self, window):
        """No conversion to HoldWitness: actual source/policy absent."""
        self.quarantine()
        raise ValueError("no independent keeper authority; retain")
