"""Serial, guest-only R1 lab controller; no entrypoint or production authority.

All observations and the independent watchdog window must come from reviewed
adapters. A typed callback result is not proof of actual VM isolation. This
component never provisions, kills an uncertain process, or releases a fence.
"""
from dataclasses import dataclass
import array
import os
import select
import socket
import struct
import time

from fence import (Capture, EligibilityReceipt, HeldGeneration, HoldWitness, HeldTopology, HistoricalContentProof,
                   MAX_DIGEST_NS, Observation, Owner, SyntheticFence, process_set)
from guest_launch import LaunchLifecycle, Plan, START_NS, RUN_NS, Refused, need
from supervisor import PACKET_MAX, serve_one
from guest_capture import CaptureAdapter, HeldBaseline, PostExecSample, validate_postexec

MAX_AGE_NS = 250_000_000
MAX_WINDOW_NS = START_NS + RUN_NS + 5_000_000_000


@dataclass(frozen=True)
class WatchdogWindow:
    """Exact observation of a prearmed *external* stop-and-retain watchdog.

    Deadline is in the guest monotonic domain established by the trusted
    adapter. This data class does not arm a watchdog or authenticate a host.
    """
    nonce: str
    plan_sha: str
    dmi_uuid: str
    owner: Owner
    stop_ns: int
    observed_ns: int


def _record(sock, maximum, expected, flags=0):
    """Only exact kernel per-record credentials; distinguish real EOF."""
    need(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1)
    raw, anc, got, addr = sock.recvmsg(maximum, socket.CMSG_SPACE(12),
                                       flags | socket.MSG_CMSG_CLOEXEC)
    # A hostile SCM_RIGHTS must not leak kernel-installed descriptors even
    # when ancillary truncation is reported. Never accept these as evidence.
    for level, kind, value in anc:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            rights = array.array("i")
            rights.frombytes(value[:len(value) - len(value) % rights.itemsize])
            for fd in rights:
                os.close(fd)
    need(not got & ~socket.MSG_CMSG_CLOEXEC)
    if not raw and not anc:
        return raw, [], got & ~socket.MSG_CMSG_CLOEXEC, addr
    need(len(anc) == 1 and anc[0][:2] == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS)
         and len(anc[0][2]) == 12 and struct.unpack("=iII", anc[0][2]) == expected
         and bool(raw))
    return raw, [], got & ~socket.MSG_CMSG_CLOEXEC, addr


@dataclass(frozen=True)
class HistoricalWatchdogWindow:
    """Independent predeclared overall stop policy, not wire authority."""
    generation: HeldGeneration
    nonce: str
    plan_sha: str
    dmi_uuid: str
    owner: Owner
    wire_stop_ns: int
    overall_stop_ns: int
    historical_budget_ns: int
    observed_ns: int
    phase_started_ns: int | None
    admission_sequence: int | None
    admission_observed_ns: int | None
    overall_armed: bool
    historical_armed: bool


class _CredentialPeer:
    """Reviewed serve_one transport facade, no MAC or payload alteration."""
    def __init__(self, sock, expected):
        self.sock, self.expected = sock, expected

    @property
    def family(self):
        return self.sock.family

    def getsockopt(self, *args):
        return self.sock.getsockopt(*args)

    def settimeout(self, timeout):
        self.sock.settimeout(timeout)

    def recvmsg(self, maximum, ancillary):
        need(ancillary == 0)
        return _record(self.sock, maximum, self.expected)

    def send(self, raw):
        return self.sock.send(raw)


class GuestController:
    """Single caller, bounded steps; no threads, implicit stop or retry.

    Exact CaptureAdapter.prepare() before fork and its independently supplied
    blocked snapshot after drop are mandatory. collect(sequence,phase,tracked,
    reaped) returns typed PostExecSample with exact independent raw child FD
    inventory for live/drain; final reconcile has inventory=None. Reviewed
    SnapshotCollector + policy/content sources are still required;
    the controller never manufactures any member, mount, policy or content.
    watchdog() supplies the verified independent WatchdogWindow on demand.
    historical_watchdog(generation,capture_or_none,topology_or_none) supplies
    the predeclared independent overall deadline before fork, then the
    independently activated separate phase only after exact quiescence.
    hold_witness(generation) supplies actual independent continuous-holder
    evidence. collect_historical(capture,generation,first_sequence,tracked,
    reaped) supplies one independently collected HistoricalContentProof with
    original timestamps; no reader or synthetic fallback is selected here.
    """
    def __init__(self, *, life, plan, owner, collect_capture, collect, watchdog,
                 hold_witness, collect_historical, historical_watchdog, clock=time.monotonic_ns):
        need(type(life) is LaunchLifecycle and type(plan) is Plan
             and type(owner) is Owner and owner.checked().boot_id == plan.boot_id)
        need(type(collect_capture) is CaptureAdapter and all(callable(x) for x in
             (collect,watchdog,hold_witness,collect_historical,historical_watchdog,clock)))
        need(type(getattr(life.backend,"plan",None)) is Plan and life.backend.plan==plan
             and type(getattr(life.backend,"owner",None)) is Owner and life.backend.owner==owner
             and collect_capture.plan==plan and collect_capture.owner==owner
             and collect_capture.preflight==getattr(life.backend,"proof",None))
        self.life, self.plan, self.owner = life, plan, owner
        self.collect_capture, self.collect, self.watchdog = collect_capture, collect, watchdog
        self.clock=clock
        self.hold_witness,self.collect_historical=hold_witness,collect_historical
        self.historical_watchdog=historical_watchdog
        self.historical_declaration=None
        self.last_historical_watchdog_observed=-1
        self.historical_admission=None
        self.historical_deadline=None
        self.historical_started=None
        self.held_baseline=self.collect_capture.baseline
        self.hold_generation=self._generation()
        self._actual_observer()
        self.last_hold_observed=-1
        self.last_sample_witness=None
        self.historical=None
        self.fence = self.lease = self.peer = None
        self.state = "idle"
        self.last = -1
        self.hard_deadline = None
        self.sequence = 0
        self.tracked = ()
        self.reaped = ()

    def _actual_observer(self):
        from guest_launch import LinuxGuest
        if isinstance(self.life.backend,LinuxGuest):
            from guest_observer_binding import BlockedObserverBinding
            b=self.life.backend.observer
            need(type(self.life.backend) is LinuxGuest and type(b) is BlockedObserverBinding
                 and b.matches_adapter(self.collect_capture) and b.hold_witness is self.hold_witness
                 and b.watchdog is self.watchdog and b.generation==self.hold_generation)
        # Non-LinuxGuest backends are pure fixture contracts; no LinuxGuest
        # constructor/GO path can use their fake read_blocked callback.

    def _generation(self):
        # Only immutable identity + original digest times are derived here.
        # The current witness is never constructed by this controller.
        b=self.collect_capture.baseline
        need(type(b) is HeldBaseline and b is self.held_baseline and b.plan==self.plan and b.owner==self.owner
             and type(b.views) is tuple and len(b.views)==2
             and type(b.started_ns) is int and type(b.completed_ns) is int
             and 0<=b.started_ns<b.completed_ns and b.completed_ns-b.started_ns<=MAX_DIGEST_NS)
        return HeldGeneration(b.hold_id,b.owner,tuple(v.volume for v in b.views),
                              b.receipts,b.started_ns,b.completed_ns)

    def _current_hold(self,capture=None,*,new=False):
        need(self._generation()==self.hold_generation)
        w=self.hold_witness(self.hold_generation)
        now=self.now()
        need(type(w) is HoldWitness and type(w.generation) is HeldGeneration and w.generation==self.hold_generation
             and type(w.observed_ns) is int and type(w.valid_until_ns) is int
             and self.hold_generation.baseline_completed_ns<=w.observed_ns<=now<=w.valid_until_ns
             and 0<=w.valid_until_ns-w.observed_ns<=MAX_AGE_NS
             and type(w.continuous_since_ns) is int
             and w.continuous_since_ns==self.hold_generation.baseline_started_ns
             and all(x is True for x in (w.exclusive_ro_retained,w.no_writers,w.keeper_current,w.watchdog_current))
             and self.hard_deadline is not None)
        limit=self.historical_deadline
        if limit is None:
            limit=min(self.hard_deadline,self.life.deadline) if self.life.deadline else self.hard_deadline
        need(now<limit)
        if capture is not None:
            need(w.checked(capture,self.hold_generation,now)==w)
        need(w.observed_ns>=self.last_hold_observed and (not new or w.observed_ns>self.last_hold_observed))
        self.last_hold_observed=w.observed_ns
        return w

    @property
    def fence_held(self):
        return True

    def now(self):
        t = self.clock()
        need(type(t) is int and t >= 0 and t >= self.last)
        self.last = t
        return t

    def _watchdog(self):
        w = self.watchdog()
        now = self.now()
        need(type(w) is WatchdogWindow and (w.nonce, w.plan_sha, w.dmi_uuid, w.owner)
             == (self.plan.nonce, self.plan.digest, self.plan.dmi_uuid, self.owner))
        need(type(w.stop_ns) is int and type(w.observed_ns) is int
             and 0 <= now - w.observed_ns <= MAX_AGE_NS and now < w.stop_ns)
        if self.hard_deadline is None:
            need(w.stop_ns - now <= MAX_WINDOW_NS)
            self.hard_deadline = w.stop_ns
        else:
            need(self.hard_deadline == w.stop_ns)  # never extend/replace owner watchdog
        return now

    def _historical_window(self,capture=None,topology=None,*,activate=False):
        w=self.historical_watchdog(self.hold_generation,capture,topology)
        now=self.now()
        need(type(w) is HistoricalWatchdogWindow and type(w.generation) is HeldGeneration and w.generation==self.hold_generation
             and (w.nonce,w.plan_sha,w.dmi_uuid,w.owner)==(self.plan.nonce,self.plan.digest,self.plan.dmi_uuid,self.owner)
             and type(w.wire_stop_ns) is int and w.wire_stop_ns==self.hard_deadline
             and type(w.overall_stop_ns) is int and type(w.historical_budget_ns) is int
             and 0<w.historical_budget_ns<=MAX_DIGEST_NS
             and w.wire_stop_ns<w.overall_stop_ns<=w.wire_stop_ns+w.historical_budget_ns
             and type(w.observed_ns) is int and 0<=now-w.observed_ns<=MAX_AGE_NS
             and w.observed_ns>=max(self.last_historical_watchdog_observed,self.hold_generation.baseline_completed_ns)
             and now<w.overall_stop_ns and w.overall_armed is True)
        fixed=(w.generation,w.nonce,w.plan_sha,w.dmi_uuid,w.owner,w.wire_stop_ns,w.overall_stop_ns,w.historical_budget_ns)
        if self.historical_declaration is None:
            need(capture is None and topology is None and w.phase_started_ns is w.admission_sequence is w.admission_observed_ns is None and w.historical_armed is False)
            self.historical_declaration=fixed
        else:
            need(fixed==self.historical_declaration)
        if activate:
            need(type(topology) is HeldTopology and topology.checked(capture,self.hold_generation)==topology
                 and self.historical_started is None and w.historical_armed is True
                 and type(w.admission_sequence) is type(w.admission_observed_ns) is int
                 and (w.admission_sequence,w.admission_observed_ns)==(topology.observation.sequence,topology.observation.observed_ns)
                 and type(w.phase_started_ns) is int
                 and topology.checked_ns<=w.phase_started_ns<=w.observed_ns<=now
                 and now<min(self.hard_deadline,self.life.deadline))
            self.historical_started=w.phase_started_ns
            self.historical_deadline=min(w.phase_started_ns+w.historical_budget_ns,w.overall_stop_ns)
            self.historical_admission=topology
        elif topology is not None:
            need(topology==self.historical_admission and w.historical_armed is True
                 and type(w.phase_started_ns) is type(w.admission_sequence) is type(w.admission_observed_ns) is int
                 and w.phase_started_ns==self.historical_started
                 and (w.admission_sequence,w.admission_observed_ns)==(topology.observation.sequence,topology.observation.observed_ns)
                 and self.historical_deadline==min(w.phase_started_ns+w.historical_budget_ns,w.overall_stop_ns))
        else:
            need(w.phase_started_ns is w.admission_sequence is w.admission_observed_ns is None and w.historical_armed is False)
        if self.historical_deadline is not None:
            need(now<self.historical_deadline)
        self.last_historical_watchdog_observed=w.observed_ns
        return now

    def _deadline(self):
        if self.historical_deadline is not None:
            need(self.peer is None and self.lease.protocol_state=="drained-wire-only"
                 and self.state in ("historical","reconciling","reconciled-advisory"))
            return self._historical_window(self.life.capture,self.historical_admission)
        now=self._watchdog()
        need(now<min(self.hard_deadline,self.life.deadline))
        return now

    def _wire_clock(self):
        # Wire authority is never extended or refreshed by a digest phase.
        now=self.now()
        need(self.historical_deadline is None and now<min(self.hard_deadline,self.life.deadline))
        return now

    def _fence_clock(self):
        # Historical state machine clock only after irrevocably terminal
        # wire and closed peer; no active wire can use the separate window.
        if self.historical_deadline is None:
            return self._wire_clock()
        now=self.now()
        need(self.peer is None and self.lease.protocol_state=="drained-wire-only"
             and self.state in ("historical","reconciling","reconciled-advisory")
             and now<self.historical_deadline)
        return now

    def _hold(self):
        self.state = "quarantined"
        self.life.quarantine()
        if self.lease is not None:
            self.lease.fail()
        if self.fence is not None:
            self.fence.begin_reconcile()
        if self.peer is not None:
            try:
                self.life.backend.revoke_lease()
            except Exception:
                pass
            finally:
                if type(self.peer) is socket.socket:
                    self.peer.close()
                self.peer = None
        return False

    def start(self):
        need(self.state == "idle")
        try:
            need(self.life.backend.plan==self.plan and self.life.backend.owner==self.owner
                 and self.collect_capture.plan==self.plan and self.collect_capture.owner==self.owner
                 and self.collect_capture.preflight==self.life.backend.proof)
            self._actual_observer()
            self._watchdog()  # before any child launch
            need(self.collect_capture.prepare() is True and self.collect_capture.stop_ns==self.hard_deadline)
            self._current_hold(new=True)  # independently retained baseline before fork
            self._historical_window()  # fixed independent overall watchdog predeclared
            need(callable(getattr(SyntheticFence, "begin_graceful_stop", None)))
            need(all(callable(getattr(self.life.backend, x, None)) for x in
                     ("verify_child_exec", "reap_known", "revoke_lease")))
            need(self.hard_deadline > self.now() + START_NS)
            def capture(leader, endpoint):
                self._watchdog()
                result = self.collect_capture(leader, endpoint)
                self._watchdog()
                need(type(result) is Capture and result.checked().owner == self.owner)
                need(tuple(v.wire() for v in result.volumes) == tuple(v.wire() for v in self.plan.volumes))
                need(self.hold_generation.checked(result)==self.hold_generation)
                self._current_hold(result,new=True)  # exact held Capture before GO
                self._historical_window()  # predeclared policy unchanged
                return result
            self.peer, key = self.life.launch(capture)
            self._deadline()
            need(type(self.peer) is socket.socket and self.peer.family == socket.AF_UNIX
                 and self.peer.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_SEQPACKET
                 and self.peer.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1)
            c = self.life.capture
            self.expected_peer = (c.leader.pid, c.credentials.uid, c.credentials.gid)
            self.wire_peer = _CredentialPeer(self.peer, self.expected_peer)
            self.tracked = (self.life.capture.leader,)
            self.fence = SyntheticFence(fixture=True, capture=self.life.capture, clock=self._fence_clock,
                                        hold_generation=self.hold_generation)
            self.lease = self.fence.make_wire(key=key, observation=self._wire_observation)
            self.state = "serving"
            return True
        except Exception:
            return self._hold()

    def _sample(self, phase):
        self._deadline()
        self._current_hold(self.life.capture)
        if phase in ("live", "drain"):
            need(self.life.backend.verify_child_exec() is True)
        seq = self.sequence + 1
        sample = self.collect(seq, phase, self.tracked, self.reaped)
        need(type(sample) is PostExecSample)
        if phase in ("live","drain"):
            obs = validate_postexec(self.collect_capture,sample,phase)
        else:
            need(sample.inventory is None)
            obs = sample.observation
        now = self._deadline()
        need(type(obs) is Observation and obs.sequence == seq and obs.owner == self.owner
             and type(obs.observed_ns) is int and 0 <= now - obs.observed_ns <= MAX_AGE_NS
             and process_set(obs.tracked) == process_set(self.tracked)
             and process_set(obs.reaped) == process_set(self.reaped))
        # Unknown descendants/reused or vanished identities => HOLD. Never add
        # a process to the trusted set merely because the child says it exists.
        # Current hold proof must be independently supplied after this
        # exact sample, not the historical digest completion timestamp.
        w=self._current_hold(self.life.capture,new=True)
        need(w.observed_ns>=obs.observed_ns)
        self.last_sample_witness=w
        self.sequence = seq
        return obs

    def _wire_observation(self):
        need(self.state in ("serving", "draining"))
        return self._sample("live" if self.state == "serving" else "drain")

    def begin_graceful_stop(self):
        if self.state != "serving":
            return False
        try:
            obs = self._sample("live")
            need(self.fence.begin_graceful_stop(obs) is True)
            self._deadline()
            self.life.graceful_stop(obs)  # exact pidfd backend ONLY after owner mark
            self.state = "draining"
            return True
        except Exception:
            return self._hold()

    def _terminal(self):
        # A queued zero-length record carries SCM_CREDENTIALS just like every
        # other record; pure EOF does not. HUP alone is never sufficient.
        self.reaped = self.life.backend.reap_known(self.tracked)
        self._deadline()
        poll = select.poll()
        hup = select.POLLHUP | select.POLLRDHUP
        poll.register(self.peer, select.POLLIN | hup | select.POLLERR | select.POLLNVAL)
        events = poll.poll(0)
        if not events:
            return True
        need(len(events) == 1 and events[0][0] == self.peer.fileno()
             and not events[0][1] & (select.POLLERR | select.POLLNVAL))
        data, ancillary, flags, _ = _record(self.peer, PACKET_MAX + 1,
                                             self.expected_peer, socket.MSG_DONTWAIT)
        need(not data and not ancillary and not flags and bool(events[0][1] & hup))
        if self.life.capture.leader not in self.reaped:
            return True
        self._deadline()
        self._current_hold(self.life.capture,new=True)
        need(self.fence.note_wire(self.lease) is True and self.fence.clean_wire is True)
        need(self.life.advisory_ack(True))
        self.life.backend.revoke_lease()
        self.peer.close()
        self.peer = None
        self.state = "reconciling"
        return True

    def step(self):
        """One nonblocking admission/poll, at most one bounded wire exchange."""
        if self.state not in ("serving", "draining", "terminal"):
            return False
        try:
            self._deadline()
            self._current_hold(self.life.capture)
            if self.state == "terminal":
                return self._terminal()
            self.lease.check_expiry()
            need(self.lease.protocol_state in ("awaiting-acquire", "active"))
            if not select.select([self.peer], [], [], 0)[0]:
                return True
            need(serve_one(self.wire_peer, self.lease) is True)
            self._deadline()
            if self.lease.protocol_state == "drained-wire-only":
                need(self.state == "draining")
                self.state = "terminal"
            else:
                need(self.lease.protocol_state == "active")
            return True
        except Exception:
            return self._hold()

    def historical_step(self):
        """One independently collected digest proof after exact known reap.

        No raw read is performed here. The supplied producer must retain the
        same independent hold across all original windows and deadline.
        """
        if self.state!="reconciling":
            return False
        try:
            need(self.historical is None and self.peer is None)
            self._deadline()
            self._current_hold(self.life.capture,new=True)
            self.reaped=self.life.backend.reap_known(self.tracked)
            need(process_set(self.reaped)==process_set(self.tracked)
                 and self.life.backend.populated() is False)
            # Fresh independent quiescent topology BEFORE activating distinct
            # historical watchdog. This consumes one topology sequence, not a
            # digest receipt; absent historical content cannot be eligible.
            obs=self._sample("reconcile")
            w=self.last_sample_witness
            topology=HeldTopology(obs,w,self.now()).checked(self.life.capture,self.hold_generation)
            need(process_set(obs.tracked)==process_set(self.tracked)
                 and process_set(obs.reaped)==process_set(self.reaped)
                 and self.fence.reconcile(obs,witness=w) is None and self.fence.state=="reconciling")
            self._deadline()
            self._historical_window(self.life.capture,topology,activate=True)
            self.state="historical"
            self._deadline()
            first=self.sequence+1
            proof=self.collect_historical(self.life.capture,self.hold_generation,first,self.tracked,self.reaped)
            self._deadline()
            witness=self._current_hold(self.life.capture,new=True)
            need(type(proof) is HistoricalContentProof and proof.checked(self.life.capture,self.hold_generation)==proof)
            seq=first
            for window in proof.windows:
                for topology in (window.before,window.after):
                    o=topology.observation
                    need(o.sequence==seq and process_set(o.tracked)==process_set(self.tracked)
                         and process_set(o.reaped)==process_set(self.reaped) and o.content==())
                    seq+=1
            need(self.life.backend.populated() is False)
            need(self.fence.admit_historical_content(proof,witness) is True)
            self.sequence=seq-1
            self.historical=proof
            self.state="reconciling"
            return True
        except Exception:
            return self._hold()

    def reconcile_step(self):
        """Two fresh topology samples with current witnesses; never rehash."""
        if self.state!="reconciling":
            return False
        try:
            need(type(self.historical) is HistoricalContentProof)
            self._deadline()
            self.reaped=self.life.backend.reap_known(self.tracked)
            need(process_set(self.reaped)==process_set(self.tracked)
                 and self.life.backend.populated() is False)
            obs=self._sample("reconcile")
            need(obs.content==() and obs.observed_ns>self.historical.completed_ns)
            witness=self.last_sample_witness
            receipt=self.fence.reconcile(obs,witness=witness)
            need(self.fence.state!="quarantined")
            if receipt is None:
                return True
            self._deadline()
            need(type(receipt) is EligibilityReceipt and receipt.historical==self.historical
                 and receipt.hold_witness==witness and receipt.final_content==self.historical.receipts)
            need(self.life.advisory_historical_reconciliation(receipt,self.historical,self.hold_generation,witness))
            self.state="reconciled-advisory"
            return True
        except Exception:
            return self._hold()

    def current_advisory(self):
        """Old eligibility is not current authority; never refresh its timestamp."""
        if self.state!="reconciled-advisory":
            return None
        try:
            self._deadline()
            self._current_hold(self.life.capture)
            receipt=self.fence.receipt
            need(type(receipt) is EligibilityReceipt and receipt==self.life.receipt
                 and receipt.historical==self.historical)
            return receipt
        except Exception:
            self._hold()
            return None
