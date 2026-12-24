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

from fence import Capture, Observation, Owner, SyntheticFence, process_set
from guest_launch import LaunchLifecycle, Plan, START_NS, RUN_NS, Refused, need
from supervisor import PACKET_MAX, serve_one
from guest_capture import CaptureAdapter, PostExecSample, validate_postexec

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
    """
    def __init__(self, *, life, plan, owner, collect_capture, collect, watchdog,
                 clock=time.monotonic_ns):
        need(type(life) is LaunchLifecycle and type(plan) is Plan
             and type(owner) is Owner and owner.checked().boot_id == plan.boot_id)
        need(type(collect_capture) is CaptureAdapter and all(callable(x) for x in (collect,watchdog,clock)))
        need(type(getattr(life.backend,"plan",None)) is Plan and life.backend.plan==plan
             and type(getattr(life.backend,"owner",None)) is Owner and life.backend.owner==owner
             and collect_capture.plan==plan and collect_capture.owner==owner
             and collect_capture.preflight==getattr(life.backend,"proof",None))
        self.life, self.plan, self.owner = life, plan, owner
        self.collect_capture, self.collect, self.watchdog = collect_capture, collect, watchdog
        self.clock = clock
        self.fence = self.lease = self.peer = None
        self.state = "idle"
        self.last = -1
        self.hard_deadline = None
        self.sequence = 0
        self.tracked = ()
        self.reaped = ()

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

    def _deadline(self):
        now = self._watchdog()
        need(now < min(self.hard_deadline, self.life.deadline))
        return now

    def _wire_clock(self):
        # A callback finishing late cannot produce a grant/renewal/ACK.
        now = self.now()
        need(now < min(self.hard_deadline, self.life.deadline))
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
            self._watchdog()  # before any child launch
            need(self.collect_capture.prepare() is True and self.collect_capture.stop_ns==self.hard_deadline)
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
            self.fence = SyntheticFence(fixture=True, capture=self.life.capture, clock=self._wire_clock)
            self.lease = self.fence.make_wire(key=key, observation=self._wire_observation)
            self.state = "serving"
            return True
        except Exception:
            return self._hold()

    def _sample(self, phase):
        self._deadline()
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

    def reconcile_step(self):
        """Two fresh exact final observations; no physical release."""
        if self.state != "reconciling":
            return False
        try:
            self._deadline()
            self.reaped = self.life.backend.reap_known(self.tracked)
            obs = self._sample("reconcile")
            receipt = self.fence.reconcile(obs)
            need(self.fence.state != "quarantined")
            if receipt is None:
                return True
            self._deadline()
            need(self.life.advisory_reconciliation(receipt))
            self.state = "reconciled-advisory"
            return True
        except Exception:
            return self._hold()
