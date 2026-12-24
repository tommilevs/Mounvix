"""Mandatory one-shot actual-lab binding of original and blocked observers.

No default reader, fake witness, command or mutation. LinuxGuest must bind
this exact object to the exact CaptureAdapter; mock-only backends may still
exercise their pure contract without a real launcher.
"""
from dataclasses import replace
from fence import Capture, Endpoint, HeldGeneration, HoldWitness, Process
from guest_capture import CaptureAdapter, BlockedSnapshot
from guest_blocked_readonly import (LinuxBlockedReader, BlockedReadSpec,
    SocketOriginWitness, MAX_AGE_NS, _current_evidence, _external)
from guest_launch import Preflight, Refused, need


class BlockedObserverBinding:
    def __init__(self,*,reader,policy,watchdog,volumes,hold_witness):
        need(type(reader) is LinuxBlockedReader and type(reader.spec) is BlockedReadSpec
             and reader.spec.checked()==reader.spec
             and all(callable(x) for x in (policy,watchdog,volumes,hold_witness)))
        self.reader=reader
        self.spec=reader.spec
        self.policy,self.watchdog,self.volumes,self.hold_witness=policy,watchdog,volumes,hold_witness
        self.baseline=self.spec.baseline
        b=self.baseline
        self.generation=HeldGeneration(b.hold_id,b.owner,tuple(v.volume for v in b.views),
                                      b.receipts,b.started_ns,b.completed_ns)
        self.state="idle"; self.last_now=-1; self.last_hold_observed=-1
        self.origin=None; self.original_origin=None; self.sample=None; self.accepted_sample=None; self.capture=None

    def now(self):
        need(type(self.reader) is LinuxBlockedReader and self.reader.spec is self.spec
             and self.spec.baseline is self.baseline)
        n=self.reader.clock()
        need(type(n) is int and n>=0 and n>=self.last_now and n<self.spec.wire_stop_ns)
        self.last_now=n
        return n

    def binds(self,plan,owner,proof):
        return (type(self.reader) is LinuxBlockedReader and self.reader.spec is self.spec
                and self.state!="quarantined" and self.spec.baseline is self.baseline
                and (self.spec.plan,self.spec.owner,self.spec.preflight)==(plan,owner,proof))

    def matches_adapter(self,adapter):
        return (type(adapter) is CaptureAdapter and adapter.read_blocked is self
                and (adapter.plan,adapter.owner,adapter.preflight)==(self.spec.plan,self.spec.owner,self.spec.preflight)
                and adapter.baseline is self.baseline and adapter.policy is self.policy and adapter.watchdog is self.watchdog)

    def hold(self):
        # Keep original evidence for audit; never release/reset/retry.
        self.state="quarantined"

    def refresh_preflight(self,proof):
        # Only observation timestamp may refresh before any endpoint exists.
        try:
            need(self.state=="idle" and self.origin is self.sample is self.capture is None
                 and type(proof) is Preflight
                 and proof.observed_ns>=self.spec.preflight.observed_ns
                 and replace(self.spec.preflight,observed_ns=proof.observed_ns)==proof)
            need(0<=self.now()-proof.observed_ns<=MAX_AGE_NS)
            spec=replace(self.spec,preflight=proof).checked()
            self.reader=LinuxBlockedReader(spec,clock=self.reader.clock)
            self.spec=spec
            self.now()
            return True
        except Exception:
            self.hold()
            raise Refused("observer preflight refresh uncertain") from None

    def _held(self,capture=None):
        w=self.hold_witness(self.generation)
        n=self.now()
        need(type(w) is HoldWitness and type(w.generation) is HeldGeneration and w.generation==self.generation
             and type(w.observed_ns) is type(w.valid_until_ns) is int
             and self.generation.baseline_completed_ns<=w.observed_ns<=n<=w.valid_until_ns
             and 0<=w.valid_until_ns-w.observed_ns<=MAX_AGE_NS
             and type(w.continuous_since_ns) is int and w.continuous_since_ns==self.generation.baseline_started_ns
             and w.observed_ns>=self.last_hold_observed
             and all(x is True for x in (w.exclusive_ro_retained,w.no_writers,w.keeper_current,w.watchdog_current)))
        if capture is not None:
            need(w.checked(capture,self.generation,n)==w)
        self.last_hold_observed=w.observed_ns
        return w

    def _evidence(self):
        policy=self.policy(); watchdog=self.watchdog(); volumes=self.volumes()
        return policy,watchdog,volumes

    def observe_origin(self,parent,child):
        try:
            need(self.state=="idle" and self.origin is self.sample is self.capture is None)
            self._held()
            pol,wd,vol=self._evidence()
            origin=self.reader.observe_socket_origin(parent,child,policy=pol,watchdog=wd,volumes=vol)
            self._held()
            need(type(origin) is SocketOriginWitness and (origin.plan,origin.owner,origin.hold_id)==
                 (self.spec.plan,self.spec.owner,self.baseline.hold_id)
                 and origin.lease.parent_fd==parent.fileno())
            _external(self.spec,pol,wd,vol,origin,self.now())
            self.origin=self.original_origin=origin; self.state="origin"
            return origin
        except Exception:
            self.hold()
            raise Refused("original socketpair witness unavailable") from None

    def confirm_prefork(self,endpoint):
        # Original creator receipt is immutable; only current external
        # evidence is refreshed, after listener creation and before fork.
        try:
            need(self.state=="origin" and type(self.origin) is SocketOriginWitness
                 and self.origin is self.original_origin and type(endpoint) is Endpoint and endpoint.checked()==endpoint
                 and endpoint.child_lease_inode==self.origin.lease.child_inode
                 and endpoint.net_ns==self.spec.owner.net_ns)
            pol,wd,vol=self._evidence()
            self._held()
            _external(self.spec,pol,wd,vol,self.origin,self.now())
            self.state="fork-ready"
            return True
        except Exception:
            self.hold()
            raise Refused("current prefork observer evidence unavailable") from None

    def __call__(self,leader,endpoint):
        try:
            need(self.state=="fork-ready" and type(self.origin) is SocketOriginWitness
                 and self.origin is self.original_origin and type(leader) is Process and leader.checked()==leader
                 and type(endpoint) is Endpoint and endpoint.checked()==endpoint)
            self._held()
            pol,wd,vol=self._evidence()
            sample=self.reader.collect(leader,endpoint,policy=pol,watchdog=wd,volumes=vol,origin=self.origin)
            self._held()
            n=self.now()
            need(type(sample) is BlockedSnapshot and sample.lease==self.origin.lease
                 and (sample.plan,sample.owner,sample.hold_id,sample.views,sample.executable)==
                 (self.spec.plan,self.spec.owner,self.baseline.hold_id,self.baseline.views,self.baseline.executable)
                 and sample.members==(leader,) and sample.listener.inode==endpoint.listener_inode
                 and self.origin.created_ns<=sample.started_ns<=sample.observed_ns<=n
                 and 0<=n-sample.observed_ns<=MAX_AGE_NS)
            _external(self.spec,pol,wd,vol,self.origin,n)
            self.sample=sample; self.state="snapshot"
            return sample
        except Exception:
            self.hold()
            raise Refused("blocked observer evidence unavailable") from None

    def accept_capture(self,adapter,sample,capture):
        # Called only by CaptureAdapter after its complete exact descriptor,
        # task, identity and FDOwners verification, never from a legacy bool.
        try:
            need(self.state=="snapshot" and sample is self.sample and self.origin is self.original_origin
                 and self.matches_adapter(adapter)
                 and adapter.state=="captured" and adapter.capture is capture and type(capture) is Capture
                 and capture.checked()==capture and self.generation.checked(capture)==self.generation
                 and capture.leader in sample.members and capture.endpoint.child_lease_inode==self.origin.lease.child_inode
                 and capture.endpoint.listener_inode==sample.listener.inode)
            self._held(capture)
            need(0<=self.now()-sample.observed_ns<=MAX_AGE_NS)
            self.capture=capture; self.accepted_sample=self.sample; self.state="accepted"
            return True
        except Exception:
            self.hold()
            raise Refused("blocked Capture acceptance unavailable") from None

    def authorize_go(self,capture,leader,endpoint):
        # Last read-only gate after executable hash, before the exact GO byte.
        # No GO on stale snapshot, changed origin/hold or arbitrary Capture.
        try:
            need(self.state=="accepted" and capture is self.capture and type(self.sample) is BlockedSnapshot
                 and self.sample is self.accepted_sample and type(self.origin) is SocketOriginWitness
                 and self.origin is self.original_origin and type(leader) is Process and type(endpoint) is Endpoint
                 and capture.leader==leader and capture.endpoint==endpoint)
            pol,wd,vol=self._evidence()
            self._held(capture)
            n=self.now()
            _external(self.spec,pol,wd,vol,self.origin,n)
            need(vol.views==self.sample.views and vol.executable==self.sample.executable
                 and 0<=n-self.sample.observed_ns<=MAX_AGE_NS)
            self.state="go-authorized"
            return True
        except Exception:
            self.hold()
            raise Refused("current blocked GO evidence unavailable") from None
