"""Bounded slow receipt phase; never a release or live-wire freshness proof."""
from dataclasses import dataclass
import hashlib
import json
import time

from fence import (ContentReceipt, Observation, Volume, VolumeView, process_set, require, number,
                   MAX_AGE_NS, MAX_DIGEST_NS, HeldGeneration, HoldWitness, HeldTopology,
                   DigestVolumeWindow, HistoricalContentProof)
from guest_observation_reader import GuestReadSpec, RuntimeProof, Budget
from supervisor import HEX64

RAW_SIZE = 1 << 30
CHUNK = 1 << 20
MAX_DURATION_NS = MAX_DIGEST_NS
MAX_FILE = 1 << 20
MARKER = ".mounvix-volume-id"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hex64(value):
    return type(value) is str and HEX64.fullmatch(value) is not None


@dataclass(frozen=True, slots=True)
class EntryPlan:
    path: str
    kind: str
    mode: int
    uid: int
    gid: int
    size: int
    sha256: str

    def checked(self):
        require(type(self.path) is str and self.path in
                ("", "lost+found", MARKER, "config.json", "users.json", "shares.json", "file.txt"))
        require(self.kind in ("file","dir") and type(self.kind) is str
                and number(self.mode,0,0o777) and number(self.uid,0,20001) and number(self.gid,0,20001))
        if self.kind=="dir":
            require(self.path in ("","lost+found") and self.size==0 and type(self.size) is int and self.sha256=="")
        else:
            require(self.path not in ("","lost+found") and number(self.size,1,MAX_FILE) and hex64(self.sha256))
        return self


@dataclass(frozen=True, slots=True)
class VolumePlan:
    volume: Volume
    size: int
    entries: tuple

    def checked(self):
        require(type(self.volume) is Volume and type(self.size) is int and self.size==RAW_SIZE
                and type(self.entries) is tuple)
        self.volume.checked()
        state=self.volume.raw_path=="/dev/mounvix-r1-state"
        require(state or self.volume.raw_path=="/dev/mounvix-r1-content")
        names={"", "lost+found", MARKER}|({"config.json","users.json","shares.json"} if state else {"file.txt"})
        require(len(self.entries)==len(names) and all(type(e) is EntryPlan and e.checked() for e in self.entries)
                and {e.path for e in self.entries}==names)
        for e in self.entries:
            if e.path=="lost+found":
                require((e.kind,e.mode,e.uid,e.gid)==("dir",0o700,0,0))
            else:
                require(e.uid==e.gid==20001)
                if e.path=="":
                    require((e.kind,e.mode)==("dir",0o700 if state else 0o500))
                elif e.path==MARKER:
                    value=self.volume.marker.encode("ascii")
                    require((e.kind,e.mode,e.size,e.sha256)==("file",0o400,len(value),digest(value)))
                else:
                    require((e.kind,e.mode)==("file",0o600 if state else 0o400))
                    if e.path=="file.txt":
                        value=b"dedicated disposable R1 readonly fixture\n"
                        require((e.size,e.sha256)==(len(value),digest(value)))
        return self


@dataclass(frozen=True, slots=True)
class ReceiptPlan:
    spec: GuestReadSpec
    volumes: tuple

    def checked(self):
        require(type(self.spec) is GuestReadSpec and type(self.volumes) is tuple and len(self.volumes)==2)
        self.spec.checked()
        require(all(r.size_bytes==RAW_SIZE for r in self.spec.capture.content))
        for v,p in zip(self.spec.capture.volumes,self.volumes):
            require(type(p) is VolumePlan and p.checked().volume==v)
        return self


@dataclass(frozen=True, slots=True)
class Entry:
    path: str
    kind: str
    mode: int
    uid: int
    gid: int
    size: int
    mtime_ns: int
    nlink: int
    sha256: str


def canonical_tree(plan, entries):
    """Hash exact root-only tree; directory size/mtime/link count retained."""
    plan.checked()
    require(type(entries) is tuple and len(entries)==len(plan.entries)
            and all(type(e) is Entry for e in entries))
    expected={e.path:e for e in plan.entries}
    require({e.path for e in entries}==set(expected))
    rows=[]
    for e in sorted(entries,key=lambda x:x.path):
        p=expected[e.path]
        require((e.kind,e.mode,e.uid,e.gid)==(p.kind,p.mode,p.uid,p.gid)
                and all(type(x) is int for x in (e.mode,e.uid,e.gid))
                and number(e.mtime_ns,0) and number(e.size,0,MAX_FILE))
        if e.kind=="file":
            require(type(e.nlink) is int and e.nlink==1 and e.size==p.size and e.sha256==p.sha256)
        else:
            # One root child directory, empty lost+found. Directory content
            # enumeration is required separately; these counts do not prove emptiness.
            require(type(e.nlink) is int and e.nlink==(3 if not e.path else 2) and e.sha256=="")
        rows.append([e.path,e.kind,e.mode,e.uid,e.gid,e.size,e.mtime_ns,e.nlink,e.sha256])
    encoded=json.dumps(rows,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")
    return digest(b"mounvix-r1-tree-v1\n"+encoded+b"\n")


class DigestBudget:
    """Slow monotonic bound, not a hard syscall watchdog."""
    def __init__(self,clock):
        require(callable(clock))
        self._clock=clock
        self._start=self._last=clock()
        require(number(self._start,0))
        self._deadline=self._start+MAX_DURATION_NS

    def limit_until(self,stop_ns):
        now=self.check()
        require(number(stop_ns,0) and now<stop_ns)
        self._deadline=min(self._deadline,stop_ns-1)

    def check(self):
        now=self._clock()
        require(number(now,0) and self._last<=now<=self._deadline)
        self._last=now
        return now


def hash_raw(reader,budget):
    result=hashlib.sha256()
    for offset in range(0,RAW_SIZE,CHUNK):
        budget.check()
        data=reader.pread(CHUNK,offset)
        budget.check()
        require(type(data) is bytes and len(data)==CHUNK)
        result.update(data)
    budget.check()
    extra=reader.pread(1,RAW_SIZE)
    require(type(extra) is bytes and extra==b"")
    budget.check()
    return result.hexdigest()


@dataclass(frozen=True, slots=True)
class ReceiptAdmission:
    """Supplied independent retained-fence evidence, not minted by this module.

    Witness is independent stable-generation evidence; this code cannot enforce
    continuous host authority between samples. Full independent admission required.
    """
    proof: RuntimeProof
    observation: Observation
    witness: HoldWitness

    def checked(self,spec,clock):
        require(type(self.proof) is RuntimeProof and type(self.observation) is Observation
                and type(self.witness) is HoldWitness and type(self.witness.generation) is HeldGeneration)
        self.witness.generation.checked(spec.capture)
        self.proof.checked(spec,Budget(clock))
        now=clock()
        HeldTopology(self.observation,self.witness,now).checked(spec.capture,self.witness.generation)
        o=self.observation
        require(type(now) is int and type(o.observed_ns) is int and 0<=now-o.observed_ns<=MAX_AGE_NS
                and number(o.sequence,1,8192) and o.owner==spec.capture.owner
                and o.complete is True and o.populated is False and o.nondelegated is True
                and o.migration_blocked is True and o.device_acl_exact is True
                and o.content==self.proof.content==()
                and o.members==o.fd_holders==o.listener_owners==o.lease_owners==()
                and o.leader_now is o.credentials is o.endpoint is o.lease_inode is None)
        require(process_set(o.tracked)==process_set(o.reaped)==process_set(self.proof.tracked)
                ==process_set(self.proof.reaped) and spec.capture.leader in o.reaped)
        require(type(o.volumes) is tuple and len(o.volumes)==2)
        for view, volume in zip(o.volumes,spec.capture.volumes):
            require(type(view) is VolumeView and view.checked().volume==volume)
        return self


def collect_receipts(plan,reader,fresh_admission,*,clock=time.monotonic_ns):
    """Return timestamped historical digest proof after every complete gate.

    Final/quiescent only. Baseline capture before a child exists needs a
    separate independent admission contract. No automatic retry or release.
    """
    require(type(plan) is ReceiptPlan and callable(fresh_admission))
    plan.checked()
    budget=DigestBudget(clock)
    last=None
    def fresh():
        nonlocal last
        budget.check()
        current=fresh_admission()
        require(type(current) is ReceiptAdmission)
        current.checked(plan.spec,clock)
        sampled=HeldTopology(current.observation,current.witness,budget.check())
        generation=current.witness.generation
        sampled.checked(plan.spec.capture,generation)
        if last is not None:
            require(generation==last.witness.generation
                    and sampled.observation.sequence==last.observation.sequence+1
                    and sampled.observation.observed_ns>last.observation.observed_ns
                    and sampled.observation.observed_ns>=last.checked_ns
                    and sampled.witness.observed_ns>last.witness.observed_ns
                    and process_set(sampled.observation.tracked)==process_set(last.observation.tracked))
        last=sampled
        return current,sampled
    windows=[]
    for volume in plan.volumes:
        before,before_topology=fresh()
        with reader.volume(volume,before,budget) as opened:
            opened.check()
            raw=hash_raw(opened,budget)
            tree=canonical_tree(volume,opened.tree(volume,budget))
            opened.check()
        _,after_topology=fresh()
        receipt=ContentReceipt(volume.volume.device,RAW_SIZE,raw,tree).checked()
        windows.append(DigestVolumeWindow(before_topology,after_topology,receipt))
    generation=windows[0].before.witness.generation
    result=HistoricalContentProof(plan.spec.capture,generation,budget._start,budget.check(),tuple(windows))
    # A mismatch is historical evidence, NEVER eligibility. The fence
    # requires exact baseline receipt equality before consuming this proof.
    return result.checked(plan.spec.capture,generation)
