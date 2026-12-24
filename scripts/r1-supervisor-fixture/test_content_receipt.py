from contextlib import contextmanager
from dataclasses import replace
import hashlib
import unittest

from content_receipt import (DigestBudget, Entry, EntryPlan, VolumePlan, ReceiptPlan,
                             ReceiptAdmission, collect_receipts, canonical_tree, RAW_SIZE,
                             hash_raw)
from test_guest_observation_reader import SPEC as ORIGINAL_SPEC, proof, adapted
from fence import HeldGeneration, HoldWitness, MAX_AGE_NS
from guest_content_readonly import verify_entry_meta
from linux_observation import StatMeta
import stat
SPEC=replace(ORIGINAL_SPEC,capture=replace(ORIGINAL_SPEC.capture,content=tuple(replace(x,size_bytes=RAW_SIZE) for x in ORIGINAL_SPEC.capture.content)))
from guest_observation_reader import SnapshotCollector
from test_guest_observation_reader import FakeReader

ZERO = b"\0" * (1 << 20)
def sha(data): return hashlib.sha256(data).hexdigest()
NOW=100_000_000_000
GEN=HeldGeneration("a"*64,SPEC.capture.owner,SPEC.capture.volumes,SPEC.capture.content,NOW-2000,NOW-1000)
class Clock:
    def __init__(self): self.now=NOW
    def __call__(self): return self.now

def plans():
    out=[]
    for idx, v in enumerate(SPEC.capture.volumes):
        root=EntryPlan("", "dir", 0o700 if idx==0 else 0o500,20001,20001,0,"")
        marker=v.marker.encode()
        files=[EntryPlan(".mounvix-volume-id","file",0o400,20001,20001,len(marker),sha(marker))]
        for name in (("config.json","users.json","shares.json") if idx==0 else ("file.txt",)):
            value=b"x" if idx==0 else b"dedicated disposable R1 readonly fixture\n"
            files.append(EntryPlan(name,"file",0o600 if idx==0 else 0o400,20001,20001,len(value),sha(value)))
        out.append(VolumePlan(v,RAW_SIZE,tuple([root,EntryPlan("lost+found","dir",0o700,0,0,0,"")]+files)))
    return ReceiptPlan(SPEC,tuple(out))

def entries(plan):
    return tuple(Entry(e.path,e.kind,e.mode,e.uid,e.gid,e.size if e.kind=="file" else 4096,
                       1234,1 if e.kind=="file" else 2 if e.path else 3,e.sha256) for e in plan.entries)

class Raw:
    def __init__(self, fail=None): self.fail=fail; self.calls=0
    def pread(self,n,at):
        self.calls+=1
        if at==RAW_SIZE: return b"" if self.fail!="extra" else b"x"
        if self.fail=="short": return b""
        if self.fail=="error": raise OSError("test")
        return ZERO[:n]
    def tree(self,plan,budget): return entries(plan)
    def check(self): pass

class Reader:
    def __init__(self,raw): self.raw=raw; self.calls=0
    @contextmanager
    def volume(self,plan,admission,budget):
        self.calls+=1
        yield self.raw

class Tests(unittest.TestCase):
    def test_no_special_inode_or_hardlink(self):
        p=plans().volumes[0].entries[2]
        good=StatMeta((252,1),2,stat.S_IFREG|0o400,20001,20001,1,(0,0))
        verify_entry_meta(p,good,(252,1),2)
        for bad in (replace(good,mode=stat.S_IFLNK|0o400),replace(good,nlink=2),replace(good,dev=(252,2)),replace(good,inode=3)):
            with self.assertRaises(ValueError): verify_entry_meta(p,bad,(252,1),2)

    def test_exact_tree_and_order(self):
        p=plans().checked().volumes[0]
        es=entries(p)
        actual=canonical_tree(p,es)
        self.assertEqual(actual,canonical_tree(p,tuple(reversed(es))))
        for bad in (es[:-1],es+(es[-1],),tuple([replace(es[0],mode=0o777)]+list(es[1:])),
                    tuple(list(es[:-1])+[replace(es[-1],nlink=2)]),
                    tuple(list(es[:-1])+[replace(es[-1],sha256="0"*64)])):
            with self.assertRaises(ValueError): canonical_tree(p,bad)
        self.assertNotEqual(actual,canonical_tree(p,tuple([replace(es[0],mtime_ns=1235)]+list(es[1:]))))

    def test_short_extra_error_or_deadline(self):
        for fault in ("short","extra","error"):
            with self.assertRaises((ValueError,OSError)): hash_raw(Raw(fault),DigestBudget(Clock()))
        c=Clock(); b=DigestBudget(c); c.now+=181_000_000_000
        with self.assertRaises(ValueError): hash_raw(Raw(),b)

    def test_admission_bad_no_open(self):
        p=plans(); c=Clock(); reader=Reader(Raw())
        with self.assertRaises(ValueError): collect_receipts(p,reader,lambda:None,clock=c)
        self.assertEqual(reader.calls,0)

    def test_completed_and_changed_hold(self):
        p=plans(); c=Clock(); b=replace(adapted(final=True),content=()); seq=0
        def admitted():
            nonlocal seq
            seq+=1; c.now+=1
            q=proof(b,c.now)
            obs=SnapshotCollector(spec=SPEC,reader=FakeReader(b),clock=c).collect(seq,q)
            return ReceiptAdmission(q,obs,HoldWitness(GEN,c.now,c.now+MAX_AGE_NS,GEN.baseline_started_ns,True,True,True,True))
        # Pure final sample; fake raw reads are memory-only.
        reader=Reader(Raw())
        result=collect_receipts(p,reader,admitted,clock=c)
        self.assertEqual(len(result.receipts),2)
        self.assertEqual(len(result.windows),2)
        self.assertEqual(result.started_ns,NOW)
        self.assertEqual(result.capture,SPEC.capture)
        self.assertEqual(result.generation,GEN)
        self.assertEqual(tuple(s.observation.sequence for w in result.windows for s in (w.before,w.after)),(1,2,3,4))
        result=result.receipts
        self.assertEqual(reader.calls,2)
        self.assertEqual(result[0].size_bytes,RAW_SIZE)
        self.assertEqual(result[0].raw_sha256,result[1].raw_sha256)
        self.assertNotEqual(result[0].tree_sha256,result[1].tree_sha256)
        seq=0
        def changed():
            a=admitted()
            return replace(a,witness=replace(a.witness,generation=replace(GEN,hold_id="b"*64))) if seq>1 else a
        with self.assertRaises(ValueError): collect_receipts(p,Reader(Raw()),changed,clock=c)
