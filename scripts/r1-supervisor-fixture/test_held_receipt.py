from dataclasses import replace
import unittest

from fence import (HeldGeneration, HoldWitness, HeldTopology, DigestVolumeWindow,
                   HistoricalContentProof, SyntheticFence, MAX_AGE_NS)
from test_fence import CAPTURE, VIEWS, LEADER
from fence import Observation

class Clock:
    def __init__(self): self.now=2_000_000_000
    def __call__(self): return self.now

GEN=HeldGeneration("a"*64,CAPTURE.owner,CAPTURE.volumes,CAPTURE.content,1,1000)

def obs(seq,when,**changes):
    base=Observation(seq,when,CAPTURE.owner,VIEWS,True,False,True,True,True,
                     (LEADER,),(),(LEADER,),None,None,None,(),(),(),None,())
    return replace(base,**changes)

def witness(when,**changes):
    return replace(HoldWitness(GEN,when,when+MAX_AGE_NS,GEN.baseline_started_ns,True,True,True,True),**changes)

def historical(start=2_000_000_000):
    # Historical digest ends 2s later (far beyond 250ms). No real hash read.
    times=(start,start+1_000_000_000,start+1_000_000_001,start+2_000_000_000)
    topo=tuple(HeldTopology(obs(i+1,t),witness(t),t) for i,t in enumerate(times))
    return HistoricalContentProof(CAPTURE,GEN,start,times[-1],(
        DigestVolumeWindow(topo[0],topo[1],CAPTURE.content[0]),
        DigestVolumeWindow(topo[2],topo[3],CAPTURE.content[1])))

class HistoricalTests(unittest.TestCase):
    def ready(self):
        c=Clock(); proof=historical(c.now); c.now=proof.completed_ns+1
        f=SyntheticFence(fixture=True,capture=CAPTURE,clock=c,hold_generation=GEN)
        f.begin_reconcile()
        self.assertTrue(f.admit_historical_content(proof,witness(c.now)))
        return c,f,proof

    def test_digest_historical_fresh_topology_only_and_expiry(self):
        c,f,p=self.ready()
        c.now+=1
        self.assertIsNone(f.reconcile(obs(5,c.now),witness=witness(c.now)))
        c.now+=1
        result=f.reconcile(obs(6,c.now),witness=witness(c.now))
        self.assertIsNotNone(result)
        self.assertEqual(result.historical,p)
        self.assertEqual(result.final_content,CAPTURE.content)
        self.assertEqual(result.historical.completed_ns,p.completed_ns)
        self.assertGreater(result.observed_ns,p.completed_ns)
        self.assertTrue(f.fence_held)
        c.now+=MAX_AGE_NS+1
        self.assertIsNone(f.receipt)
        self.assertEqual(f.state,"quarantined")
        self.assertTrue(f.fence_held)

    def test_legacy_relabel_or_missing_current_hold_fail_closed(self):
        for changes in ({"content":CAPTURE.content},{"members":(LEADER,),"populated":True,"reaped":()}):
            c,f,p=self.ready(); c.now+=1
            self.assertIsNone(f.reconcile(obs(5,c.now,**changes),witness=witness(c.now)))
            self.assertEqual(f.state,"quarantined")
        c,f,p=self.ready(); c.now+=1
        self.assertIsNone(f.reconcile(obs(5,c.now)))
        self.assertEqual(f.state,"quarantined")

    def test_digest_contradiction_or_changed_generation_refused(self):
        p=historical()
        first=p.windows[0]
        cases=(replace(p,windows=(replace(first,receipt=replace(first.receipt,raw_sha256="e"*64)),p.windows[1])),
               replace(p,windows=(replace(first,before=replace(first.before,observation=replace(first.before.observation,sequence=2))),p.windows[1])),
               replace(p,generation=replace(GEN,hold_id="b"*64)),
               replace(p,windows=(replace(first,before=replace(first.before,witness=replace(first.before.witness,no_writers=False))),p.windows[1])))
        for bad in cases:
            c=Clock(); c.now=p.completed_ns+1
            f=SyntheticFence(fixture=True,capture=CAPTURE,clock=c,hold_generation=GEN); f.begin_reconcile()
            self.assertFalse(f.admit_historical_content(bad,witness(c.now)))
            self.assertEqual(f.state,"quarantined")
            self.assertTrue(f.fence_held)

    def test_new_hold_or_stale_witness_after_digest(self):
        for case in ("changed","expired","replay","keeper","watchdog"):
            c,f,p=self.ready(); c.now+=1
            w=witness(c.now)
            if case=="changed": w=replace(w,generation=replace(GEN,hold_id="b"*64))
            if case=="expired": w=witness(c.now-MAX_AGE_NS-1)
            if case=="replay": w=witness(c.now-1)
            if case=="keeper": w=replace(w,keeper_current=False)
            if case=="watchdog": w=replace(w,watchdog_current=False)
            self.assertIsNone(f.reconcile(obs(5,c.now),witness=w))
            self.assertEqual(f.state,"quarantined")
            self.assertTrue(f.fence_held)

    def test_expired_first_topology_needs_two_new_and_duplicate_digest_quarantines(self):
        c,f,p=self.ready(); c.now+=1
        self.assertIsNone(f.reconcile(obs(5,c.now),witness=witness(c.now)))
        c.now+=MAX_AGE_NS+1
        self.assertIsNone(f.reconcile(obs(6,c.now),witness=witness(c.now)))
        c.now+=1
        self.assertIsNotNone(f.reconcile(obs(7,c.now),witness=witness(c.now)))
        self.assertTrue(f.fence_held)
        c,f,p=self.ready(); c.now+=1
        self.assertFalse(f.admit_historical_content(p,witness(c.now)))
        self.assertEqual(f.state,"quarantined")
        self.assertTrue(f.fence_held)

    def test_expiry_during_historical_admission_before_state_mutation(self):
        p=historical()
        initial=p.completed_ns+1
        calls=[0]
        def clock():
            calls[0]+=1
            return initial if calls[0]==1 else initial+MAX_AGE_NS+1
        f=SyntheticFence(fixture=True,capture=CAPTURE,clock=clock,hold_generation=GEN)
        f.begin_reconcile()
        self.assertFalse(f.admit_historical_content(p,witness(initial)))
        self.assertEqual(f.state,"quarantined")
        self.assertTrue(f.fence_held)

    def test_digest_absent_means_hold_no_eligibility(self):
        c=Clock(); f=SyntheticFence(fixture=True,capture=CAPTURE,clock=c,hold_generation=GEN)
        f.begin_reconcile()
        for seq in (1,2):
            c.now+=1
            self.assertIsNone(f.reconcile(obs(seq,c.now),witness=witness(c.now)))
        self.assertEqual(f.state,"reconciling")
        self.assertTrue(f.fence_held)
