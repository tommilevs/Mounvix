"""Pure fake format review tests: no tool or device operation."""
from dataclasses import replace
import unittest

from format_contract import FormatContract, FormatEvidence
from provision import Action, Role, Refused
from test_one_shot_gate import Fixture
from one_shot_gate import StepReceipt


class FormatTests(unittest.TestCase):
    def setup_format(self):
        f=Fixture(); g=f.begin(); c=FormatContract(g)
        idx=next(i for i,s in enumerate(f.plan.steps) if s.action is Action.INITIAL_EXT4)
        for i in range(idx): f.do(g,i)
        p=g.permit(f.snapshot(idx))
        return f,g,c,p

    def evidence(self,f,p):
        s=f.snapshot(p.index)
        w=s.devices[0 if p.step.volume.role is Role.STATE else 1]
        return FormatEvidence(s,p.intent_digest,s.observed_ns,w.raw,w.pin,"f"*64,540,(0,87),
                              True,True,True,True,True,True,True)

    def test_exact_two_vectors_nonexecuting_with_original_receipts(self):
        f,g,c,p=self.setup_format()
        e=self.evidence(f,p)
        r=c.review(p,e)
        self.assertFalse(r.executable)
        self.assertEqual(r.argv,("/usr/sbin/mkfs.ext4","-U",f.plan.state.uuid,"-m","0","-E",
                                "nodiscard,lazy_itable_init=0,lazy_journal_init=0",f.plan.state.raw))
        self.assertEqual(r.original_blank,tuple(w.zero for w in e.snapshot.devices))
        after=f.snapshot(p.index+1)
        g.complete(p,StepReceipt(p.plan_digest,p.index,p.step_digest,p.intent_digest,after))
        idx=next(i for i,s in enumerate(f.plan.steps) if s.action is Action.INITIAL_EXT4 and s.volume.role is Role.CONTENT)
        for i in range(g.index,idx): f.do(g,i)
        p2=g.permit(f.snapshot(idx)); e2=self.evidence(f,p2); r2=c.review(p2,e2)
        self.assertEqual(r2.original_blank,r.original_blank)
        self.assertIsNone(e2.snapshot.devices[0].zero)
        self.assertEqual(r2.argv[-1],f.plan.content.raw)
        self.assertEqual(r2.argv[2],f.plan.content.uuid)
        self.assertFalse(hasattr(c,"execute"))

    def test_refuse_changed_evidence(self):
        for changed in ("pin","raw","watchdog","tool","intent","stale","second-pin","hold","copy"):
            with self.subTest(changed=changed):
                f,g,c,p=self.setup_format(); e=self.evidence(f,p)
                if changed=="pin": e=replace(e,pin="a"*64)
                elif changed=="raw": e=replace(e,raw=replace(e.raw,inode=999))
                elif changed=="watchdog": e=replace(e,hard_watchdog_armed=False)
                elif changed=="tool": e=replace(e,tool_dependencies_immutable=False)
                elif changed=="intent": e=replace(e,intent_digest="a"*64)
                elif changed=="stale": e=replace(e,snapshot=g.last_snapshot,observed_ns=g.last_observed)
                elif changed=="second-pin":
                    e=replace(e,snapshot=replace(e.snapshot,devices=(e.snapshot.devices[0],replace(e.snapshot.devices[1],pin_held=False))))
                elif changed=="hold":
                    e=replace(e,snapshot=replace(e.snapshot,host=replace(e.snapshot.host,hold_id="f"*64)))
                else: p=replace(p)
                with self.assertRaises(Refused): c.review(p,e)
                self.assertEqual(g.state,"quarantined")
                self.assertTrue(f.journal.closed)

    def test_duplicate_and_nonformat_permit_refuse(self):
        f,g,c,p=self.setup_format(); c.review(p,self.evidence(f,p))
        with self.assertRaises(Refused): c.review(p,self.evidence(f,p))
        self.assertEqual(g.state,"quarantined")
        f=Fixture(); g=f.begin(); c=FormatContract(g); p=g.permit(f.snapshot(0))
        with self.assertRaises(Refused): c.review(p,None)
        self.assertEqual(g.state,"quarantined")

    def test_second_format_cannot_bypass_first_review(self):
        f,g,c,p=self.setup_format()
        after=f.snapshot(p.index+1)
        g.complete(p,StepReceipt(p.plan_digest,p.index,p.step_digest,p.intent_digest,after))
        idx=next(i for i,s in enumerate(f.plan.steps) if s.action is Action.INITIAL_EXT4 and s.volume.role is Role.CONTENT)
        for i in range(g.index,idx): f.do(g,i)
        p=g.permit(f.snapshot(idx))
        with self.assertRaises(Refused): c.review(p,self.evidence(f,p))
        self.assertEqual(g.state,"quarantined")

    def test_second_format_cannot_change_tool_identity(self):
        f,g,c,p=self.setup_format(); c.review(p,self.evidence(f,p))
        after=f.snapshot(p.index+1)
        g.complete(p,StepReceipt(p.plan_digest,p.index,p.step_digest,p.intent_digest,after))
        idx=next(i for i,s in enumerate(f.plan.steps) if s.action is Action.INITIAL_EXT4 and s.volume.role is Role.CONTENT)
        for i in range(g.index,idx): f.do(g,i)
        p=g.permit(f.snapshot(idx))
        with self.assertRaises(Refused):
            c.review(p,replace(self.evidence(f,p),tool_inode=555))
        self.assertEqual(g.state,"quarantined")
