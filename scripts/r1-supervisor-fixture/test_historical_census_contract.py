"""Pure historical/quick candidate tests; no actual process/FD observations."""
from dataclasses import replace
import unittest

from fence import MAX_AGE_NS, Process
from guest_controller import WatchdogWindow
from guest_task_census import TaskFD, TaskRow, TaskInventory, MetadataCensus
from linux_observation import PidStamp, parse_status
from test_linux_observation import statusline
from test_census_fixture import synthetic_test_census
from keeper_protocol import KeeperProtocol
from test_keeper_protocol import candidates,window
from test_baseline_receipt import NOW
from historical_census_contract import (CensusScope, ContinuityCandidate, HistoricalTaskCensus,
    PolicyCandidate, QuickSnapshot, CensusReviewSession, inventory_digest, quick_projection, actor_projection)


def fixture():
    spec,final,host,keeper=candidates()
    scope=CensusScope(host,keeper,"prelaunch-read",None,"a"*64,"b"*64,
                       NOW-1,NOW+5_000_000_000,NOW+10_000_000_000,None,None)
    p=KeeperProtocol(host,keeper)
    base=synthetic_test_census(spec,NOW).before
    x=PidStamp(keeper.keeper.pid,keeper.keeper.start_ticks)
    ctx=replace(base.rows[0].context,status=parse_status(statusline(x.pid)),parent_pid=1,
                namespaces=(keeper.mount_ns,keeper.net_ns,keeper.pid_ns,keeper.user_ns))
    fs=tuple(TaskFD(pin.fd.number,("/synthetic-review/"+pin.role).encode(),pin.fd.meta,pin.flags,pin.fd.mount_id)
             for pin in keeper.pins)
    rows=tuple(sorted(base.rows+(TaskRow(x,x,fs,ctx),),key=lambda r:r.task.pid))
    full=TaskInventory(tuple(r.task.pid for r in rows),rows,True)
    start=NOW+10; end=start+800_000_000
    def continuity(seq,t):
        w=p.review(**window(host,keeper,final,seq,t-3))
        return ContinuityCandidate(scope,w,scope.historical_armed_ns,t,t+MAX_AGE_NS-3,"e"*64,
                                   True,True,True,True,True,True,True,True,None)
    h=HistoricalTaskCensus(scope,start,end,full,full,inventory_digest(full),continuity(1,start),continuity(2,end))
    policy=PolicyCandidate(scope,h.sha256,"c"*64,"d"*64,True,True,True,True)
    def quick(seq,t):
        return QuickSnapshot(scope,h.sha256,seq,t-5,t-1,t,quick_projection(full),
                             actor_projection(scope,full),tuple(v.view for v in final.volumes),
                             continuity(seq+2,t))
    return h,policy,quick


class Tests(unittest.TestCase):
    def test_long_historical_candidate_keeps_original_time_no_fresh_relabel_or_admission(self):
        h,p,q=fixture()
        self.assertGreater(h.completed_ns-h.started_ns,MAX_AGE_NS)
        with self.assertRaises(ValueError):
            MetadataCensus(h.scope.host.hold.spec.owner,None,h.started_ns,h.completed_ns,h.before,h.after).checked()
        s=CensusReviewSession(h,p)
        self.assertIsNone(s.sample(q(1,h.completed_ns+10)))
        r=s.sample(q(2,h.completed_ns+20))
        self.assertFalse(r.admissible)
        self.assertEqual((r.historical.started_ns,r.historical.completed_ns),(h.started_ns,h.completed_ns))
        self.assertEqual(r.historical.sha256,inventory_digest(h.before))
        with self.assertRaises(ValueError): s.admit_raw_or_go(r)
        self.assertEqual(s.state,"quarantined")

    def test_incomplete_changed_historical_or_policy_refused(self):
        for case in ("fd","digest","keeper","coverage","policy","phase"):
            with self.subTest(case=case):
                h,p,_=fixture()
                if case=="fd":
                    rows=h.after.rows[:-1]+(replace(h.after.rows[-1],fds=()),)
                    h=replace(h,after=replace(h.after,rows=rows))
                elif case=="digest": h=replace(h,sha256="f"*64)
                elif case=="keeper":
                    rows=tuple(r for r in h.before.rows if r.task.pid!=h.scope.keeper.keeper.pid)
                    inv=TaskInventory(tuple(r.task.pid for r in rows),rows,True)
                    h=replace(h,before=inv,after=inv,sha256=inventory_digest(inv))
                elif case=="coverage": h=replace(h,completion=replace(h.completion,coverage_since_ns=h.started_ns+1))
                elif case=="policy": p=replace(p,exact_keeper_inclusion=False)
                else: h=replace(h,scope=replace(h.scope,phase="blocked-before-go"))
                with self.assertRaises(ValueError): CensusReviewSession(h,p)

    def test_quick_omission_change_or_exclusion_loss_quarantines(self):
        for case in ("task","fd","ro","policy","coverage","slow","stale","scope","sequence"):
            with self.subTest(case=case):
                h,p,q=fixture(); s=CensusReviewSession(h,p); first=q(1,h.completed_ns+10)
                s.sample(first)
                b=q(2,h.completed_ns+20)
                if case=="task": b=replace(b,tasks=b.tasks[:-1])
                elif case=="fd": b=replace(b,actor_fds=b.actor_fds[:-1])
                elif case=="ro": b=replace(b,volumes=(replace(b.volumes[0],raw_block_ro=False),b.volumes[1]))
                elif case=="policy": b=replace(b,continuity=replace(b.continuity,no_fd_open_close_dup_transfer_or_change=False))
                elif case=="coverage": b=replace(b,continuity=replace(b.continuity,coverage_since_ns=h.started_ns))
                elif case=="slow": b=replace(b,started_ns=b.checked_ns-MAX_AGE_NS-1)
                elif case=="stale": b=replace(b,checked_ns=first.started_ns+MAX_AGE_NS+1)
                elif case=="scope": b=replace(b,scope=replace(b.scope,generation_id="f"*64))
                else: b=replace(b,sequence=1)
                with self.assertRaises(ValueError): s.sample(b)
                self.assertEqual(s.state,"quarantined")
                with self.assertRaises(ValueError): s.sample(first)

    def test_blocked_scope_never_extends_original_start_and_wire_deadlines(self):
        h,p,q=fixture(); scope=h.scope; spec=scope.host.hold.spec
        wire=WatchdogWindow(spec.nonce,spec.launcher_plan_sha,spec.dmi_uuid,spec.owner,NOW+9_000_000_000,NOW)
        b=replace(scope,phase="blocked-before-go",child=Process(777,123),go_started_ns=NOW,
                  historical_armed_ns=NOW,operation_stop_ns=wire.stop_ns,wire_watchdog=wire)
        self.assertEqual(b.checked(),b)
        with self.assertRaises(ValueError): replace(b,operation_stop_ns=wire.stop_ns+1).checked()
        with self.assertRaises(ValueError): replace(b,go_started_ns=NOW-2_000_000_000).checked()
        with self.assertRaises(ValueError): replace(b,wire_watchdog=replace(wire,observed_ns=NOW-MAX_AGE_NS-1)).checked()
