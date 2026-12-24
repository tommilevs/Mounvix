"""Actual local AF_UNIX wire, mocked guest backend and independent evidence only."""
from dataclasses import replace
import socket
import os
import array
import unittest

from fence import (Observation, Process, HoldWitness, HeldTopology, DigestVolumeWindow,
                   HistoricalContentProof, MAX_AGE_NS)
from guest_capture import CaptureAdapter, CapturePolicy, HeldBaseline, PostExecSample
from test_guest_capture import HOLD, blocked_for, postexec_for
from guest_controller import GuestController, WatchdogWindow, HistoricalWatchdogWindow
from guest_launch import LaunchLifecycle
from supervisor import binding_digest, envelope, TTL_MS
from test_guest_launch import CAPTURE as BASE_CAPTURE, CONTENT, ENDPOINT, EXEC_PROOF, KEY, OWNER, PLAN, PROOF, VIEWS
# Fake typed guest capture always enforces the real UID20001 contract.
# Actual local transport test separately substitutes only expected SCM
# sender UID/GID after checking the controller derived the guest tuple.
LEADER = Process(os.getpid(),200)
CREDS = BASE_CAPTURE.credentials
CAPTURE = replace(BASE_CAPTURE,leader=LEADER)

BIND = binding_digest(CAPTURE.volumes[0].wire(), [v.wire() for v in CAPTURE.volumes[1:]])


def message(kind, seq, ack=False):
    return envelope(KEY, dict(version=1, kind=kind+"_ack" if ack else kind,
                              sequence=seq, challenge=f"{seq:032x}", binding=BIND,
                              ok=ack, ttl_ms=TTL_MS if ack and kind!="drain" else 0,
                              uncertain=False))


class Backend:
    def __init__(self, parent):
        self.parent = parent
        self.plan, self.owner, self.proof = PLAN, OWNER, PROOF
        self.events = []
        self.dead = False
        self.exec_ok = True
    def launch_blocked(self):
        self.events.append("blocked"); return LEADER.pid, ENDPOINT
    def attach_and_wait_drop(self):
        self.events.append("drop"); return LEADER
    def exec_after_capture(self,capture):
        self.events.append("exec"); return self.parent,KEY
    def close_owned(self):
        self.events.append("close-owned")
    def verify_child_exec(self):
        return self.exec_ok
    def term_leader(self,obs):
        assert self.controller.fence.state == "draining"
        self.events.append("term")
    def reap_known(self,tracked):
        assert tracked == (LEADER,)
        return tracked if self.dead else ()
    def revoke_lease(self):
        self.events.append("revoke"); self.parent.close()
    def populated(self):
        return not self.dead


@unittest.skipIf(os.geteuid()==0 or os.getegid()==0, "nonprivileged seqpacket fixture only")
class Tests(unittest.TestCase):
    def setUp(self):
        self.now=1_000_000_000
        self.stop=self.now+50_000_000_000
        self.peer,self.child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        self.peer.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
        self.child.settimeout(.1)
        self.addCleanup(self.peer.close); self.addCleanup(self.child.close)
        self.backend=Backend(self.peer)
        self.life=LaunchLifecycle(self.backend,clock=lambda:self.now)
        self.wrong_watchdog=False
        self.bad_obs=False
        self.hold_case=None; self.wrong_historical=False; self.legacy_content=False
        self.history_bad=False; self.history_expire=False
        self.history_calls=[]; self.history_proof=None
        self.phase_started=None; self.phase_admission=None
        self.history_budget=120_000_000_000
        self.requests=[]
        baseline=HeldBaseline(PLAN,OWNER,HOLD,EXEC_PROOF,VIEWS,CONTENT,100,200)
        self.adapter=CaptureAdapter(plan=PLAN,owner=OWNER,preflight=PROOF,baseline=baseline,
            policy=lambda:CapturePolicy(PLAN,OWNER,HOLD,self.now,*([True]*11)),
            watchdog=self.watchdog,read_blocked=lambda *_: blocked_for(LEADER,self.now),clock=lambda:self.now)
        self.controller=GuestController(life=self.life,plan=PLAN,owner=OWNER,
            collect_capture=self.adapter, collect=self.collect,
            watchdog=self.watchdog,hold_witness=self.hold_witness,collect_historical=self.collect_historical,
            historical_watchdog=self.historical_watchdog,clock=lambda:self.now)
        self.backend.controller=self.controller
    def watchdog(self):
        return WatchdogWindow(PLAN.nonce,PLAN.digest,PLAN.dmi_uuid,OWNER,
                              self.stop+int(self.wrong_watchdog),self.now)
    def hold_witness(self,generation):
        # Explicit fake independent witness; no real keeper/watchdog or guest.
        self.now+=1
        if self.hold_case=="missing": return None
        w=HoldWitness(generation,self.now,self.now+MAX_AGE_NS,generation.baseline_started_ns,True,True,True,True)
        if self.hold_case=="changed": w=replace(w,generation=replace(generation,hold_id="f"*64))
        if self.hold_case=="expired": w=replace(w,observed_ns=self.now-MAX_AGE_NS-1,valid_until_ns=self.now-1)
        if self.hold_case=="writer": w=replace(w,no_writers=False)
        return w
    def historical_watchdog(self,generation,capture,topology):
        self.now+=1
        if topology is not None and self.phase_started is None:
            self.phase_started=self.now; self.phase_admission=topology
        return HistoricalWatchdogWindow(generation,PLAN.nonce,PLAN.digest,PLAN.dmi_uuid,OWNER,self.stop,
            self.stop+self.history_budget+int(self.wrong_historical),self.history_budget,self.now,
            self.phase_started,None if topology is None else topology.observation.sequence,
            None if topology is None else topology.observation.observed_ns,True,topology is not None)
    def collect_historical(self,capture,generation,first,tracked,reaped):
        self.history_calls.append(first)
        # 40s historical digest duration deliberately exceeds wire/drain
        # deadline, still within separately predeclared historical budget.
        start=self.now+1
        times=(start,start+20_000_000_000,start+20_000_000_001,start+40_000_000_000)
        top=[]
        for i,t in enumerate(times):
            o=Observation(first+i,t,OWNER,VIEWS,True,False,True,True,True,tracked,(),reaped,None,None,None,(),(),(),None,())
            w=HoldWitness(generation,t,t+MAX_AGE_NS,generation.baseline_started_ns,True,True,True,True)
            top.append(HeldTopology(o,w,t))
        receipts=CONTENT if not self.history_bad else (replace(CONTENT[0],raw_sha256="e"*64),CONTENT[1])
        self.history_proof=HistoricalContentProof(capture,generation,start,times[-1],(
            DigestVolumeWindow(top[0],top[1],receipts[0]),DigestVolumeWindow(top[2],top[3],receipts[1])))
        self.now=times[-1]+1
        if self.history_expire: self.now=self.phase_started+self.history_budget+1
        return self.history_proof
    def collect(self,seq,phase,tracked,reaped):
        self.requests.append((seq,phase))
        self.now+=1
        final=phase=="reconcile"
        live=phase=="live"
        obs=Observation(seq,self.now,OWNER,VIEWS,True,not final,True,True,True,
            tracked,() if final else tracked,reaped, None if final else LEADER,
            None if final else CREDS,ENDPOINT if live else None,
            () if final else tracked, tracked if live else (),
            () if final else tracked,None if final else ENDPOINT.child_lease_inode,
            CONTENT if final and self.legacy_content else ())
        if self.bad_obs:
            obs=replace(obs,tracked=tracked+(Process(21,201),))
        return PostExecSample(obs,None) if final else postexec_for(LEADER,obs,self.now,phase)
    def start(self):
        ok=self.controller.start()
        if ok:
            self.assertEqual(self.controller.expected_peer,(LEADER.pid,CREDS.uid,CREDS.gid))
            actual=(LEADER.pid,os.geteuid(),os.getegid())
            self.controller.expected_peer=actual
            self.controller.wire_peer.expected=actual
        return ok
    def exchange(self,kind,seq):
        self.child.send(message(kind,seq))
        self.assertTrue(self.controller.step())
        self.assertEqual(self.child.recv(4096),message(kind,seq,True))
    def start_active(self):
        self.assertTrue(self.start())
        self.exchange("acquire",1)
    def assert_hold(self):
        self.assertEqual(self.controller.state,"quarantined")
        self.assertTrue(self.controller.fence_held)
        self.assertIsNone(self.life.receipt)
    def test_exact_backend_plan_owner_required(self):
        for plan,owner in ((replace(PLAN,binary_sha="e"*64),OWNER),
                           (replace(PLAN,nonce="f"*32),OWNER),
                           (PLAN,replace(OWNER,supervisor=Process(11,101)))):
            self.backend.plan=plan; self.backend.owner=owner
            with self.assertRaises(ValueError):
                GuestController(life=self.life,plan=PLAN,owner=OWNER,
                    collect_capture=self.adapter,collect=self.collect,
                    watchdog=lambda: self.fail("watchdog before plan bind"),hold_witness=self.hold_witness,
                    collect_historical=self.collect_historical,historical_watchdog=self.historical_watchdog,clock=lambda:self.now)
            self.assertEqual(self.backend.events,[])

    def test_zero_record_cannot_hide_queued_post_ack_packet(self):
        self.start_active()
        self.assertTrue(self.controller.begin_graceful_stop())
        self.exchange("drain",2)
        self.child.send(b""); self.child.send(b"queued-malformed"); self.child.close()
        self.backend.dead=True
        self.assertFalse(self.controller.step())
        self.assert_hold()

    def test_wrong_kernel_record_credentials_never_grants(self):
        self.assertTrue(self.start())
        self.controller.wire_peer.expected=(LEADER.pid+1,os.geteuid(),os.getegid())
        self.child.send(message("acquire",1))
        self.assertFalse(self.controller.step())
        self.assert_hold()
        self.assertEqual(self.requests,[])

    def test_ancillary_rights_never_grants(self):
        self.assertTrue(self.start())
        r,w=os.pipe()
        try:
            self.child.sendmsg([message("acquire",1)],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[r]))])
            self.assertFalse(self.controller.step())
            self.assert_hold()
            self.assertEqual(self.requests,[])
        finally:
            os.close(r); os.close(w)

    def ready_reconcile(self):
        self.start_active()
        self.assertTrue(self.controller.begin_graceful_stop())
        self.exchange("drain",2)
        self.backend.dead=True; self.child.close()
        self.assertTrue(self.controller.step())
        self.assertEqual(self.controller.state,"reconciling")

    def test_baseline_replacement_no_launch(self):
        # Even an equal replacement is not the original retained baseline object.
        self.adapter.baseline=replace(self.adapter.baseline)
        self.assertFalse(self.controller.start())
        self.assertEqual(self.backend.events,[])
        self.assert_hold()

    def test_missing_predeclared_historical_watchdog_no_launch(self):
        self.controller.historical_watchdog=lambda *_:None
        self.assertFalse(self.controller.start())
        self.assertEqual(self.backend.events,[])
        self.assert_hold()

    def test_missing_held_witness_no_launch(self):
        self.hold_case="missing"
        self.assertFalse(self.controller.start())
        self.assertEqual(self.backend.events,[])
        self.assert_hold()

    def test_changed_held_generation_before_acquire_holds(self):
        self.assertTrue(self.start())
        self.hold_case="changed"
        self.child.send(message("acquire",1))
        self.assertFalse(self.controller.step())
        self.assert_hold()

    def test_quiescent_topology_before_historical_watchdog_or_digest(self):
        self.ready_reconcile()
        self.bad_obs=True
        self.assertFalse(self.controller.historical_step())
        self.assertIsNone(self.phase_started)
        self.assertEqual(self.history_calls,[])
        self.assert_hold()

    def test_historical_missing_or_legacy_relabel_never_eligible(self):
        self.ready_reconcile()
        self.assertFalse(self.controller.reconcile_step())
        self.assert_hold()

    def test_legacy_content_after_historical_refused(self):
        self.ready_reconcile()
        self.assertTrue(self.controller.historical_step())
        self.legacy_content=True
        self.assertFalse(self.controller.reconcile_step())
        self.assert_hold()

    def test_bad_historical_digest_refused(self):
        self.ready_reconcile()
        self.history_bad=True
        self.assertFalse(self.controller.historical_step())
        self.assert_hold()

    def test_historical_watchdog_deadline_or_declaration_drift_holds(self):
        self.ready_reconcile()
        self.wrong_historical=True
        self.assertFalse(self.controller.historical_step())
        self.assertEqual(self.history_calls,[])
        self.assert_hold()

    def test_historical_phase_expiry_never_refreshes_wire(self):
        self.ready_reconcile()
        wire_deadline=self.life.deadline
        self.history_expire=True
        self.assertFalse(self.controller.historical_step())
        self.assertEqual(self.life.deadline,wire_deadline)
        self.assertEqual(self.controller.hard_deadline,self.stop)
        self.assert_hold()

    def test_expired_current_hold_between_final_topology_samples(self):
        self.ready_reconcile()
        self.assertTrue(self.controller.historical_step())
        self.assertTrue(self.controller.reconcile_step())
        self.hold_case="expired"
        self.assertFalse(self.controller.reconcile_step())
        self.assert_hold()

    def test_watchdog_missing_no_launch(self):
        self.controller.watchdog=lambda: None
        self.assertFalse(self.controller.start())
        self.assertEqual(self.backend.events,[])
        self.assert_hold()
    def test_explicit_stop_before_term_actual_wire_and_final_advice(self):
        c=self.controller
        self.start_active()
        self.assertTrue(c.begin_graceful_stop())
        self.assertEqual(self.backend.events,["blocked","drop","exec","term"])
        self.assertEqual(c.state,"draining")
        self.exchange("drain",2)
        self.assertEqual(c.state,"terminal")
        self.assertTrue(c.step())  # no EOF/reap: no promotion
        self.assertEqual(c.state,"terminal")
        self.backend.dead=True; self.child.close()
        self.assertTrue(c.step())
        self.assertEqual(c.state,"reconciling")
        wire_deadline=self.life.deadline
        self.assertTrue(c.historical_step())
        self.assertGreater(self.now,wire_deadline)
        self.assertEqual(self.life.deadline,wire_deadline)
        self.assertEqual(c.hard_deadline,self.stop)
        self.assertFalse(c.step())
        self.assertEqual(self.history_calls,[5])
        self.assertTrue(c.reconcile_step())
        self.assertEqual(c.state,"reconciling")
        self.assertTrue(c.reconcile_step())
        self.assertEqual(c.state,"reconciled-advisory")
        self.assertTrue(c.fence_held)
        self.assertEqual(self.requests,[(1,"live"),(2,"live"),(3,"drain"),(4,"reconcile"),(9,"reconcile"),(10,"reconcile")])
        receipt=c.current_advisory()
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt.historical,self.history_proof)
        self.assertEqual(receipt.historical.completed_ns,self.history_proof.completed_ns)
        self.assertGreater(receipt.observed_ns,self.history_proof.completed_ns)
        self.now+=MAX_AGE_NS+1
        self.assertIsNone(c.current_advisory())
        self.assert_hold()
    def test_early_drain_never_signals(self):
        self.start_active()
        self.child.send(message("drain",2))
        self.assertFalse(self.controller.step())
        self.assertNotIn("term",self.backend.events)
        self.assert_hold()
    def test_verify_during_drain_is_uncertain_no_new_observation(self):
        self.start_active()
        self.assertTrue(self.controller.begin_graceful_stop())
        self.child.send(message("verify",2))
        self.assertFalse(self.controller.step())
        self.assertEqual(self.requests,[(1,"live"),(2,"live")])
        self.assert_hold()
    def test_post_ack_replay_quarantined(self):
        self.start_active()
        self.assertTrue(self.controller.begin_graceful_stop())
        self.exchange("drain",2)
        self.child.send(message("drain",3))
        self.assertFalse(self.controller.step())
        self.assert_hold()
    def test_missing_active_lease_no_term(self):
        self.assertTrue(self.start())
        self.assertFalse(self.controller.begin_graceful_stop())
        self.assertNotIn("term",self.backend.events)
        self.assert_hold()
    def test_changed_watchdog_never_renews(self):
        self.start_active()
        self.wrong_watchdog=True
        self.child.send(message("verify",2))
        self.assertFalse(self.controller.step())
        self.assert_hold()
    def test_unknown_process_or_exec_before_grant(self):
        self.assertTrue(self.start())
        self.bad_obs=True
        self.child.send(message("acquire",1))
        self.assertFalse(self.controller.step())
        self.assert_hold()
    def test_hard_or_internal_deadline_retains_no_signal(self):
        self.start_active()
        self.now=self.life.deadline
        self.assertFalse(self.controller.step())
        self.assertNotIn("term",self.backend.events)
        self.assert_hold()


if __name__=="__main__":
    unittest.main()
