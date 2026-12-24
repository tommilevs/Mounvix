"""Actual local AF_UNIX wire, mocked guest backend and independent evidence only."""
from dataclasses import replace
import socket
import os
import array
import unittest

from fence import Observation, Process, Credentials
from guest_controller import GuestController, WatchdogWindow
from guest_launch import LaunchLifecycle
from supervisor import binding_digest, envelope, TTL_MS
from test_guest_launch import CAPTURE as BASE_CAPTURE, CONTENT, ENDPOINT, KEY, OWNER, PLAN, VIEWS
# Actually sent AF_UNIX record credentials in this nonprivileged local test.
# This fake capture deliberately does not claim UID20001 guest execution.
LEADER = Process(os.getpid(), 200)
CREDS = Credentials(os.geteuid(), os.getegid(), (), (0,0,0,0,0), True)
CAPTURE = replace(BASE_CAPTURE, leader=LEADER, credentials=CREDS)

BIND = binding_digest(CAPTURE.volumes[0].wire(), [v.wire() for v in CAPTURE.volumes[1:]])


def message(kind, seq, ack=False):
    return envelope(KEY, dict(version=1, kind=kind+"_ack" if ack else kind,
                              sequence=seq, challenge=f"{seq:032x}", binding=BIND,
                              ok=ack, ttl_ms=TTL_MS if ack and kind!="drain" else 0,
                              uncertain=False))


class Backend:
    def __init__(self, parent):
        self.parent = parent
        self.plan, self.owner = PLAN, OWNER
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
        self.requests=[]
        self.controller=GuestController(life=self.life,plan=PLAN,owner=OWNER,
            collect_capture=lambda *_: CAPTURE, collect=self.collect,
            watchdog=self.watchdog,clock=lambda:self.now)
        self.backend.controller=self.controller
    def watchdog(self):
        return WatchdogWindow(PLAN.nonce,PLAN.digest,PLAN.dmi_uuid,OWNER,
                              self.stop+int(self.wrong_watchdog),self.now)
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
            CONTENT if final else ())
        if self.bad_obs:
            obs=replace(obs,tracked=tracked+(Process(21,201),))
        return obs
    def exchange(self,kind,seq):
        self.child.send(message(kind,seq))
        self.assertTrue(self.controller.step())
        self.assertEqual(self.child.recv(4096),message(kind,seq,True))
    def start_active(self):
        self.assertTrue(self.controller.start())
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
                    collect_capture=lambda *_: CAPTURE,collect=self.collect,
                    watchdog=lambda: self.fail("watchdog before plan bind"),clock=lambda:self.now)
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
        self.assertTrue(self.controller.start())
        self.controller.wire_peer.expected=(LEADER.pid+1,CREDS.uid,CREDS.gid)
        self.child.send(message("acquire",1))
        self.assertFalse(self.controller.step())
        self.assert_hold()
        self.assertEqual(self.requests,[])

    def test_ancillary_rights_never_grants(self):
        self.assertTrue(self.controller.start())
        r,w=os.pipe()
        try:
            self.child.sendmsg([message("acquire",1)],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[r]))])
            self.assertFalse(self.controller.step())
            self.assert_hold()
            self.assertEqual(self.requests,[])
        finally:
            os.close(r); os.close(w)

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
        self.assertTrue(c.reconcile_step())
        self.assertEqual(c.state,"reconciling")
        self.assertTrue(c.reconcile_step())
        self.assertEqual(c.state,"reconciled-advisory")
        self.assertTrue(c.fence_held)
        self.assertEqual(self.requests,[(1,"live"),(2,"live"),(3,"drain"),(4,"reconcile"),(5,"reconcile")])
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
        self.assertTrue(self.controller.start())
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
        self.assertTrue(self.controller.start())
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
