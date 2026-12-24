"""Only inert actual reader with explicit fake evidence and kernel mocks."""
from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fence import HoldWitness
from guest_capture import CaptureAdapter, CapturePolicy, HeldBaseline
from guest_controller import GuestController, WatchdogWindow
from guest_launch import LinuxGuest, LaunchLifecycle, Refused
from guest_blocked_readonly import (LinuxBlockedReader,BlockedReadSpec,BlockedVolumeWitness,SocketOriginWitness,MAX_AGE_NS)
from guest_observer_binding import BlockedObserverBinding
from test_guest_launch import CAPTURE,CONTENT,ENDPOINT,EXEC_PROOF,LEADER,OWNER,PLAN,PROOF,VIEWS
from test_guest_capture import HOLD,blocked_for


class Fixture:
    def __init__(self):
        self.now=1_000_000_000
        self.stop=self.now+50_000_000_000
        self.baseline=HeldBaseline(PLAN,OWNER,HOLD,EXEC_PROOF,VIEWS,CONTENT,100,200)
        self.policy=lambda:CapturePolicy(PLAN,OWNER,HOLD,self.now,*([True]*11)) # fake only
        self.watchdog=lambda:WatchdogWindow(PLAN.nonce,PLAN.digest,PLAN.dmi_uuid,OWNER,self.stop,self.now)
        self.volumes=lambda:BlockedVolumeWitness(PLAN,OWNER,HOLD,self.now,VIEWS,EXEC_PROOF)
        self.witness=lambda gen:HoldWitness(gen,self.now,self.now+MAX_AGE_NS,gen.baseline_started_ns,True,True,True,True)
        reader=LinuxBlockedReader(BlockedReadSpec(PLAN,OWNER,PROOF,self.baseline,self.stop),clock=lambda:self.now)
        self.binding=BlockedObserverBinding(reader=reader,policy=self.policy,watchdog=self.watchdog,
                                           volumes=self.volumes,hold_witness=self.witness)
        self.adapter=CaptureAdapter(plan=PLAN,owner=OWNER,preflight=PROOF,baseline=self.baseline,
            policy=self.policy,watchdog=self.watchdog,read_blocked=self.binding,clock=lambda:self.now)
        self.blocked=blocked_for(LEADER,self.now)
        self.origin=SocketOriginWitness(PLAN,OWNER,HOLD,self.now,self.blocked.lease)
        self.parent=SimpleNamespace(fileno=lambda:self.origin.lease.parent_fd)
    def original(self):
        with patch.object(self.binding.reader,"observe_socket_origin",return_value=self.origin) as read:
            self.binding.observe_origin(self.parent,object())
            read.assert_called_once()
    def captured(self):
        self.adapter.prepare()
        self.original()
        self.binding.confirm_prefork(ENDPOINT)
        with patch.object(self.binding.reader,"collect",return_value=self.blocked) as read:
            cap=self.adapter(LEADER,ENDPOINT)
            read.assert_called_once()
        return cap


class BindingTests(unittest.TestCase):
    def test_exact_origin_snapshot_capture_then_single_go(self):
        f=Fixture(); c=f.captured()
        self.assertEqual(c,CAPTURE)
        self.assertEqual(f.binding.state,"accepted")
        self.assertTrue(f.binding.authorize_go(c,LEADER,ENDPOINT))
        self.assertEqual(f.binding.state,"go-authorized")
        with self.assertRaises(Refused): f.binding.authorize_go(c,LEADER,ENDPOINT)
        self.assertEqual(f.binding.state,"quarantined")

    def test_missing_origin_or_prefork_confirmation_never_collects(self):
        for origin in (False,True):
            f=Fixture(); f.adapter.prepare()
            if origin: f.original()
            with patch.object(f.binding.reader,"collect") as read,self.assertRaises(Refused):
                f.adapter(LEADER,ENDPOINT)
            read.assert_not_called(); self.assertEqual(f.binding.state,"quarantined")

    def test_foreign_or_missing_owner_snapshot_never_accepts_capture(self):
        f=Fixture(); f.adapter.prepare(); f.original(); f.binding.confirm_prefork(ENDPOINT)
        bad=replace(f.blocked,owners=f.blocked.owners[:-1])
        with patch.object(f.binding.reader,"collect",return_value=bad), self.assertRaises(Refused):
            f.adapter(LEADER,ENDPOINT)
        self.assertEqual(f.binding.state,"quarantined")
        self.assertIsNone(f.adapter.capture)

    def test_equal_but_unaccepted_capture_and_stale_sample_refuse_go(self):
        for what in ("copy","stale","sample","origin"):
            f=Fixture(); c=f.captured()
            if what=="copy": c=replace(c)
            elif what=="stale": f.now+=MAX_AGE_NS+1 # fresh fake witnesses, old sample stale
            elif what=="sample": f.binding.sample=replace(f.binding.sample)
            else: f.binding.origin=replace(f.binding.origin)
            with self.assertRaises(Refused): f.binding.authorize_go(c,LEADER,ENDPOINT)
            self.assertEqual(f.binding.state,"quarantined")

    def test_only_timestamp_refresh_before_origin(self):
        f=Fixture(); f.now+=1
        updated=replace(PROOF,observed_ns=f.now)
        self.assertTrue(f.binding.refresh_preflight(updated))
        self.assertIs(f.binding.spec.baseline,f.baseline)
        self.assertEqual(f.binding.spec.preflight,updated)
        with self.assertRaises(Refused):
            f.binding.refresh_preflight(replace(updated,boot_transition_verified=False))
        self.assertEqual(f.binding.state,"quarantined")

    def test_actual_controller_refuses_generic_fake_capture_callback(self):
        f=Fixture()
        backend=object.__new__(LinuxGuest) # no constructor, kernel reads or privilege
        backend.plan,backend.owner,backend.proof,backend.observer=PLAN,OWNER,PROOF,f.binding
        life=LaunchLifecycle(backend,clock=lambda:f.now)
        generic=CaptureAdapter(plan=PLAN,owner=OWNER,preflight=PROOF,baseline=f.baseline,
            policy=f.policy,watchdog=f.watchdog,read_blocked=lambda *_:f.blocked,clock=lambda:f.now)
        with self.assertRaises(Refused):
            GuestController(life=life,plan=PLAN,owner=OWNER,collect_capture=generic,collect=lambda *_:None,
                watchdog=f.watchdog,hold_witness=f.witness,collect_historical=lambda *_:None,
                historical_watchdog=lambda *_:None,clock=lambda:f.now)
        self.assertEqual(f.binding.state,"idle")


if __name__=="__main__":
    unittest.main()
