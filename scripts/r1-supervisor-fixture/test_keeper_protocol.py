"""Pure candidate-only protocol tests; no host, process, FD or device IO."""
from dataclasses import replace
import stat
import unittest

from baseline_receipt import BaselineHold, ProtectedPin, collect_baseline_receipts
from fence import Process, HeldGeneration, MAX_AGE_NS
from linux_observation import PinFD, StatMeta
from keeper_protocol import (HostScope, SyntheticAllocation, HostCandidate, GuestKeeperScope,
                             GuestCandidate, KeeperProtocol, GIB)
from test_baseline_receipt import fixture, NOW, Clock, FakeReader, make_admitter
from test_guest_observation_reader import SPEC


def pins(spec):
    result=[]
    for label,plan in zip(("state","content"),spec.volumes):
        v=plan.volume
        rows=(
            ("root",v.mount_id,StatMeta(v.device,v.root_inode,stat.S_IFDIR|(0o700 if label=="state" else 0o500),20001,20001,3,(0,0))),
            ("marker",v.mount_id,StatMeta(v.device,v.marker_inode,stat.S_IFREG|0o400,20001,20001,1,(0,0))),
            ("raw",88,StatMeta(v.raw_node_fs,v.raw_node_inode,stat.S_IFBLK|0o440,0,20001,1,v.device)))
        for kind,mount,meta in rows:
            result.append(ProtectedPin(label+"-"+kind,PinFD(20+len(result),mount,meta),0o2000000))
    x=spec.executable
    result.append(ProtectedPin("executable",PinFD(26,x.mount_id,StatMeta(x.device,x.inode,stat.S_IFREG|0o550,0,20001,1,(0,0))),0o2000000))
    return tuple(result)


def candidates():
    spec,final=fixture()
    hold=BaselineHold(spec,"c"*64,NOW-2000)
    alloc=tuple(SyntheticAllocation(label,"local:lab-"+label,"serial-"+label,p.volume.device,GIB)
                for label,p in zip(("state","content"),spec.volumes))
    # Deliberately unrelated host clock epoch.
    h=HostScope(hold,999,"12345678-aaaa-bbbb-cccc-123456789abc","a"*64,"b"*64,
                "dedicated-r1-readonly-held",998,Process(88,100),"local:boot","local:seed",alloc,
                "d"*64,"e"*64,"f"*64,"1"*64,1_000_000_000,400_000_000_000)
    k=GuestKeeperScope(hold,h.reservation_id,"2"*64,Process(89,101),spec.owner.pid_ns,
                spec.owner.outer_mount_ns,spec.owner.outer_net_ns,h.initial_user_ns,
                ((0,0,4294967295),),((0,0,4294967295),),pins(spec),NOW-3000,"d"*64,NOW-1,NOW+179_000_000_000)
    return spec,final,h,k


def window(h,k,final,seq=1,t=NOW):
    nonce=("%064x"%seq)
    host=HostCandidate(h,nonce,seq,2_000_000_000+seq,"3"*64,
                       True,True,True,True,True,True,True,True)
    guest=GuestCandidate(k,nonce,seq,t+1,"4"*64,tuple(v.view for v in final.volumes),
                         True,True,True,True,True,True,True,True)
    return dict(challenge=nonce,sent_guest_ns=t,received_guest_ns=t+2,now=t+3,host=host,guest=guest)


class Tests(unittest.TestCase):
    def test_candidate_matching_never_admits_or_creates_witness(self):
        _,final,h,k=candidates(); p=KeeperProtocol(h,k)
        w=p.review(**window(h,k,final))
        self.assertFalse(w.admissible)
        self.assertEqual(w.candidate_valid_until_guest_ns,NOW+MAX_AGE_NS)
        w2=p.review(**window(h,k,final,2,NOW+10))
        self.assertFalse(w2.admissible)
        with self.assertRaises(ValueError): p.baseline_binding(w2)
        self.assertEqual(p.state,"quarantined")

    def test_host_scope_exact_and_keeper_distinct_all_pin_roles(self):
        _,_,h,k=candidates()
        for bad in (replace(h,phase="bootstrap"),replace(h,boot_allocation=h.allocations[0].storage_identity),
                    replace(h,allocations=(h.allocations[0],replace(h.allocations[1],serial=h.allocations[0].serial)))):
            with self.assertRaises(ValueError): KeeperProtocol(bad,k)
        for bad in (replace(k,keeper=h.hold.spec.owner.supervisor),replace(k,user_ns=999),
                    replace(k,uid_map=((0,1,1),)),replace(k,pins=k.pins[:-1]),
                    replace(k,pins=(replace(k.pins[0],flags=0o2000002),)+k.pins[1:]),
                    replace(k,mount_ns=h.hold.spec.owner.mount_ns)):
            with self.assertRaises(ValueError): KeeperProtocol(h,bad)

    def test_changed_mixed_replayed_or_deadline_receipts_hold(self):
        for case in ("host","guest","challenge","seq","stale","watchdog","writer","inventory","near-expiry","replay"):
            with self.subTest(case=case):
                _,final,h,k=candidates(); p=KeeperProtocol(h,k); args=window(h,k,final)
                if case=="host": args["host"]=replace(args["host"],scope=replace(h,stop_host_ns=h.stop_host_ns+1))
                if case=="guest": args["guest"]=replace(args["guest"],scope=replace(k,keeper=Process(98,1)))
                if case=="challenge": args["guest"]=replace(args["guest"],challenge="f"*64)
                if case=="seq": args["host"]=replace(args["host"],sequence=2)
                if case=="stale": args["now"]=NOW+MAX_AGE_NS+1
                if case=="watchdog": args["host"]=replace(args["host"],watchdog_independently_armed=False)
                if case=="writer": args["host"]=replace(args["host"],no_other_host_writers=False)
                if case=="inventory": args["guest"]=replace(args["guest"],task_fd_inventory_complete=False)
                if case=="near-expiry": args["host"]=replace(args["host"],observed_host_ns=h.stop_host_ns-2)
                if case=="replay": p.review(**args)
                with self.assertRaises(ValueError): p.review(**args)
                self.assertEqual(p.state,"quarantined")
                with self.assertRaises(ValueError): p.review(**window(h,k,final,2,NOW+10))

    def test_exact_baseline_generation_but_no_historical_authority(self):
        spec,final,h,k=candidates(); p=KeeperProtocol(h,k)
        clock=Clock()
        baseline=collect_baseline_receipts(spec,final,FakeReader(),make_admitter(spec,final,clock),clock=clock)
        capture=replace(SPEC.capture,volumes=tuple(v.volume for v in spec.volumes),content=baseline.receipts)
        generation=HeldGeneration(h.hold.hold_id,spec.owner,capture.volumes,capture.content,baseline.started_ns,baseline.completed_ns)
        w=p.review(**window(h,k,final,t=clock.now+10))
        p.bind_generation(generation,capture,baseline)
        self.assertEqual(p.generation,generation)
        with self.assertRaises(ValueError): p.historical_binding(w)
        self.assertEqual(p.state,"quarantined")
        p=KeeperProtocol(h,k); p.review(**window(h,k,final,t=clock.now+10))
        with self.assertRaises(ValueError): p.bind_generation(replace(generation,baseline_started_ns=generation.baseline_started_ns-1),capture,baseline)
        self.assertEqual(p.state,"quarantined")

        p=KeeperProtocol(h,replace(k,baseline_authority_id="9"*64))
        p.review(**window(h,p.guest,final,t=clock.now+10))
        with self.assertRaises(ValueError): p.bind_generation(generation,capture,baseline)
        self.assertEqual(p.state,"quarantined")
