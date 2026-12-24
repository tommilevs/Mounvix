"""Pure fake provision state/journal tests. No root path or device operations."""
from dataclasses import replace
from types import SimpleNamespace
import os
import stat
import unittest
from unittest.mock import patch

import one_shot_gate as g
from provision import Action, Role, GIB, Refused, admit, digest
from test_provision import fixture, NOW


class FakeJournal:
    def __init__(self):
        self.events=[]; self.closed=False; self.fail_event=None
    def _record(self,event,index,step,proof):
        if event==self.fail_event:
            raise OSError("fake journal uncertainty")
        assert not self.closed
        self.events.append((event,index,step,proof))
        return digest((event,index,step,proof))
    def close(self):
        self.closed=True


class Fixture:
    def __init__(self):
        self.e,self.o=fixture()
        self.plan=admit(self.e,self.o,NOW)
        self.now=NOW; self.deadline=NOW+300_000_000_000
        self.recheck={}
        self.journal=FakeJournal()
    def clock(self): return self.now
    def host(self):
        return g.HostAdmission(expected=self.e,prior_boot_id=self.e.prior_boot_id,plan_digest=digest(self.plan),vmid=999,
            hypervisor_config_sha="a"*64,hold_id="b"*64,artifact_sha="c"*64,artifact_size=8310944,
            journal_dir_inode=777,observed_ns=self.now,hard_deadline_ns=self.deadline,phase=g.BOOTSTRAP_PHASE,
            exact_owned_vm=True,host_one_shot_reserved=True,boot_transition_verified=True,no_nic=True,no_passthrough=True,
            exact_new_synthetic_disks=True,root_seed_excluded=True,pin_generation_retained=True,
            watchdog_current=True,namespace_policy_exact=True,device_acl_exact=True,no_migration=True,
            task_inventory_complete=True)
    def runtime(self,done):
        p=self.plan.layout
        reserved=Action.RESERVE_RUNTIME in done
        private=Action.PRIVATE_NAMESPACES in done
        traverse=Action.PRIVATE_TRAVERSAL in done
        cg=Action.NONDELEGATED_CGROUP in done
        executable=None
        if Action.VERIFY_EXECUTABLE in done:
            executable=g.ExecutableWitness(p.executable_path,(0,70),555,88,"c"*64,8310944,0,p.child_gid,0o550,1,
                True,True,True,True,True,True,True,True)
        child=None
        if Action.VERIFY_CHILD_ACCESS in done:
            child=g.ChildAccess(p.child_uid,p.child_gid,True,True,True,True,True,True,True)
        return g.RuntimeWitness(reserved,p.run_dir if reserved else None,p.private_dir if reserved else None,
            0 if reserved else None,0 if reserved else None,p.private_mode if reserved else None,
            0 if reserved else None,(p.traversal_gid if traverse else 0) if reserved else None,
            (p.traversal_mode if traverse else p.private_mode) if reserved else None,
            900 if private else self.o.runtime.outer_mount_ns,901 if private else self.o.runtime.outer_net_ns,
            private,True,(0,56) if private else None,p.cgroup if cg else None,(0,31) if cg else None,
            333 if cg else None,cg,cg,executable,child)
    def device(self,v,original,done,rt):
        p=self.plan.layout
        node=Action.PRIVATE_RAW_NODE in done
        fmt=Action.INITIAL_EXT4 in done
        mounted=Action.PRIVATE_MOUNT in done
        written=Action.WRITE_FIXTURE in done
        mro=Action.REMOUNT_RO in done
        bro=Action.BLOCK_RO in done
        acl=Action.FINAL_RAW_ACL in done
        raw=None
        idx=1 if v.role is Role.STATE else 2
        if node:
            raw=g.RawNode(v.raw,v.device,rt.private_dev_fs,101+idx,0,p.raw_gid if acl else 0,
                            p.raw_mode if acl else p.raw_init_mode,1)
        mount=g.Mount(v.mount,v.raw,v.device,2,40+idx,v.uuid,True,mro,mro,True,True,True) if mounted else None
        lf=g.LostFound(p.lost_found_name,0,0,p.lost_found_mode,True) if Action.VERIFY_LOST_FOUND in done else None
        files=()
        if written:
            files=tuple(g.FileEvidence(x,p.child_uid,p.child_gid,p.marker_mode if x.name==".mounvix-volume-id" else
                (p.state_file_mode if v.role is Role.STATE else p.content_file_mode),1) for x in v.files)
        return g.DeviceWitness(role=v.role,device=v.device,serial=v.serial,size=v.size,pin=v.pin,
            whole_disk=True,pin_held=True,alias_inventory_complete=True,mount_inventory_complete=True,
            aliases=tuple(sorted(original.raw_nodes+((v.raw,) if node else ()))),
            mounts=(v.mount,) if mounted else (),signatures=("ext4",) if fmt else (),
            partitions=(),holders=(),other_writers=(),zero=None if fmt else self.recheck.get(v.role,original.zero),
            filesystem_uuid=v.uuid if fmt else None,block_ro=bro,raw=raw,mount=mount,
            root_uid=(p.child_uid if written else 0) if mounted else None,
            root_gid=(p.child_gid if written else 0) if mounted else None,
            root_mode=(p.state_dir_mode if v.role is Role.STATE else p.content_dir_mode) if written else (0o755 if mounted else None),
            lost_found=lf,files=files,readback_verified=Action.READBACK_FIXTURE in done,
            ro_verified=Action.VERIFY_RO in done,final_verified=Action.VERIFY_FINAL in done)
    def snapshot(self,index,*,record_recheck=False):
        self.now+=100
        done=self.plan.steps[:index]
        if record_recheck and done and done[-1].action is Action.PIN_RECHECK_BLANK:
            v=done[-1].volume
            orig=next(d for d in self.o.disks if d.spec.role is v.role)
            self.recheck[v.role]=replace(orig.zero,completed_ns=self.now)
        rt=self.runtime(tuple(x.action for x in done if x.volume is None))
        devices=tuple(self.device(v,self.o.disks[i+1],tuple(x.action for x in done if x.volume==v),rt)
                      for i,v in enumerate((self.plan.state,self.plan.content)))
        return g.StageSnapshot(self.host(),self.now,devices,rt)
    def begin(self,first=None):
        def reserve(plan,host,now):
            self.journal._record("reserve",-1,digest(plan),digest(host))
            return self.journal
        with patch.object(g.RootJournal,"reserve",side_effect=reserve):
            return g.OneShotGate.begin(plan=self.plan,initial=self.o,first=first or self.snapshot(0),clock=self.clock)
    def do(self,gate,i):
        permit=gate.permit(self.snapshot(i))
        assert self.journal.events[-1][:2]==("intent",i)
        after=self.snapshot(i+1,record_recheck=True)
        return gate.complete(permit,g.StepReceipt(permit.plan_digest,permit.index,permit.step_digest,permit.intent_digest,after))


class GateTests(unittest.TestCase):
    def test_exact_32_fixed_steps_only_advisory_never_release(self):
        f=Fixture(); gate=f.begin()
        self.assertEqual(len(f.plan.steps),32)
        self.assertEqual(f.journal.events[0][0],"reserve")
        for i in range(len(f.plan.steps)):
            f.do(gate,i)
        self.assertEqual(gate.state,"complete-advisory")
        self.assertEqual(len(f.journal.events),1+2*len(f.plan.steps))
        self.assertTrue(f.journal.closed)
        self.assertFalse(hasattr(gate,"run"))
        with self.assertRaises(Refused): gate.permit(f.snapshot(32))
    def test_exact_host_boot_nonce_and_external_reservation_before_journal(self):
        for changed in ({"no_nic":False},{"root_seed_excluded":False},{"host_one_shot_reserved":False},
                        {"boot_transition_verified":False},{"prior_boot_id":Fixture().e.boot_id},{"phase":"first-bootstrap-complete"},
                        {"phase":"unknown"},{"plan_digest":"f"*64},{"expected":replace(Fixture().e,boot_id="1"*8+"-1111-1111-1111-"+"1"*12)}):
            f=Fixture(); first=f.snapshot(0)
            first=replace(first,host=replace(first.host,**changed))
            with patch.object(g.RootJournal,"reserve") as reserve, self.assertRaises(Refused):
                g.OneShotGate.begin(plan=f.plan,initial=f.o,first=first,clock=f.clock)
            reserve.assert_not_called()
    def test_distinct_blank_recheck_after_intent_required(self):
        f=Fixture(); gate=f.begin()
        pin_index=next(i for i,s in enumerate(f.plan.steps) if s.action is Action.PIN_RECHECK_BLANK)
        for i in range(pin_index): f.do(gate,i)
        permit=gate.permit(f.snapshot(pin_index))
        old=f.snapshot(pin_index+1) # no new full 1GiB zero proof
        with self.assertRaises(Refused):
            gate.complete(permit,g.StepReceipt(permit.plan_digest,permit.index,permit.step_digest,permit.intent_digest,old))
        self.assertEqual(gate.state,"quarantined"); self.assertTrue(f.journal.closed)
        self.assertFalse(any(x[0]=="intent" and f.plan.steps[x[1]].action is Action.INITIAL_EXT4 for x in f.journal.events))
    def test_second_pin_drift_before_first_format_never_permits(self):
        f=Fixture(); gate=f.begin()
        firstfmt=next(i for i,s in enumerate(f.plan.steps) if s.action is Action.INITIAL_EXT4)
        for i in range(firstfmt): f.do(gate,i)
        bad=f.snapshot(firstfmt)
        bad=replace(bad,devices=(bad.devices[0],replace(bad.devices[1],pin_held=False)))
        with self.assertRaises(Refused): gate.permit(bad)
        self.assertEqual(gate.state,"quarantined")
        self.assertNotIn(("intent",firstfmt),[x[:2] for x in f.journal.events])
    def test_duplicate_intent_or_stale_postcondition_sticky(self):
        for duplicate in (True,False):
            f=Fixture(); gate=f.begin(); p=gate.permit(f.snapshot(0))
            with self.assertRaises(Refused):
                if duplicate:
                    gate.permit(f.snapshot(0))
                else:
                    snap=replace(f.snapshot(1),observed_ns=p.issued_ns)
                    gate.complete(p,g.StepReceipt(p.plan_digest,p.index,p.step_digest,p.intent_digest,snap))
            self.assertEqual(gate.state,"quarantined")
            with self.assertRaises(Refused): gate.permit(f.snapshot(0))
    def test_uncertain_intent_fsync_no_permit_and_no_retry(self):
        f=Fixture(); gate=f.begin(); f.journal.fail_event="intent"
        with self.assertRaises(Refused): gate.permit(f.snapshot(0))
        self.assertEqual(gate.state,"quarantined")
        self.assertTrue(f.journal.closed)
    def test_duplicate_private_node_identity_or_changed_hold_refuses(self):
        for what in ("node","hold","deadline"):
            f=Fixture(); gate=f.begin()
            firstfmt=next(i for i,s in enumerate(f.plan.steps) if s.action is Action.INITIAL_EXT4)
            for i in range(firstfmt): f.do(gate,i)
            bad=f.snapshot(firstfmt)
            if what=="node":
                bad=replace(bad,devices=(bad.devices[0],replace(bad.devices[1],raw=replace(bad.devices[1].raw,inode=bad.devices[0].raw.inode))))
            elif what=="hold":
                bad=replace(bad,host=replace(bad.host,hold_id="f"*64))
            else:
                bad=replace(bad,host=replace(bad.host,hard_deadline_ns=f.now))
            with self.assertRaises(Refused): gate.permit(bad)
            self.assertEqual(gate.state,"quarantined")

    def test_wrong_mount_source_or_file_or_raw_acl_refused(self):
        for action in (Action.PRIVATE_MOUNT,Action.WRITE_FIXTURE,Action.FINAL_RAW_ACL):
            f=Fixture(); gate=f.begin()
            idx=next(i for i,s in enumerate(f.plan.steps) if s.action is action)
            for i in range(idx): f.do(gate,i)
            p=gate.permit(f.snapshot(idx)); after=f.snapshot(idx+1)
            w=after.devices[0]
            if action is Action.PRIVATE_MOUNT: w=replace(w,mount=replace(w.mount,source="/dev/sdb"))
            elif action is Action.WRITE_FIXTURE: w=replace(w,files=(replace(w.files[0],mode=0o600),)+w.files[1:])
            else: w=replace(w,raw=replace(w.raw,mode=0o660))
            after=replace(after,devices=(w,after.devices[1]))
            with self.assertRaises(Refused): gate.complete(p,g.StepReceipt(p.plan_digest,p.index,p.step_digest,p.intent_digest,after))
            self.assertEqual(gate.state,"quarantined")


class JournalTests(unittest.TestCase):
    def test_exclusive_fixed_boot_journal_and_fsync_order_mock_only(self):
        f=Fixture(); host=f.host(); events=[]
        dev=os.makedev(*f.e.root_device)
        parent=SimpleNamespace(st_dev=dev,st_ino=host.journal_dir_inode,st_uid=0,st_gid=0,st_mode=stat.S_IFDIR|0o700)
        file=SimpleNamespace(st_dev=dev,st_ino=888,st_uid=0,st_gid=0,st_mode=stat.S_IFREG|0o600,st_nlink=1)
        with patch.object(g,"_local_gate"), patch.object(g,"_journal_dir",side_effect=(5,7)), \
             patch.object(g.os,"open",return_value=6) as op, patch.object(g.os,"close"), \
             patch.object(g.os,"fstat",side_effect=lambda n:file if n==6 else parent), \
             patch.object(g.os,"stat",return_value=file), \
             patch.object(g.os,"write",side_effect=lambda n,b:events.append(("write",n)) or len(b)), \
             patch.object(g.os,"fsync",side_effect=lambda n:events.append(("fsync",n))):
            j=g.RootJournal.reserve(f.plan,host,f.now)
            self.assertEqual(events,[("write",6),("fsync",6),("fsync",5)])
            flags=op.call_args.args[1]
            self.assertEqual(op.call_args.args[0],g.JOURNAL_NAME)
            self.assertEqual(op.call_args.kwargs,{"dir_fd":5})
            self.assertTrue(flags&os.O_EXCL and flags&os.O_NOFOLLOW and flags&os.O_APPEND)
            j.close()
    def test_existing_even_empty_journal_refuses_without_write(self):
        f=Fixture()
        with patch.object(g,"_local_gate"),patch.object(g,"_journal_dir",return_value=5), \
             patch.object(g.os,"open",side_effect=FileExistsError()),patch.object(g.os,"close"), \
             patch.object(g.os,"write") as write,patch.object(g.os,"fsync") as sync:
            with self.assertRaises(Refused): g.RootJournal.reserve(f.plan,f.host(),f.now)
            write.assert_not_called(); sync.assert_not_called()


if __name__=="__main__":
    unittest.main()
