from contextlib import contextmanager
from dataclasses import replace
import hashlib
import stat
import unittest
import uuid

from baseline_receipt import (BaselineSpec, ExecutableIdentity, ProtectedPin, FinalVolume, ProvisionFinal,
    BaselineHold, BaselineKeeperWindow, BaselineWitness, BaselineTopology, BaselineAdmission, collect_baseline_receipts,
    fixture_config, baseline_entries)
from content_receipt import RAW_SIZE, canonical_tree
from fence import VolumeView, Process, MAX_AGE_NS
from linux_observation import PinFD, StatMeta
from test_content_receipt import Raw, entries
from test_census_fixture import synthetic_test_receipt
from test_guest_observation_reader import SPEC, OWNER

NOW=100_000_000_000
class Clock:
    def __init__(self): self.now=NOW
    def __call__(self): return self.now

def sha(data): return hashlib.sha256(data).hexdigest()

def fixture():
    vs=[]
    for role,old in zip(("state","content"),SPEC.capture.volumes):
        seed="mounvix-r1-lab/v1/"+SPEC.nonce+"/"+role
        vs.append(replace(old,uuid=str(uuid.uuid5(uuid.NAMESPACE_URL,seed)),marker=sha(seed.encode("ascii"))))
    v0,v1=vs
    config=fixture_config(v0,v1)
    plans=baseline_entries(tuple(vs),("users.json",sha(b"users"),5),("shares.json",sha(b"shares"),6))
    self_exec=ExecutableIdentity(91,(0,57),123,"f"*64,12345)
    pinmeta=StatMeta(v0.device,v0.root_inode,stat.S_IFDIR|0o700,20001,20001,3,(0,0))
    pins=(ProtectedPin("state-root",PinFD(7,v0.mount_id,pinmeta),0o2000000),)
    spec=BaselineSpec(SPEC.nonce,SPEC.dmi_uuid,OWNER.boot_id,"a"*64,"b"*64,OWNER,plans,self_exec,pins,SPEC.prior_boot_id).checked()
    rows=[]
    for p in plans:
        v=p.volume
        view=VolumeView(v,True,True,True,True,(v.mount_id,),(),(v.raw_path,),"")
        raw=StatMeta(v.raw_node_fs,v.raw_node_inode,stat.S_IFBLK|0o440,0,20001,1,v.device)
        rows.append(FinalVolume(view,raw,entries(p),True,True,True))
    final=ProvisionFinal(spec,tuple(rows),NOW-1000,True,True,True).checked(spec)
    return spec,final

class FakeReader:
    def __init__(self): self.calls=0
    @contextmanager
    def volume(self,plan,admission,budget):
        self.calls+=1
        yield Raw()

def make_admitter(spec,final,clock):
    seq=[0]
    hold=BaselineHold(spec,"c"*64,NOW-2000)
    def admit():
        seq[0]+=1
        clock.now+=1
        keeper=BaselineKeeperWindow(hold,"d"*64,"prelaunch-baseline",NOW-1,NOW+179_000_000_000,clock.now,True,True,True)
        witness=BaselineWitness(hold,clock.now,clock.now+MAX_AGE_NS,
            True,True,True,True,True,True,True,True,True,True,True,True,True,True,True,True,True,keeper)
        top=BaselineTopology(spec,seq[0],clock.now,tuple(x.view for x in final.volumes),
            spec.pins,(spec.owner.supervisor,),(),(),(),(),(),True)
        return BaselineAdmission(top,witness,synthetic_test_receipt(spec,final,witness,seq[0],clock.now))
    return admit

class Tests(unittest.TestCase):
    def test_exact_prelaunch_has_no_capture_or_child_and_returns_historical_receipts(self):
        spec,final=fixture(); c=Clock(); read=FakeReader()
        proof=collect_baseline_receipts(spec,final,read,make_admitter(spec,final,c),clock=c)
        self.assertEqual(read.calls,2)
        self.assertEqual(proof.started_ns,NOW)
        self.assertGreater(proof.completed_ns,proof.started_ns)
        self.assertEqual(proof.spec,spec)
        self.assertEqual(spec.instance_id,"mounvix-r1-plan-"+spec.nonce+"-dedicated-r1")
        self.assertEqual(len(proof.receipts),2)
        self.assertEqual(proof.receipts[0].raw_sha256,proof.receipts[1].raw_sha256)
        self.assertEqual(tuple(x.tree_sha256 for x in proof.receipts),tuple(canonical_tree(p,v.entries) for p,v in zip(spec.volumes,final.volumes)))
        for bad in (replace(proof,completed_ns=proof.started_ns),replace(proof,hold=replace(proof.hold,hold_id="d"*64)),
                    replace(proof,windows=tuple(reversed(proof.windows)))):
            with self.assertRaises(ValueError): bad.checked()

        w=proof.windows[0]
        k=w.after.admission.witness.keeper
        for changed in (replace(k,authority_id="e"*64),replace(k,stop_ns=k.stop_ns-1),
                        replace(k,observed_ns=w.before.admission.witness.keeper.observed_ns)):
            bad_after=replace(w.after,admission=replace(w.after.admission,witness=replace(w.after.admission.witness,keeper=changed)))
            with self.assertRaises(ValueError): replace(proof,windows=(replace(w,after=bad_after),proof.windows[1])).checked()
    def test_no_raw_on_unknown_or_changed_initial_admission(self):
        spec,final=fixture()
        for field in ("host_admission","namespace_policy_exact","raw_alias_inventory_complete","task_inventory_complete",
                      "fd_inventory_complete","keeper_current","watchdog_current","exclusive_ro_retained","no_writers","boot_transition_verified"):
            c=Clock(); base=make_admitter(spec,final,c); read=FakeReader()
            def denied():
                a=base(); return replace(a,witness=replace(a.witness,**{field:False}))
            with self.assertRaises(ValueError): collect_baseline_receipts(spec,final,read,denied,clock=c)
            self.assertEqual(read.calls,0)
        for field,bad in (("namespace_members",(OWNER.supervisor,Process(999,1))),("cgroup_members",(Process(999,1),)),
                          ("children",(Process(999,1),)),("listeners",(1,)),("leases",(1,)),("foreign_fd_holders",(1,)),("pins",())):
            c=Clock(); base=make_admitter(spec,final,c); read=FakeReader()
            def denied():
                a=base(); return replace(a,topology=replace(a.topology,**{field:bad}))
            with self.assertRaises(ValueError): collect_baseline_receipts(spec,final,read,denied,clock=c)
            self.assertEqual(read.calls,0)

    def test_bad_provision_policy_tree_or_pin_denied_before_reader(self):
        spec,final=fixture(); c=Clock(); read=FakeReader()
        for bad in (replace(final,verified=False),replace(final,volumes=(replace(final.volumes[0],lost_found_empty=False),final.volumes[1])),
                    replace(final,volumes=(replace(final.volumes[0],entries=final.volumes[0].entries[:-1]),final.volumes[1]))):
            with self.assertRaises(ValueError): collect_baseline_receipts(spec,bad,read,lambda:None,clock=c)
        self.assertEqual(read.calls,0)
        with self.assertRaises(ValueError): replace(spec,prior_boot_id=spec.boot_id).checked()
        with self.assertRaises(ValueError): replace(spec,pins=(replace(spec.pins[0],flags=0o2000001),)).checked()
