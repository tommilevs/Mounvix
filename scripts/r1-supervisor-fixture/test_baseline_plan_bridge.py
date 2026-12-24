"""Source-only compatibility bridge with reviewed provision/launcher types.

Requires both fixture modules on explicit PYTHONPATH. No guest launch,
kernel/device read or actual provision; fake plan and timestamped proof only.
"""
from dataclasses import replace
import hashlib
import json
import stat
import unittest

import provision
from test_provision import fixture, NOW
from guest_launch import ExecutableProof
from guest_capture import HeldBaseline
from baseline_receipt import (build_baseline_spec, to_held_baseline, FinalVolume, ProvisionFinal,
    BaselineHold, BaselineWitness, BaselineTopology, BaselineAdmission, BaselineSample,
    BaselineWindow, BaselineProof)
from fence import Volume, VolumeView, ContentReceipt, MAX_AGE_NS
from linux_observation import StatMeta
from content_receipt import canonical_tree, RAW_SIZE
from test_content_receipt import entries
from test_fence import OWNER


def fixture_bridge():
    expected,observed=fixture()
    plan=provision.admit(expected,observed,NOW)
    pd=provision.digest(plan)
    vv=[]
    launch=[]
    for i,p in enumerate((plan.state,plan.content)):
        v=Volume(p.mount,p.uuid,p.marker,40+i,p.device,2,15,(0,56),20+i,p.raw)
        vv.append(VolumeView(v,True,True,True,True,(v.mount_id,),(),(v.raw_path,),""))
        launch.append(dict(mount_point=p.mount,raw_path=p.raw,uuid=p.uuid,marker=p.marker,dev=list(p.device),size=p.size))
    raw=json.dumps(dict(version=1,case_id="r1-synthetic-fence-drain",nonce=expected.nonce,
        dmi_uuid=expected.dmi_uuid,boot_id=expected.boot_id,instance_id=expected.instance_id,
        binary_sha="f"*64,binary_size=12345,volumes=launch),sort_keys=True,separators=(",",":")).encode("ascii")
    ld=hashlib.sha256(raw).hexdigest()
    exe=ExecutableProof(91,(0,57),123,"f"*64,12345,True)
    owner=replace(OWNER,boot_id=expected.boot_id)
    kw=dict(launch_raw=raw,expected_launch_sha=ld,provision_plan=plan,expected_provision_sha=pd,
            owner=owner,views=tuple(vv),executable_proof=exe,pins=())
    return kw


class Tests(unittest.TestCase):
    def test_exact_plan_to_guard_handoff_and_reject_wrong_source_digest(self):
        kw=fixture_bridge()
        spec=build_baseline_spec(**kw)
        self.assertEqual(len(spec.volumes),2)
        finalrows=[]
        for p,v in zip(spec.volumes,kw["views"]):
            d=p.volume
            m=StatMeta(d.raw_node_fs,d.raw_node_inode,stat.S_IFBLK|0o440,0,20001,1,d.device)
            finalrows.append(FinalVolume(v,m,entries(p),True,True,True))
        final=ProvisionFinal(spec,tuple(finalrows),NOW+1,True,True,True)
        hold=BaselineHold(spec,"c"*64,NOW)
        times=(NOW+2,NOW+3,NOW+4,NOW+5)
        samples=[]
        for i,t in enumerate(times):
            witness=BaselineWitness(hold,t,t+MAX_AGE_NS,*([True]*16))
            top=BaselineTopology(spec,i+1,t,kw["views"],(),(spec.owner.supervisor,),(),(),(),(),(),True)
            samples.append(BaselineSample(BaselineAdmission(top,witness),t))
        windows=tuple(BaselineWindow(samples[2*i],samples[2*i+1],
            ContentReceipt(p.volume.device,RAW_SIZE,"a"*64,canonical_tree(p,f.entries)))
            for i,(p,f) in enumerate(zip(spec.volumes,final.volumes)))
        proof=BaselineProof(spec,final,hold,times[0],times[-1],windows).checked()
        args={k:v for k,v in kw.items() if k not in ("owner","views","pins")}
        out=to_held_baseline(proof,**args)
        self.assertIs(type(out),HeldBaseline)
        self.assertEqual(out.receipts,proof.receipts)
        self.assertEqual((out.started_ns,out.completed_ns),(proof.started_ns,proof.completed_ns))
        self.assertEqual(out.hold_id,proof.hold.hold_id)
        for bad in (dict(kw,expected_provision_sha="0"*64),dict(kw,expected_launch_sha="0"*64),
                    dict(kw,views=tuple(reversed(kw["views"])))):
            with self.assertRaises(ValueError): build_baseline_spec(**bad)
        with self.assertRaises(ValueError): to_held_baseline(proof,**dict(args,expected_provision_sha="d"*64))
