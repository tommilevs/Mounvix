from dataclasses import replace
import hashlib
import unittest
from provision import (Action, DiskSpec, DiskView, Expected, FileDigest, GIB,
                       MockReceipt, Observation, RecordingMock, Refused, Role,
                       RuntimeView, ZeroProof, admit, config_bytes, digest,
                       synthetic_receipts)

NOW = 10_000_000_000
NONCE = "1234567890abcdef1234567890abcdef"
DMI = "11111111-2222-3333-4444-555555555555"
BOOT = "66666666-7777-8888-9999-aaaaaaaaaaaa"


def fixture(seed=True):
    boot = DiskSpec(Role.BOOT, (8,0), "mvr1b-"+NONCE[:12], 8*GIB)
    state = DiskSpec(Role.STATE,(8,16),"mvr1s-"+NONCE[:12],GIB)
    content = DiskSpec(Role.CONTENT,(8,32),"mvr1c-"+NONCE[:12],GIB)
    cidata = DiskSpec(Role.CIDATA,(11,0),"seed-owned",2*1024*1024) if seed else None
    e = Expected(NONCE,DMI,BOOT,(8,1),boot,state,content,cidata,
                 FileDigest("users.json","a"*64,60),FileDigest("shares.json","b"*64,80),
                 "99999999-8888-7777-6666-555555555555")
    def blank(d,pin):
        return ZeroProof(d.device,d.serial,pin,GIB,0,GIB,0,0,NOW-1,True)
    views = (
      DiskView(boot,True,False,True,("/dev/sda",),((8,1),),(),("/",),(),("ext4",),None,"boot"),
      DiskView(state,True,False,True,("/dev/sdb",),(),(),(),(),(),blank(state,"1"*64),""),
      DiskView(content,True,False,True,("/dev/sdc",),(),(),(),(),(),blank(content,"2"*64),""),
    )
    if seed:
        views += (DiskView(cidata,True,True,True,("/dev/sr0",),(),(),(),(),("iso9660",),None,"CIDATA"),)
    rt=RuntimeView(True,True,0,0,0o700,True,True,True,True,701,702)
    o=Observation(DMI,BOOT,e.instance_id,"qemu",("lo",),True,True,True,True,True,
                  (8,1),(8,0),True,views,rt,NOW,True)
    return e,o


class AdmissionTests(unittest.TestCase):
    def assert_refused(self,e,o,now=NOW):
        with self.assertRaises(Refused):
            admit(e,o,now)

    def test_exact_plan_with_and_without_seed(self):
        for seed in (True,False):
            with self.subTest(seed=seed):
                e,o=fixture(seed)
                p=admit(e,o,NOW)
                self.assertTrue(p.plan_only)
                self.assertEqual(p.state.mount,"/run/mounvix-r1-lab/"+NONCE+"/state")
                self.assertEqual(p.content.raw,"/dev/mounvix-r1-content")
                self.assertEqual(p.expected.cgroup,"/sys/fs/cgroup/mounvix-r1-"+NONCE)
                self.assertEqual(p.layout.private_mode,0o700)
                self.assertEqual(p.layout.traversal_mode,0o710)
                self.assertEqual(p.layout.traversal_gid,20001)
                self.assertEqual(p.layout.child_uid,20001)
                self.assertEqual(p.layout.state_dir_mode,0o700)
                self.assertEqual(p.layout.content_dir_mode,0o500)
                self.assertEqual(p.layout.state_file_mode,0o600)
                self.assertEqual(p.layout.content_file_mode,0o400)
                self.assertEqual(p.layout.marker_mode,0o400)
                self.assertEqual((p.layout.raw_init_uid,p.layout.raw_init_gid,p.layout.raw_init_mode),(0,0,0o600))
                self.assertEqual((p.layout.raw_uid,p.layout.raw_gid,p.layout.raw_mode),(0,20001,0o440))
                self.assertEqual((p.layout.lost_found_name,p.layout.lost_found_uid,p.layout.lost_found_gid,p.layout.lost_found_mode),("lost+found",0,0,0o700))
                self.assertTrue(p.layout.lost_found_empty)
                self.assertTrue(p.layout.executable_mount_private_ro and p.layout.executable_exec_enabled
                                and p.layout.executable_no_writers and p.layout.executable_no_file_caps)

                self.assertTrue(p.layout.private_dir.endswith("/meta"))
                self.assertNotEqual(p.state.uuid,p.content.uuid)
                self.assertNotEqual(p.state.marker,p.content.marker)
                self.assertEqual([x.name for x in p.state.files],[".mounvix-volume-id","config.json","users.json","shares.json"])
                self.assertEqual([x.name for x in p.content.files],[".mounvix-volume-id","file.txt"])
                data=config_bytes(p.state,p.content)
                self.assertEqual(p.state.files[1].sha256,hashlib.sha256(data).hexdigest())
                self.assertNotIn(b'password',data)
                self.assertEqual(p.steps[-1].action,Action.VERIFY_CHILD_ACCESS)
                fmt=[i for i,x in enumerate(p.steps) if x.action is Action.INITIAL_EXT4]
                pinned=[i for i,x in enumerate(p.steps) if x.action is Action.PIN_RECHECK_BLANK]
                self.assertEqual(len(fmt),2)
                self.assertEqual(len(pinned),2)
                self.assertLess(max(pinned),min(fmt))
                for volume in (p.state,p.content):
                    seq=[x.action for x in p.steps if x.volume==volume]
                    self.assertLess(seq.index(Action.PRIVATE_RAW_NODE),seq.index(Action.INITIAL_EXT4))
                    self.assertLess(seq.index(Action.PRIVATE_RAW_NODE),seq.index(Action.PRIVATE_MOUNT))
                    self.assertLess(seq.index(Action.PRIVATE_MOUNT),seq.index(Action.VERIFY_MOUNT_SOURCE))
                    self.assertLess(seq.index(Action.VERIFY_MOUNT_SOURCE),seq.index(Action.VERIFY_LOST_FOUND))
                    self.assertLess(seq.index(Action.VERIFY_LOST_FOUND),seq.index(Action.WRITE_FIXTURE))
                    self.assertLess(seq.index(Action.REMOUNT_RO),seq.index(Action.VERIFY_RO))
                    self.assertLess(seq.index(Action.BLOCK_RO),seq.index(Action.VERIFY_RO))
                    self.assertLess(seq.index(Action.VERIFY_RO),seq.index(Action.FINAL_RAW_ACL))
                    self.assertLess(seq.index(Action.FINAL_RAW_ACL),seq.index(Action.VERIFY_FINAL))
                self.assertEqual(p.steps[-2].action,Action.VERIFY_EXECUTABLE)

                self.assertTrue(all(x.volume is None or x.volume.role in (Role.STATE,Role.CONTENT) for x in p.steps))
                m=RecordingMock(synthetic_receipts(p))
                self.assertEqual(m.simulate(p,o,NOW),"SYNTHETIC_PLAN_ONLY")
                self.assertEqual(m.seen,p.steps)
                with self.assertRaises(Refused): m.simulate(p,o,NOW)

    def test_identity_negative_matrix(self):
        e,o=fixture()
        for k,v in {
          "dmi_uuid":"00000000-0000-0000-0000-000000000000",
          "boot_id":"00000000-0000-0000-0000-000000000000",
          "instance_id":"foreign","virtualization":"lxc",
          "interfaces":("lo","eth0"),"hypervisor_no_nic_verified":False,
          "inventory_complete":False,"mounts_complete":False,"aliases_complete":False,
          "writers_complete":None,"root_verified":False,"root_disk":(8,16),
          "root_device":(8,16),"observed_ns":NOW+1,"disks":o.disks[:3],
        }.items():
            with self.subTest(k=k): self.assert_refused(e,replace(o,**{k:v}))
        self.assert_refused(e,o,NOW+5_000_000_001)
        self.assert_refused(replace(e,boot=replace(e.boot,serial="foreign")),o)
        for k,v in {"nonce":"0"*32,"dmi_uuid":"bad","boot_id":"bad",
                    "root_device":e.state.device,"state":replace(e.state,size=GIB-512),
                    "boot":replace(e.boot,size=GIB), "cidata":replace(e.cidata,size=129*1024*1024),
                    "content":replace(e.content,device=e.state.device),
                    "users":FileDigest("../evil","a"*64,3)}.items():
            with self.subTest(expected=k): self.assert_refused(replace(e,**{k:v}),o)

    def test_dedicated_instance_only_before_admission(self):
        e,o=fixture()
        dedicated="mounvix-r1-plan-"+NONCE+"-dedicated-r1"
        self.assertEqual(e.instance_id,dedicated)
        p=admit(e,replace(o,instance_id=dedicated),NOW)
        for instance in ("mounvix-r1-plan-"+NONCE,
                         "mounvix-r1-plan-"+NONCE+"-ordinary-7830-r1",
                         dedicated+"-other",dedicated+" "):
            old=replace(o,instance_id=instance)
            with self.subTest(instance=instance):
                self.assert_refused(e,old)
                m=RecordingMock(synthetic_receipts(p))
                with self.assertRaises(Refused):m.simulate(p,old,NOW)
                self.assertEqual(m.seen,())

    def test_prior_boot_transition_before_admission(self):
        e,o=fixture()
        prior="99999999-8888-7777-6666-555555555555"
        e=replace(e,prior_boot_id=prior)
        o=replace(o,boot_transition_verified=True)
        p=admit(e,o,NOW)
        self.assertEqual(p.expected.prior_boot_id,prior)
        for old_expected,old_observed in (
            (replace(e,prior_boot_id=BOOT),o),
            (replace(e,prior_boot_id=None),o),
            (replace(e,prior_boot_id="bad"),o),
            (replace(e,prior_boot_id="00000000-0000-0000-0000-000000000000"),o),
            (e,replace(o,boot_id=prior)),
            (e,replace(o,boot_transition_verified=False)),
            (e,replace(o,boot_transition_verified=1)),
            (e,replace(o,boot_transition_verified=None)),
        ):
            self.assert_refused(old_expected,old_observed)
            if old_expected==e:
                m=RecordingMock(synthetic_receipts(p))
                with self.assertRaises(Refused):m.simulate(p,old_observed,NOW)
                self.assertEqual(m.seen,())

    def test_disk_negative_matrix(self):
        e,o=fixture()
        d=o.disks[1]
        for k,v in {
            "spec":replace(d.spec,serial="foreign"),
            "qemu_verified":False,"read_only":True,"whole_disk":False,
            "raw_nodes":("/dev/sdb","/dev/disk/by-id/foo"),"partitions":((8,17),),
            "holders":("dm0",),"mounts":("/mnt/x",),"writers":(123,),
            "signatures":("ext4",),"label":"existing","zero":None
        }.items():
            with self.subTest(k=k): self.assert_refused(e,replace(o,disks=(o.disks[0],replace(d,**{k:v}),*o.disks[2:])))
        for k,v in {
            "device":(8,32),"serial":"foreign","pin":"0"*64,
            "bytes_scanned":GIB-1,"start_offset":1,"end_offset":GIB-1,
            "nonzero_bytes":1,"read_errors":1,"complete":False,
            "completed_ns":NOW+1,
        }.items():
            with self.subTest(zero=k):
                self.assert_refused(e,replace(o,disks=(o.disks[0],replace(d,zero=replace(d.zero,**{k:v})),*o.disks[2:])))
        self.assert_refused(e,replace(o,disks=(o.disks[0],replace(d,zero=replace(d.zero,completed_ns=NOW-5_000_000_001)),*o.disks[2:])))
        self.assert_refused(e,replace(o,disks=(o.disks[0],d,replace(o.disks[2],zero=replace(o.disks[2].zero,pin=d.zero.pin)),o.disks[3])))
        self.assert_refused(e,replace(o,disks=(o.disks[0],d,replace(o.disks[2],raw_nodes=d.raw_nodes),o.disks[3])))
        self.assert_refused(e,replace(o,disks=(o.disks[0],d,o.disks[2],replace(o.disks[3],read_only=False))))
        self.assert_refused(e,replace(o,disks=(o.disks[0],d,o.disks[2],replace(o.disks[3],label="other"))))

    def test_runtime_negative_matrix(self):
        e,o=fixture()
        for k,v in {"components_verified":False,"nonce_absent":False,
                     "parent_uid":20001,"parent_gid":20001,"parent_mode":0o755,
                     "cgroup_v2":False,"cgroup_parent_nondelegated":False,
                     "cgroup_absent":False,"outer_mount_ns":0,"outer_net_ns":0}.items():
            with self.subTest(k=k): self.assert_refused(e,replace(o,runtime=replace(o.runtime,**{k:v})))
        absent=replace(o.runtime,parent_exists=False,parent_uid=None,parent_gid=None,parent_mode=None)
        self.assertIsNotNone(admit(e,replace(o,runtime=absent),NOW))
        self.assert_refused(e,replace(o,runtime=replace(absent,parent_uid=0)))

    def test_mock_failure_never_runs_later_step_or_retry(self):
        e,o=fixture();p=admit(e,o,NOW);r=synthetic_receipts(p)
        for idx in (0,4,5,len(r)-1):
            with self.subTest(idx=idx):
                m=RecordingMock(r[:idx]+(replace(r[idx],verified=False),)+r[idx+1:])
                with self.assertRaises(Refused): m.simulate(p,o,NOW)
                self.assertEqual(m.seen,p.steps[:idx+1])
                with self.assertRaises(Refused): m.simulate(p,o,NOW)
        for receipts in (r[:-1],r+(r[-1],), (replace(r[0],step_digest="b"*64),)+r[1:]):
            m=RecordingMock(receipts)
            with self.assertRaises(Refused): m.simulate(p,o,NOW)
        m=RecordingMock(r)
        with self.assertRaises(Refused): m.simulate(p,replace(o,observed_ns=NOW+1),NOW+1)
        self.assertEqual(m.seen,())
        m=RecordingMock(r)
        with self.assertRaises(Refused): m.simulate(replace(p,steps=p.steps[::-1]),o,NOW)
        self.assertEqual(m.seen,())

if __name__=="__main__":
    unittest.main()
