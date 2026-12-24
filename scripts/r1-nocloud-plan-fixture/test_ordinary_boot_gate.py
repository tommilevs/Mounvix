import sys
import pathlib
import unittest
from dataclasses import replace
import hashlib

# Sibling reviewed metadata parser as dependency; no guest/live entrypoint.
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"r1-guest-provision-fixture"))
from test_inventory import Fake,NONCE,DMI,BOOT
from provision import Refused as InventoryRefused
from bootstrap import Refused
from ordinary import OrdinaryPlan,ARTIFACT_SHA,ARTIFACT_SIZE,WORKLOAD_SHA
from ordinary_boot_gate import BootExpectation,inspect_metadata
from ordinary_workload_receipt import *

class GateTests(unittest.TestCase):
    def setUp(self):
        plan=OrdinaryPlan(NONCE,DMI,"12345678-1234-1234-1234-123456789abc","a"*64)
        self.e=BootExpectation(plan,"b"*64,2<<20)
        self.f=Fake()
        self.f.identity_values["instance"]=plan.instance_id
        self.f.block["sr0"]["device/serial"]="mvr1i-"+NONCE[:12]+"\n"

    def test_exact_boot_metadata(self):
        facts=inspect_metadata(self.e,self.f)
        self.assertEqual(facts.root_device,(8,1))
        self.assertEqual(facts.boot_device,(8,0))
        self.assertEqual(facts.boot_id,BOOT)
        self.assertGreaterEqual(self.f.calls.count("block_names"),2)

    def test_missing_optical_serial_is_explicit_not_authority(self):
        self.f.block["sr0"].pop("device/serial")
        self.assertEqual(inspect_metadata(self.e,self.f).guest_optical_serial,"unavailable")
    def test_empty_loop_only(self):
        def loop(f):
            f.entries.append("loop0")
            f.block["loop0"]={"dev":"7:0\n","size":"0\n","ro":"0\n"}
            f.links["loop0"]="../../devices/virtual/block/loop0"
            f.hold["loop0"]=()
        loop(self.f)
        self.assertEqual(inspect_metadata(self.e,self.f).empty_loop_devices,(("loop0",(7,0)),))
        for mutate in (
            lambda f:f.block["loop0"].update(size="1\n"),
            lambda f:f.block["loop0"].update({"loop/backing_file":"/x\n"}),
            lambda f:f.hold.update(loop0=("dm-0",)),
            lambda f:setattr(f,"mounts",f.mounts+"38 36 7:0 / /x ro - ext4 /dev/loop0 ro\n")):
            self.setUp();loop(self.f);mutate(self.f)
            with self.assertRaises((Refused,InventoryRefused)):inspect_metadata(self.e,self.f)
    def test_identity_precedes_metadata(self):
        self.f.identity_values["boot_id"]=self.e.plan.prior_boot_id+"\n"
        with self.assertRaises((Refused,InventoryRefused)):inspect_metadata(self.e,self.f)
        self.assertNotIn("block_names",self.f.calls)

    def test_fail_closed_topology(self):
        for mutate in (
            lambda f:f.entries.append("nvme0n1"),
            lambda f:f.block["sda"].update({"device/serial":"wrong\n"}),
            lambda f:f.block["sr0"].update({"device/serial":"wrong\n"}),
            lambda f:f.block["sr0"].update(ro="0\n"),
            lambda f:setattr(f,"mounts",f.mounts.replace("rw,relatime","rw,noexec")),
            lambda f:setattr(f,"mounts",f.mounts+"38 36 8:16 / /elsewhere rw - ext4 /dev/sdb rw\n"),
            lambda f:setattr(f,"mounts",f.mounts+"38 36 0:44 / /var/tmp rw - tmpfs tmpfs rw\n"),
            lambda f:setattr(f,"label","../../sdb")):
            self.setUp()
            mutate(self.f)
            with self.assertRaises((Refused,InventoryRefused)):inspect_metadata(self.e,self.f)

    def test_receipt_transport_specific(self):
        p=self.e.plan
        f={"version":1,"status":"WORKLOAD_ONLY","exit_code":0,"nonce":p.nonce,"dmi_uuid":p.dmi_uuid,
           "boot_id":BOOT,"prior_boot_id":p.prior_boot_id,"instance_id":p.instance_id,
           "expectation_sha256":expected_digest(self.e),"artifact_sha256":ARTIFACT_SHA,"artifact_size":ARTIFACT_SIZE,
           "workload_sha256":INLINE_WORKLOAD_SHA,"host_attestation_sha256":self.e.host_attestation_sha256,
           "root_mount_digest":"c"*64,"block_digest":"d"*64,"guest_optical_serial":"unavailable","empty_loop_count":0,"authority":"unavailable","throughput":"not_measured",
           "steps":list(STEPS),"candidate_pid":100,"candidate_starttick":123,"socket_inode":111,"clk_tck":100,
           "elapsed_ms":500,"candidate_lifetime_ms":1000,"memory_total_kib":2000000,"memory_available_kib":1500000,"online_cpus":2,
           "before":{"rss_kib":13000,"hwm_kib":13000,"threads":7,"user_ticks":13,"system_ticks":0},
           "after":{"rss_kib":14900,"hwm_kib":14900,"threads":7,"user_ticks":25,"system_ticks":0}}
        def frame():
            return PREFIX+canonical(dict(f,receipt_sha256=hashlib.sha256(PREFIX+canonical(f)).hexdigest()))+b"\n"
        self.assertIn("requires_live_adapter",parse_workload(frame(),self.e)["acceptance"])
        for k,v in (("status","ORDINARY_RUNTIME_ONLY"),("boot_id",p.prior_boot_id),
                    ("steps",[]),("authority","granted"),("elapsed_ms",24001)):
            old=f[k];f[k]=v
            with self.assertRaises(Refused):parse_workload(frame(),self.e)
            f[k]=old
        with self.assertRaises(Refused):parse_workload(frame()+frame(),self.e)

if __name__=="__main__":unittest.main()
