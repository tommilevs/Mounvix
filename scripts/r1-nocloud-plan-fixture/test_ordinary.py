import unittest
import hashlib
import json
from ordinary import *

class OrdinaryTests(unittest.TestCase):
    def setUp(self):
        self.p=OrdinaryPlan("1"*32,"12345678-1234-1234-1234-123456789abc",
                            "12345678-1234-1234-1234-123456789abd","a"*64)
        self.host="b"*64
        self.f={"version":1,"phase":"ordinary-7830-r1","nonce":self.p.nonce,"dmi_uuid":self.p.dmi_uuid,
          "boot_id":"12345678-1234-1234-1234-123456789abe","prior_boot_id":self.p.prior_boot_id,
          "instance_id":self.p.instance_id,"plan_sha256":self.p.sha256,
          "artifact_sha256":ARTIFACT_SHA,"artifact_size":ARTIFACT_SIZE,"workload_sha256":WORKLOAD_SHA,
          "host_attestation_sha256":self.host,"authority":"unavailable","throughput":"not_measured",
          "status":"ORDINARY_RUNTIME_ONLY","exit_code":0,"steps":list(STEPS),"candidate_pid":100,
          "candidate_starttick":123,"socket_inode":111,"clk_tck":100,"elapsed_ms":500,
          "memory_total_kib":2000000,"memory_available_kib":1500000,"online_cpus":2,
          "before":{"rss_kib":13300,"hwm_kib":13300,"threads":7,"user_ticks":13,"system_ticks":0},
          "after":{"rss_kib":14900,"hwm_kib":14900,"threads":7,"user_ticks":25,"system_ticks":0}}

    def frame(self):
        return PREFIX+canonical(dict(self.f,receipt_sha256=hashlib.sha256(PREFIX+canonical(self.f)).hexdigest()))+b"\n"

    def test_inert_generation(self):
        a=generate(self.p); b=generate(self.p)
        self.assertEqual(a,b); self.assertEqual(set(a),{"plan.json","config.json","workload.json"})
        cfg=json.loads(a["config.json"]); plan=json.loads(a["plan.json"])
        self.assertTrue(cfg["host_capacity_sampling_disabled"])
        self.assertEqual(cfg["roots"],[{"name":"fixture","path":self.p.directory+"/root","read_only":True}])
        self.assertEqual(plan["adapter"],"MISSING_HOLD")
        self.assertEqual(plan["expected_disks"][0]["size"],8*GIB)
        self.assertTrue(plan["optical"]["readonly"])
        self.assertNotIn("user-data",a)

    def test_receipt_is_not_authority(self):
        self.assertEqual(parse_runtime(b"boot\n"+self.frame(),self.p,self.host)["admission"],"MISSING_ADAPTER_HOLD")

    def test_reject_stale_identity_and_claims(self):
        for k,v in (("boot_id",self.p.prior_boot_id),("instance_id","old"),("host_attestation_sha256","c"*64),
                    ("artifact_size",1),("authority","granted"),("throughput","measured"),("steps",[]),
                    ("exit_code",False),("elapsed_ms",24001),("clk_tck",0),("online_cpus",True)):
            with self.subTest(k=k):
                old=self.f[k];self.f[k]=v
                with self.assertRaises(Refused):parse_runtime(self.frame(),self.p,self.host)
                self.f[k]=old

    def test_reject_truncation_duplicate_regression(self):
        frame=self.frame()
        for bad in (frame[:-1],frame+frame,b"x"+frame,frame.replace(b'"version":1',b'"version":1,"version":1')):
            with self.assertRaises(Refused):parse_runtime(bad,self.p,self.host)
        self.f["after"]["user_ticks"]=12
        with self.assertRaises(Refused):parse_runtime(self.frame(),self.p,self.host)

    def test_reject_invalid_plan(self):
        with self.assertRaises(Refused):generate(OrdinaryPlan("0"*32,self.p.dmi_uuid,self.p.prior_boot_id,"a"*64))

if __name__=="__main__":unittest.main()
