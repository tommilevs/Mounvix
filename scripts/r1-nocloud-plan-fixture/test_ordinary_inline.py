import base64
import hashlib
import unittest
from dataclasses import replace
from ordinary_inline import *
from ordinary_inline import _encode,_decode

class InlineTests(unittest.TestCase):
    def setUp(self):
        self.raw=b"synthetic codec fixture, never an executable"*9
        self.sha=hashlib.sha256(self.raw).hexdigest()
        self.p=_encode(self.raw,len(self.raw),self.sha)
        self.plan=OrdinaryPlan("1"*32,"12345678-1234-1234-1234-123456789abc",
                               "12345678-1234-1234-1234-123456789abd","a"*64)
        self.obs=GuestIdentity(self.plan.dmi_uuid,"12345678-1234-1234-1234-123456789abe",
                               self.plan.instance_id,"QEMU",("lo",),772)

    def test_roundtrip_deterministic(self):
        self.assertEqual(self.p,_encode(self.raw,len(self.raw),self.sha))
        self.assertEqual(_decode(self.p,len(self.raw),self.sha),self.raw)

    def test_reject_corruption_trailing_members_and_excess_expansion(self):
        packed=base64.b64decode(self.p.encoded)
        def wrap(data):
            enc=base64.b64encode(data)
            return b"\n".join(enc[i:i+LINE] for i in range(0,len(enc),LINE))+b"\n"
        for e in (self.p.encoded[:-1],b" "+self.p.encoded,wrap(packed+b"x"),wrap(packed+packed),
                  wrap(packed[:-1]),wrap(packed[:15]+bytes([packed[15]^1])+packed[16:])):
            with self.assertRaises(Refused):_decode(replace(self.p,encoded=e),len(self.raw),self.sha)
        with self.assertRaises(Refused):
            _decode(replace(self.p,raw_size=1),1,self.sha)

    def test_identity_before_artifact(self):
        self.assertEqual(identity_gate(self.plan,self.obs),self.obs.boot_id)
        for o in (replace(self.obs,boot_id=self.plan.prior_boot_id),replace(self.obs,instance_id="old"),
                  replace(self.obs,interfaces=("eth0","lo")),replace(self.obs,vendor="other"),
                  replace(self.obs,dmi_uuid="x"),replace(self.obs,loopback_type=1)):
            with self.assertRaisesRegex(Refused,"guest identity refused"):decoded_artifact(self.plan,o,None)

    def test_no_arbitrary_artifact_or_runner(self):
        with self.assertRaises(Refused):encode_artifact(self.raw)
        with self.assertRaises(Refused):decoded_artifact(self.plan,self.obs,self.p)
        out=transport_plan(self.plan)
        self.assertEqual(set(out),{"transport.json"})
        self.assertIn(b"MISSING_HOLD",out["transport.json"])

if __name__=="__main__":unittest.main()
