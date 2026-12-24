import hashlib
import pathlib
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"r1-guest-provision-fixture"))
from test_inventory import Fake,NONCE,DMI,BOOT
from provision import Refused as InventoryRefused
import ordinary_diagnostic as d
from bootstrap import Refused,canonical

def pg80(serial):
    b=serial.encode("ascii")
    return bytes((0,0x80))+len(b).to_bytes(2,"big")+b

class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.e=d.DiagnosticExpectation(NONCE,DMI,"12345678-1234-1234-1234-123456789abc",
                                       "a"*64,"b"*64,"c"*64,None,"d"*64,2<<20)
        self.f=Fake()
        self.f.identity_values["instance"]=self.e.instance_id
        self.f.block["sr0"]["device/serial"]="mvr1i-"+NONCE[:12]+"\n"
        self.f.vpd={n:pg80("mvr1"+r+"-"+NONCE[:12]) for n,r in (("sda","b"),("sdb","s"),("sdc","c"))}
        self.f.vpd_pg80=lambda name:self.f.vpd.get(name)
        self.t=d.Trace()

    def hold(self):
        try:d.probe_metadata(self.e,self.f,self.t)
        except (Refused,InventoryRefused,OSError) as exc:
            line=d._receipt(self.e,self.t,exc)
            return None if line is None else d.parse_diagnostic(line,self.e)
        self.fail("expected diagnostic refusal")

    def test_exact_metadata_fake_and_diagnostic_only_shape(self):
        f=d.probe_metadata(self.e,self.f,self.t)
        self.assertEqual(f.root_device,(8,1))
        self.assertEqual(self.t.observed["vpd_match_count"],3)
        self.assertTrue(self.t.observed["vpd_boot_exact"])
        self.t.observed.update(owned_path_absent=True,glibc_compatible=True,native_tools_verified=6)
        self.t.enter("diagnostic_complete")
        line=d._receipt(self.e,self.t)
        receipt=d.parse_diagnostic(line,self.e)
        self.assertEqual(receipt["status"],"DIAGNOSTIC_ONLY")
        self.assertNotIn(b"WORKLOAD_ONLY",line)

    def test_address_mismatch_no_marker_no_blocks(self):
        self.f.identity_values["instance"]="old"
        self.assertIsNone(self.hold())
        self.assertNotIn("block_names",self.f.calls)

    def test_boot_or_lo_failure_identity_unavailable(self):
        self.f.identity_values["boot_id"]=self.e.prior_success_boot_id+"\n"
        r=self.hold()
        self.assertEqual(r["status"],"HOLD")
        self.assertIn(b'"identity":"unavailable"',r["observations"])
        self.assertIn(b'"observed_boot_id":null',r["observations"])
        self.assertNotIn("block_names",self.f.calls)

    def test_missing_text_serial_exact_cached_vpd_is_not_gate_success(self):
        for n in ("sda","sdb","sdc"):self.f.block[n].pop("device/serial")
        facts=d.probe_metadata(self.e,self.f,self.t)
        self.assertEqual(facts.root_device,(8,1))
        self.assertEqual(self.t.primary_stage,"metadata_serials")
        self.t.observed.update(owned_path_absent=True,glibc_compatible=True,native_tools_verified=6)
        self.t.enter("diagnostic_complete")
        r=d.parse_diagnostic(d._receipt(self.e,self.t),self.e)
        self.assertEqual(r["status"],"HOLD")
        self.assertIn(b'"stage":"metadata_serials"',r["observations"])
        self.assertIn(b'"association":"cached_vpd_observation_only"',r["observations"])
        self.assertIn(b'"observation_stage":"diagnostic_complete"',r["observations"])
        self.assertIn(b'"serial_missing_count":3',r["observations"])
        self.assertIn(b'"vpd_match_count":3',r["observations"])
        self.assertIn(b'"vpd_boot_exact":true',r["observations"])
        self.assertIn(b'"vpd_state_exact":true',r["observations"])
        self.assertIn(b'"vpd_content_exact":true',r["observations"])

    def test_vpd_primary_hold_preserves_downstream_failure(self):
        self.f.block["sda"].pop("device/serial")
        self.f.block["sr0"]["ro"]="0\n"
        r=self.hold()
        self.assertIn(b'"stage":"metadata_serials"',r["observations"])
        self.assertIn(b'"observation_stage":"metadata_optical"',r["observations"])
        self.assertIn(b'"optical_ro":false',r["observations"])
        self.assertIn(b'"observation_category":"refused"',r["observations"])

    def test_malformed_and_ambiguous_vpd(self):
        for bad in (b"",b"\x00\x80\x00\x08abc",b"\x00\x83\x00\x01a",b"\x01\x80\x00\x01a",b"\x00\x80\x00\x01\xff"):
            with self.assertRaises(Refused):d.parse_vpd_pg80(bad)
        self.assertEqual(d.parse_vpd_pg80(pg80("mvr1b-"+NONCE[:12])),"mvr1b-"+NONCE[:12])
        self.f.block["sda"].pop("device/serial")
        self.f.vpd["sda"]=self.f.vpd["sdb"]
        r=self.hold()
        self.assertIn(b'"vpd_ambiguous":true',r["observations"])
        self.assertIn(b'"vpd_state_exact":false',r["observations"])

    def test_optical_ro_failure_is_fixed_stage(self):
        self.f.block["sr0"]["ro"]="0\n"
        r=self.hold()
        self.assertIn(b'"stage":"metadata_optical"',r["observations"])
        self.assertIn(b'"optical_ro":false',r["observations"])

    def test_unknown_type_refused_before_extra_metadata(self):
        self.f.entries.append("nvme0n1")
        r=self.hold()
        self.assertIn(b'"stage":"metadata_entries"',r["observations"])
        self.assertIn(b'"unknown_count":1',r["observations"])
        self.assertNotIn("block_field",self.f.calls)

    def test_fake_live_early_hold_emits_no_success_or_raw_message(self):
        self.f.block["sda"].pop("device/serial")
        self.f.vpd.pop("sda")
        emitted=[]
        with (patch.object(d,"DiagnosticReader",lambda:self.f),patch.object(d,"_emit",lambda line,code:emitted.append((line,code))),
              patch.object(d.os,"geteuid",return_value=0),patch.object(d.os,"getegid",return_value=0)):
            self.assertEqual(d.run_live(self.e),78)
        self.assertEqual(len(emitted),1)
        self.assertEqual(emitted[0][1],78)
        self.assertTrue(emitted[0][0].startswith(d.HOLD_PREFIX))
        self.assertNotIn(b"ordinary physical serial metadata refused",emitted[0][0])
        self.assertNotIn(b"/sys/",emitted[0][0])

    def test_fake_live_nonroot_no_reader_or_marker(self):
        with (patch.object(d.os,"geteuid",return_value=1000),patch.object(d.os,"getegid",return_value=1000),
              patch.object(d,"DiagnosticReader",side_effect=AssertionError("reader forbidden")) as reader,
              patch.object(d,"_emit",side_effect=AssertionError("serial forbidden")) as emit):
            self.assertEqual(d.run_live(self.e),78)
            reader.assert_not_called();emit.assert_not_called()

    def test_address_change_clears_previous_observations(self):
        d.probe_metadata(self.e,self.f,self.t)
        self.f.ifaces=("eth0","lo")
        try:d.probe_metadata(self.e,self.f,self.t)
        except Refused as exc:
            line=d._receipt(self.e,self.t,exc)
            r=d.parse_diagnostic(line,self.e)
            self.assertIn(b'"stage":"loader_boot"',r["observations"])
            self.assertIn(b'"identity":"unavailable"',r["observations"])
            self.assertTrue(all(v is None for v in self.t.observed.values()))
        else:self.fail("expected boot/lo gate failure")

    def test_parser_refuses_workload_duplicate_and_invalid_shape(self):
        self.f.block["sda"].pop("device/serial")
        self.f.vpd.pop("sda")
        try:d.probe_metadata(self.e,self.f,self.t)
        except Refused as exc:line=d._receipt(self.e,self.t,exc)
        with self.assertRaises(Refused):d.parse_diagnostic(line+line,self.e)
        with self.assertRaises(Refused):d.parse_diagnostic(b"MOUNVIX_R1_INLINE_WORKLOAD_V1 {}\n"+line,self.e)
        with self.assertRaises(Refused):d.parse_diagnostic(line[:-1],self.e)

if __name__=="__main__":unittest.main()
