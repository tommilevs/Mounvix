from dataclasses import replace
import ast
import hashlib
import json
import subprocess
import unittest

from bootstrap import (CASE,GIB,GUEST_SOURCE,MAX_CAPTURE,PREFIX,Manifest,Refused,
                       build_seed,canonical,parse_receipt)

NONCE="1234567890abcdef1234567890abcdef"
DMI="11111111-2222-3333-4444-555555555555"
BOOT="66666666-7777-8888-9999-aaaaaaaaaaaa"
MANIFEST=Manifest(NONCE,DMI)


def guest():
    # Definitions only. Never invoke main/LiveReader or guest shell payload.
    scope={"__name__":"inert_fake_fixture"}
    exec(compile(GUEST_SOURCE,"<inert-bootstrap-definitions>","exec"),scope)
    return scope


class Fake:
    def __init__(self):
        self.data={"dmi":DMI+"\n","boot":BOOT+"\n","vendor":"QEMU\n",
                   "instance":MANIFEST.instance_id,
                   "lo_type":"772\n",
                   "memory":"MemTotal:       2048000 kB\nMemFree:          10000 kB\nMemAvailable:     1500000 kB\n",
                   "uptime":"12.34 20.00\n","cpus":"0-1\n"}
        self.ifaces=("lo",); self.calls=[]
    def read(self,key):
        self.calls.append(key)
        if key not in self.data: raise OSError("fake absent")
        return self.data[key]
    def interfaces(self):
        self.calls.append("interfaces");return self.ifaces


def collect(f):
    return guest()["collect"](MANIFEST.fields(),MANIFEST.sha256,f)


def reframe(fields):
    f=dict(fields)
    f.pop("receipt_sha256",None)
    f["receipt_sha256"]=hashlib.sha256(PREFIX+canonical(f)).hexdigest()
    return PREFIX+canonical(f)+b"\n"


class BootstrapTests(unittest.TestCase):
    def test_seed_deterministic_exact_manifest_and_inert_syntax(self):
        s=build_seed(MANIFEST)
        self.assertEqual(s.files,build_seed(MANIFEST).files)
        self.assertEqual(set(s.files),{"meta-data","user-data","network-config"})
        self.assertEqual(s.manifest_sha256,MANIFEST.sha256)
        self.assertEqual(json.loads(s.files["meta-data"])["instance-id"],MANIFEST.instance_id)
        self.assertEqual(s.files["network-config"],b"version: 1\nconfig: []\n")
        disks=MANIFEST.fields()["expected_disks"]
        self.assertEqual([x["size"] for x in disks],[8*GIB,GIB,GIB])
        self.assertEqual([x["serial"] for x in disks],["mvr1b-"+NONCE[:12],"mvr1s-"+NONCE[:12],"mvr1c-"+NONCE[:12]])
        self.assertEqual(MANIFEST.fields()["seed_label"],"CIDATA")
        raw=s.files["user-data"].decode("ascii")
        self.assertTrue(raw.startswith("#!/bin/sh\n"))
        self.assertIn("exec /usr/bin/python3 -I -B -S -",raw)
        # Syntax-check only, never shell execution or main invocation.
        p=subprocess.run(["sh","-n"],input=s.files["user-data"],capture_output=True,timeout=5)
        self.assertEqual(p.returncode,0,p.stderr)
        code=raw.split("<<'MOUNVIX_R1_BOOTSTRAP_PY'\n",1)[1].rsplit("MOUNVIX_R1_BOOTSTRAP_PY\n",1)[0]
        ast.parse(code)
        self.assertNotIn("subprocess",code)
        self.assertNotIn("mkfs",code)
        self.assertNotIn("/sys/class/block",code)
        self.assertNotIn("/dev/mounvix-",code)

    def test_fake_success_metrics_and_exact_receipt(self):
        f=Fake();code,line=collect(f)
        self.assertEqual(code,0)
        r=parse_receipt(b"boot log\n"+line,MANIFEST)
        self.assertTrue(r.bootstrap_only)
        self.assertEqual(r.boot_id,BOOT)
        self.assertEqual((r.memory_total_kib,r.memory_available_kib,r.uptime_ms,r.online_cpus),
                         (2048000,1500000,12340,2))
        fields=json.loads(line[len(PREFIX):])
        self.assertEqual(fields["disk_inventory"],"not_performed")
        self.assertEqual(fields["hypervisor_no_nic"],"unproven")
        self.assertEqual(fields["authority"],"unavailable")
        self.assertEqual(parse_receipt(line.replace(b"\n",b"\r\n"),MANIFEST).line,line)
        self.assertGreaterEqual(f.calls.count("dmi"),2)
        self.assertLess(f.calls.index("dmi"),f.calls.index("memory"))

    def test_identity_failures_no_receipt(self):
        for key,val in (("dmi","other\n"),("boot","0"*8+"-0000-0000-0000-000000000000\n"),
                        ("vendor","Other\n"),("instance","wrong")):
            f=Fake();f.data[key]=val
            with self.subTest(key=key):
                self.assertIsNone(collect(f))
                self.assertNotIn("memory",f.calls)
        class Drift(Fake):
            def read(self,key):
                if key=="boot" and self.calls.count("boot")>=1:return DMI+"\n"
                return super().read(key)
        self.assertIsNone(collect(Drift()))
        class NetDrift(Fake):
            def interfaces(self):
                if self.calls.count("interfaces")>=1:return ("lo","eth0")
                return super().interfaces()
        self.assertIsNone(collect(NetDrift()))

    def test_matched_refusals_resource_and_interface(self):
        for f,reason in ((Fake(),"guest_interface"),(Fake(),"resource_metadata")):
            if reason=="guest_interface": f.ifaces=("lo","eth0")
            else:f.data["memory"]="MemTotal: 10 kB\nMemAvailable: 100 kB\n"
            code,line=collect(f);self.assertEqual(code,78)
            r=parse_receipt(line,MANIFEST);self.assertFalse(r.bootstrap_only)
            self.assertEqual(r.reason,reason)
            self.assertEqual((r.memory_total_kib,r.memory_available_kib,r.uptime_ms,r.online_cpus),(None,None,None,None))
        for key,val in (("memory","MemTotal: 100 kB\nMemTotal: 100 kB\nMemAvailable: 1 kB\n"),
                        ("uptime","NaN 20.00\n"),("uptime","9999999999.99 1.00\n"),
                        ("cpus","0-3,2-5\n"),("cpus","0-255\n"),("cpus","0-0\n"),
                        ("cpus","01\n")):
            with self.subTest(key=key,value=val):
                f=Fake();f.data[key]=val
                self.assertEqual(parse_receipt(collect(f)[1],MANIFEST).reason,"resource_metadata")

    def test_parser_refuses_extra_changed_or_malformed(self):
        line=collect(Fake())[1]
        fields=json.loads(line[len(PREFIX):])
        for capture in (b"",line[:-1],line+line,b"noise "+line,
                        b"x"*MAX_CAPTURE+line,line.replace(b'"version":1',b'"version":1,"version":1'),
                        line.replace(b'"exit_code":0',b'"exit_code":false'),
                        line.replace(b'"status":',b'"status": '),
                        line.replace(b'"online_cpus":2',b'"online_cpus":NaN')):
            with self.subTest(length=len(capture)):
                with self.assertRaises(Refused):parse_receipt(capture,MANIFEST)
        for key,val in (("nonce","a"*32),("dmi_uuid",BOOT),("boot_id","invalid"),
                        ("manifest_sha256","c"*64),("status","PASS"),("exit_code",True),
                        ("authority","available"),("disk_inventory","verified"),
                        ("hypervisor_no_nic","verified"),("memory_available_kib",999999999),
                        ("memory_total_kib",True),("uptime_ms",-1),("online_cpus",0),
                        ("reason","unexpected"),("guest_interfaces","eth0"),
                        ("extra",1)):
            with self.subTest(key=key):
                with self.assertRaises(Refused):parse_receipt(reframe({**fields,key:val}),MANIFEST)
        with self.assertRaises(Refused):parse_receipt(line,Manifest("a"*32,DMI))
        for m in (Manifest("0"*32,DMI),Manifest(NONCE,"bad"),Manifest("ABC",DMI)):
            with self.assertRaises(Refused):build_seed(m)


if __name__=="__main__":
    unittest.main()
