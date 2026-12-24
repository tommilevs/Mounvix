import ast
import hashlib
import pathlib
import sys
import unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"r1-guest-provision-fixture"))
from ordinary_seed import SOURCE_LIST,SOURCE_MANIFEST_SHA,_render,_source_rows,build_seed
from ordinary_inline import _encode,Payload
from ordinary import OrdinaryPlan
from ordinary_boot_gate import BootExpectation
from bootstrap import Refused

class SeedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base=pathlib.Path(__file__).resolve().parent
        cls.sources={}
        for name,_,sha in SOURCE_LIST:
            folder=base.parent/"r1-guest-provision-fixture" if name in ("provision","inventory") else base
            raw=(folder/(name+".py")).read_bytes()
            # Test checkout line ending normalization only. Public generator
            # requires exact Git blob bytes; absent/mutated files refuse.
            if hashlib.sha256(raw).hexdigest()!=sha:raw=raw.replace(b"\r\n",b"\n")
            cls.sources[name]=raw

    def setUp(self):
        plan=OrdinaryPlan("1"*32,"12345678-1234-1234-1234-123456789abc",
                          "12345678-1234-1234-1234-123456789abd","a"*64)
        self.e=BootExpectation(plan,"b"*64,64<<20)
        raw=b"tiny inert fixture, not executable"
        self.payload=_encode(raw,len(raw),hashlib.sha256(raw).hexdigest())

    def test_exact_source_tiny_deterministic_syntax_only(self):
        a=_render(self.e,self.sources,self.payload)
        b=_render(self.e,self.sources,self.payload)
        self.assertEqual(a,b)
        self.assertEqual(set(a.files),{"meta-data","network-config","user-data"})
        self.assertEqual(a.source_manifest_sha256,SOURCE_MANIFEST_SHA)
        data=a.files["user-data"]
        self.assertTrue(data.startswith(b"#!/bin/sh\nexec /usr/bin/python3 -I -B -S"))
        code=data.split(b"\n",2)[2].removesuffix(b"MOUNVIX_ORDINARY_PY\n")
        tree=ast.parse(code)
        # Syntax and fixed gate ordering only; never execute guest script.
        fn=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=="_guest_main")
        calls=fn.body[0].body
        self.assertEqual(calls[0].value.func.id,"_gate")
        self.assertEqual(calls[1].value.func.id,"_load_reviewed")
        self.assertIn(self.e.plan.instance_id.encode(),a.files["meta-data"])

    def test_reject_mutated_source_or_payload(self):
        bad=dict(self.sources);bad["ordinary_executor"]+=b"\n"
        with self.assertRaises(Refused):_source_rows(bad)
        bad=dict(self.sources);bad["unexpected"]=b"x"
        with self.assertRaises(Refused):_source_rows(bad)
        with self.assertRaises(Refused):_render(self.e,self.sources,Payload(b"'''\n",1,"a"*64))
        with self.assertRaises(Refused):build_seed(self.e,self.sources,b"tiny non-artifact")

if __name__=="__main__":unittest.main()
