import ast
import hashlib
import pathlib
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"r1-guest-provision-fixture"))
from ordinary_diagnostic import DiagnosticExpectation,parse_diagnostic,COUNT_KEYS,BOOL_KEYS,ENUM_KEYS
import ordinary_diagnostic_seed as g
from bootstrap import Refused

class DiagnosticSeedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base=pathlib.Path(__file__).resolve().parent
        cls.sources={}
        for name,_,sha in g.SOURCE_LIST:
            folder=base.parent/"r1-guest-provision-fixture" if name in ("provision","inventory") else base
            raw=(folder/(name+".py")).read_bytes()
            if hashlib.sha256(raw).hexdigest()!=sha:raw=raw.replace(b"\r\n",b"\n")
            cls.sources[name]=raw
    def setUp(self):
        self.e=DiagnosticExpectation("1"*32,"12345678-1234-1234-1234-123456789abc",
           "12345678-1234-1234-1234-123456789abd","a"*64,"b"*64,"c"*64,None,"d"*64,4<<20)

    def test_exact_source_deterministic_no_artifact_or_application_executor(self):
        a=g.build_seed(self.e,self.sources);b=g.build_seed(self.e,self.sources)
        self.assertEqual(a,b);self.assertEqual(set(a.files),{"meta-data","network-config","user-data"})
        self.assertEqual(a.expectation_sha256,self.e.sha256)
        self.assertNotIn("ordinary_executor",self.sources)
        self.assertNotIn("ordinary_candidate",self.sources)
        self.assertNotIn("ordinary_http",self.sources)
        self.assertLessEqual(len(a.files["user-data"]),1<<20)
        code=a.files["user-data"].split(b"\n",2)[2].removesuffix(b"MOUNVIX_DIAGNOSTIC_PY\n")
        tree=ast.parse(code)
        self.assertIsInstance(tree.body[-1],ast.If)

    def test_early_loader_hold_shape_and_no_raw_error(self):
        # Definitions only, no guest main or actual read/write.
        ns={"__name__":"test_diagnostic_loader"}
        exec(compile(g.LOADER,"<diagnostic-loader-definitions>","exec"),ns)
        e=dict(self.e.fields(),expectation_sha256=self.e.sha256,source_manifest_sha256=g.SOURCE_MANIFEST_SHA)
        keys=COUNT_KEYS+BOOL_KEYS+tuple(ENUM_KEYS)
        line=ns["_early_line"](e,"loader_boot",None,ValueError("private secret /some/path"),keys)
        r=parse_diagnostic(line,self.e)
        self.assertEqual(r["status"],"HOLD")
        self.assertIn(b'"identity":"unavailable"',r["observations"])
        self.assertNotIn(b"secret",line);self.assertNotIn(b"/some/path",line)
        boot="12345678-1234-1234-1234-123456789abe"
        line=ns["_early_line"](e,"loader_source_init",boot,RuntimeError("secret"),keys)
        self.assertIn(b'"identity":"verified"',parse_diagnostic(line,self.e)["observations"])

    def test_bad_source_refused(self):
        bad=dict(self.sources);bad["ordinary_diagnostic"]+=b"\n"
        with self.assertRaises(Refused):g.build_seed(self.e,bad)
        bad=dict(self.sources);bad["ordinary_executor"]=b"x"
        with self.assertRaises(Refused):g.build_seed(self.e,bad)

if __name__=="__main__":unittest.main()
