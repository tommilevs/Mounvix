from dataclasses import replace
import unittest
from ordinary_process_plan import *
from ordinary import OrdinaryPlan
from bootstrap import Refused

class ProcessPlanTests(unittest.TestCase):
    def setUp(self):
        p=OrdinaryPlan("1"*32,"12345678-1234-1234-1234-123456789abc","12345678-1234-1234-1234-123456789abd","a"*64)
        self.e=BootExpectation(p,"b"*64,64<<20)
        self.f=RootFacts("12345678-1234-1234-1234-123456789abe",(8,0),(8,1),36,"c"*64,"d"*64,"b"*64,"unavailable")
    def test_fixed_recipe(self):
        r=recipe(self.e)
        self.assertEqual(r.adapter,"MISSING_HOLD")
        self.assertIn("--no-new-privs",r.argv)
        self.assertIn("--bounding-set=-all",r.argv)
        self.assertIn("--kill-after=3s",r.argv)
        self.assertEqual(r.argv[-1],"127.0.0.1:49283")
        self.assertEqual(dict(r.environment)["GOMAXPROCS"],"1")
    def test_privilege_status(self):
        raw="Uid: 20001 20001 20001 20001\nGid: 20001 20001 20001 20001\nGroups:\n"
        raw+="".join(k+": 0000000000000000\n" for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
        raw+="NoNewPrivs: 1\nVmRSS: 13500 kB\nVmHWM: 14000 kB\nThreads: 7\n"
        self.assertEqual(privilege_status(raw)["rss_kib"],13500)
        for bad in (raw.replace("Groups:","Groups: 20001"),raw.replace("NoNewPrivs: 1","NoNewPrivs: 0"),
                    raw.replace("CapBnd: 0000000000000000","CapBnd: 0000000000000001"),raw+"Uid: 0\n"):
            with self.assertRaises(Refused):privilege_status(bad)
    def test_cleanup_refuses_unknowns(self):
        root=Entry((),"directory",0,20001,0o710,3,(8,1),36,1)
        data=Entry(("data",),"directory",20001,20001,0o700,2,(8,1),36,2)
        file=Entry(("data","users.json"),"file",20001,20001,0o600,1,(8,1),36,3)
        self.assertEqual(cleanup_order(self.f,(root,data,file)),(file,data,root))
        for bad in (replace(file,mount_id=37),replace(file,links=2),replace(file,kind="symlink"),
                    replace(file,path=("unknown",)),replace(file,device=(8,16)),replace(file,inode=2)):
            with self.assertRaises(Refused):cleanup_order(self.f,(root,data,bad))
        with self.assertRaises(Refused):cleanup_order(self.f,(root,file))

if __name__=="__main__":unittest.main()
