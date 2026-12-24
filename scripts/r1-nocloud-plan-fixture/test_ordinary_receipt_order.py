"""Regression: no successful serial marker before all exact cleanup closes."""
import pathlib
import sys
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"r1-guest-provision-fixture"))
import ordinary_executor as ex
from ordinary import OrdinaryPlan
from ordinary_boot_gate import BootExpectation,RootFacts

class ReceiptOrderTests(unittest.TestCase):
    def exercise(self,fail=None):
        p=OrdinaryPlan("1"*32,"12345678-1234-1234-1234-123456789abc",
                       "12345678-1234-1234-1234-123456789abd","a"*64)
        expectation=BootExpectation(p,"b"*64,64<<20)
        facts=RootFacts("12345678-1234-1234-1234-123456789abe",(8,0),(8,1),36,
                        "c"*64,"d"*64,"b"*64,"unavailable")
        events=[]
        def closed(name):
            events.append(name)
            if fail==name:raise OSError("synthetic close failure")
        class Pin:
            def __init__(self,e):self.facts=facts
            def __enter__(self):return self
            def __exit__(self,*args):closed("root")
        class Pins:
            def __init__(self,pin):pass
            def prepare(self):pass
            def close(self):closed("pins")
        class Tree:
            def __init__(self,pin):self.root_fd=1;self.started=False;self.selftest_active=False
            def prepare(self,payload):pass
            def close(self):closed("tree")
        class Candidate:
            def __init__(self,t,p):
                self.tree=t;self.pid=101;self.starttick=12345;self.inode=12345
                self.started_at=time.monotonic()-1
            def start(self):self.tree.started=True
            def prove(self):return True
            def snapshot(self):return {"rss_kib":13000,"hwm_kib":13000,"threads":7,"user_ticks":13,"system_ticks":0}
            def graceful_stop(self):return True
            def close(self):closed("candidate")
        def fake_workload(adapter,secret):
            return adapter.snapshot(),adapter.snapshot()
        def fake_serial(line):
            self.assertTrue(line.startswith(b"MOUNVIX_R1_INLINE_WORKLOAD_V1 "))
            events.append("serial")
        with patch.multiple(ex,RootPin=Pin,NativePins=Pins,OwnedTree=Tree,Candidate=Candidate,
                            no_uid_processes=lambda:True,history_absent=lambda t:True,
                            LoopbackHTTP=lambda p,s,h:SimpleNamespace(snapshot=s),
                            workload=fake_workload,_guest_resources=lambda:(2000000,1500000,100,2),
                            _log_ok=lambda t:None,cleanup_after_exit=lambda t,c:True,
                            inspect_metadata=lambda e,r:facts,OrdinaryMetadataReader=lambda:None,
                            _serial=fake_serial),patch.object(ex.os,"umask"),patch.object(ex.resource,"setrlimit"):
            if fail:
                with self.assertRaises(OSError):ex.run(expectation,None)
            else:self.assertEqual(ex.run(expectation,None),0)
        return events

    def test_marker_after_every_close(self):
        self.assertEqual(self.exercise(),["candidate","tree","pins","root","serial"])

    def test_any_close_failure_suppresses_marker_and_attempts_other_closes(self):
        for fail in ("candidate","tree","pins","root"):
            with self.subTest(fail=fail):
                self.assertEqual(self.exercise(fail),["candidate","tree","pins","root"])

if __name__=="__main__":unittest.main()
