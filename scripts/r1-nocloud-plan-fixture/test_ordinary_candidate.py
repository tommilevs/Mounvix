import ast
import pathlib
import sys
import unittest
from types import SimpleNamespace
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"r1-guest-provision-fixture"))
from ordinary_candidate import parse_stat,listener_rows,SELFTEST_CODE,_uids,all_tcp_rows,port_unused,socket_scope
from ordinary_executor import _receipt
from ordinary_cleanup import approved_generated_entry
from ordinary import OrdinaryPlan
from ordinary_boot_gate import BootExpectation,RootFacts
from ordinary_workload_receipt import parse_workload
from bootstrap import Refused

class CandidateTests(unittest.TestCase):
    def test_selftest_code_syntax_only(self):
        tree=ast.parse(SELFTEST_CODE)
        self.assertIn("SIG_IGN",SELFTEST_CODE)
        self.assertIn("time.sleep(8)",SELFTEST_CODE)
        self.assertIsNotNone(tree)

    def test_proc_stat_counter_indexes(self):
        values=["S","100","100","100","0","0","0","0","0","0","0",
                "13","0","0","0","20","19","7","0","12345","0","0"]
        row="101 (mounvix-server) "+" ".join(values)+"\n"
        s=parse_stat(row,101)
        self.assertEqual((s.parent,s.pgrp,s.session,s.starttick,s.nice,s.user_ticks,s.system_ticks),(100,100,100,12345,19,13,0))
        for bad in (row.replace(") S",") Z"),row.replace("101 (","102 ("),row[:-1]):
            with self.assertRaises(Refused):parse_stat(bad,101)

    def test_listener_fixed_port(self):
        h="  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        row="0: 0100007F:C083 00000000:0000 0A 00000000:00000000 00:00000000 00000000 20001 0 12345\n"
        self.assertEqual(listener_rows(h+row,h),((4,"0100007F:C083",12345),))
        self.assertEqual(listener_rows(h+row.replace("0A","06"),h),())
        self.assertEqual(listener_rows(h+row.replace("0100007F","00000000"),h),((4,"00000000:C083",12345),))
        with self.assertRaises(Refused):listener_rows(h+"bad\n",h)
        self.assertEqual(_uids("Name: example\nUid: 20001 20001 20001 20001\n"),(20001,)*4)
        with self.assertRaises(Refused):_uids("Uid: 0\n")

    def test_full_port_and_socket_scope(self):
        h="  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        listen="0: 0100007F:C083 00000000:0000 0A 00000000:00000000 00:00000000 00000000 20001 0 12345\n"
        accepted="1: 0100007F:C083 0100007F:ABCD 01 00000000:00000000 00:00000000 00000000 20001 0 12346\n"
        remote="2: 0100007F:ABCD 0100007F:C083 06 00000000:00000000 00:00000000 00000000 0 0 0\n"
        self.assertTrue(port_unused(h,h))
        self.assertFalse(port_unused(h+remote,h))
        rows=all_tcp_rows(h+listen+accepted,h)
        socket_scope(rows,{12345,12346},12345)
        for sockets,badrows in (({12345,999},rows),({12345,12346},all_tcp_rows(h+listen+accepted.replace("0100007F:ABCD","0200007F:ABCD"),h)),
                               ({12345,12346},all_tcp_rows(h+listen+accepted.replace("01 0000","0A 0000"),h))):
            with self.assertRaises(Refused):socket_scope(badrows,sockets,12345)

    def test_generated_scope(self):
        self.assertTrue(approved_generated_entry(("data","plugins"),"directory"))
        self.assertTrue(approved_generated_entry(("data","users.json"),"file"))
        for path,kind in ((("root","x"),"file"),(("data","unknown"),"file"),
                          (("data","plugins","x"),"file"),(("data","host-capacity-rollup.json"),"file")):
            with self.assertRaises(Refused):approved_generated_entry(path,kind)

    def test_receipt_actual_shape_from_fake_observations(self):
        p=OrdinaryPlan("1"*32,"12345678-1234-1234-1234-123456789abc",
                       "12345678-1234-1234-1234-123456789abd","a"*64)
        e=BootExpectation(p,"b"*64,64<<20)
        facts=RootFacts("12345678-1234-1234-1234-123456789abe",(8,0),(8,1),36,
                        "c"*64,"d"*64,"b"*64,"unavailable")
        c=SimpleNamespace(pid=101,starttick=12345,inode=12345)
        before={"rss_kib":13000,"hwm_kib":13000,"threads":7,"user_ticks":13,"system_ticks":0}
        after=dict(before,rss_kib=14000,hwm_kib=14000,user_ticks=25)
        line=_receipt(e,facts,c,before,after,500,2000,(2000000,1500000,100,2))
        self.assertIn("requires_live_adapter",parse_workload(line,e)["acceptance"])
        bad=_receipt(e,facts,c,before,after,500,100,(2000000,1500000,100,2))
        with self.assertRaises(Refused):parse_workload(bad,e)

if __name__=="__main__":unittest.main()
