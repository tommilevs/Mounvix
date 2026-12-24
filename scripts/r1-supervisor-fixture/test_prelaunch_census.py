from dataclasses import replace
import stat
import unittest

from guest_task_census import (TaskFD, TaskContext, TaskRow, TaskInventory, MetadataCensus,
    MappedFile, parse_file_maps, special_owners)
from prelaunch_census import PrelaunchCensusReceipt, analyze_prelaunch
from test_census_fixture import synthetic_test_census
from test_baseline_receipt import fixture, NOW
from fence import Process
from linux_observation import StatMeta, PidStamp

class Tests(unittest.TestCase):
    def test_exact_census_and_raw_fd_alias_by_rdev(self):
        spec,final=fixture()
        c=synthetic_test_census(spec,NOW)
        out=analyze_prelaunch(spec,c)
        self.assertEqual(out.pins,spec.pins)
        outer=c.before.rows[0]
        v=spec.volumes[0].volume
        alias=TaskFD(12,b"/different/path",StatMeta((0,88),123,stat.S_IFBLK|0o440,0,20001,1,v.device),0,99)
        bad=replace(outer,fds=outer.fds+(alias,))
        inv=replace(c.before,rows=(bad,*c.before.rows[1:]))
        with self.assertRaises(ValueError): analyze_prelaunch(spec,replace(c,before=inv,after=inv))

    def test_foreign_protected_fd_mapping_task_namespace_and_churn(self):
        spec,final=fixture(); c=synthetic_test_census(spec,NOW)
        outer=c.before.rows[0]; v=spec.volumes[0].volume
        foreign=TaskFD(8,b"/deleted-file (deleted)",StatMeta(v.device,99,stat.S_IFREG|0o600,20001,20001,1,(0,0)),2,77)
        cases=(replace(outer,fds=(foreign,)),
               replace(outer,context=replace(outer.context,mappings=(MappedFile(v.device,99,b"rw-s"),))),
               replace(outer,context=replace(outer.context,mappings=(MappedFile(v.raw_node_fs,999,b"rw-s"),))),
               replace(outer,context=replace(outer.context,parent_pid=spec.owner.supervisor.pid)),
               replace(outer,context=replace(outer.context,namespaces=(spec.owner.mount_ns,*outer.context.namespaces[1:]))),
               replace(outer,context=replace(outer.context,mounts=outer.context.mounts+
                   f"90 1 {v.device[0]}:{v.device[1]} / /other ro - ext4 /dev/alias ro\n".encode())))
        for bad in cases:
            inv=replace(c.before,rows=(bad,*c.before.rows[1:]))
            with self.assertRaises(ValueError): analyze_prelaunch(spec,replace(c,before=inv,after=inv))
        with self.assertRaises(ValueError): analyze_prelaunch(spec,replace(c,after=replace(c.after,rows=c.after.rows[:-1])))

    def test_full_shared_walk_nonleader_raw_fd_and_unknowns(self):
        from contextlib import contextmanager
        from guest_task_census import scan_task_fds
        from guest_observation_reader import Budget
        from test_linux_observation import statline,statusline,IDMAP
        spec,final=fixture(); original=synthetic_test_census(spec,NOW)
        outer=original.before.rows[0]
        leader=PidStamp(33,303); tid=PidStamp(34,304)
        def ctx(task):
            raw=statusline(task.pid).replace(f"Tgid:\t{task.pid}\n".encode(),b"Tgid:\t33\n")
            from linux_observation import parse_status
            return replace(outer.context,status=parse_status(raw),parent_pid=1)
        v=spec.volumes[0].volume
        alias=TaskFD(9,b"/dev/other-alias",StatMeta((0,98),333,stat.S_IFBLK|0o440,0,20001,1,v.device),0,99)
        class FakeIO:
            def __init__(self,alias_on=False,unavailable=False,churn=False):
                self.rows=original.before.rows+(TaskRow(leader,leader,(),ctx(leader)),
                    TaskRow(leader,tid,(alias,) if alias_on else (),ctx(tid)))
                self.unavailable,self.churn=unavailable,churn
                self.census_calls=0
            @contextmanager
            def proc(self,b): yield ("proc",)
            @contextmanager
            def sub(self,parent,name,b): yield parent+(name,)
            def pids(self,proc,b):
                self.census_calls+=1
                return (1,spec.owner.supervisor.pid,33,99) if self.churn and self.census_calls>=3 else (1,spec.owner.supervisor.pid,33)
            def row(self,path):
                pid=int(path[1]); task=int(path[3]) if len(path)>3 else pid
                return next(r for r in self.rows if r.leader.pid==pid and r.task.pid==task)
            def names(self,path,limit,b):
                if path[-1]=="task": return tuple(str(r.task.pid) for r in self.rows if r.leader.pid==int(path[1]))
                if path[-1]=="fd": return tuple(str(fd.number) for fd in self.row(path).fds)
                raise AssertionError(path)
            def fd(self,path,name):
                return next(x for x in self.row(path).fds if x.number==int(name))
            def read(self,path,name,limit,b):
                r=self.row(path)
                if name=="stat":
                    return statline(r.task.pid,r.task.start_ticks).replace(b") S 0 ",f") S {r.context.parent_pid} ".encode())
                if name=="status":
                    return statusline(r.task.pid).replace(f"Tgid:\t{r.task.pid}\n".encode(),f"Tgid:\t{r.leader.pid}\n".encode())
                if name in ("uid_map","gid_map"): return IDMAP
                if name=="cgroup": return ("0::"+r.context.cgroup+"\n").encode()
                if name=="mountinfo": return r.context.mounts
                if name=="maps": return b""
                if path[-1]=="fdinfo":
                    fd=self.fd(path,name)
                    if self.unavailable and r.task.pid==34: raise PermissionError("fixture unreadable fdinfo")
                    return f"pos:\t0\nflags:\t{fd.flags:o}\nmnt_id:\t{fd.mount_id}\nino:\t{fd.meta.inode}\n".encode()
                raise AssertionError((path,name))
            def link(self,path,name,b):
                if path[-1]=="ns":
                    i=("mnt","net","pid","user").index(name)
                    return f"{name}:[{self.row(path).context.namespaces[i]}]".encode()
                return self.fd(path,name).target
            def stat(self,path,name,b): return self.fd(path,name).meta
        c=scan_task_fds(FakeIO(),spec.owner,None,Budget(lambda:NOW),full=True)
        self.assertEqual(len(c.before.rows),4)
        self.assertEqual(c.before,c.after)
        analyze_prelaunch(spec,c)
        c=scan_task_fds(FakeIO(alias_on=True),spec.owner,None,Budget(lambda:NOW),full=True)
        self.assertEqual(c.before.rows[-1].task.pid,34)
        self.assertEqual(c.before.rows[-1].fds,(alias,))
        with self.assertRaises(ValueError): analyze_prelaunch(spec,c)
        with self.assertRaises(PermissionError): scan_task_fds(FakeIO(alias_on=True,unavailable=True),spec.owner,None,Budget(lambda:NOW),full=True)
        with self.assertRaises((ValueError,StopIteration)): scan_task_fds(FakeIO(churn=True),spec.owner,None,Budget(lambda:NOW),full=True)

    def test_required_typed_local_receipt_and_external_authority_before_live_gate(self):
        from unittest.mock import patch
        from prelaunch_census import PrelaunchCensusCollector,_CensusBudget
        from test_baseline_receipt import make_admitter,Clock
        spec,final=fixture(); c=Clock(); a=make_admitter(spec,final,c)()
        a.checked(spec,final,c.now)
        a.require_current(c.now)
        with self.assertRaises(ValueError): a.require_current(c.now+250_000_001)
        for bad in (None,replace(a.census,sequence=2),
                    replace(a.census,authority=replace(a.census.authority,proc_visibility_complete=False)),
                    replace(a.census,private_raws_after=())):
            with self.assertRaises(ValueError): replace(a,census=bad).checked(spec,final,c.now)
        reader=PrelaunchCensusCollector(spec,final)
        with patch.object(reader,"_now",return_value=c.now),patch.object(reader._reader,"_platform_check") as gate:
            for bad in (None,replace(a.census.authority,host_admission=False),
                        replace(a.census.authority,unopened_raw_alias_policy_exact=False)):
                with self.assertRaises(ValueError): reader.collect(1,bad)
            gate.assert_not_called()
        budget=_CensusBudget(c,a.census.authority)
        c.now=a.census.authority.valid_until_ns+1
        with self.assertRaises(ValueError): budget.check()

    def test_maps_parser_no_content_and_strict_unknown(self):
        rows=parse_file_maps(b"1000-2000 rw-s 00000000 fc:01 123 /deleted (deleted)\n"
                             b"2000-3000 rw-p 00000000 00:00 0 [heap]\n")
        self.assertEqual(rows,(MappedFile((252,1),123,b"rw-s"),))
        for bad in (b"not a map\n",b"2000-1000 rw-s 0 fc:01 1 /x\n",b"1000-2000 rw-s 0 invalid 1 /x\n"):
            with self.assertRaises(ValueError): parse_file_maps(bad)
