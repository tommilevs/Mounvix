"""Only fake kernel metadata; no actual guest/root/device reads or mutation."""
from dataclasses import replace
from unittest.mock import patch
from contextlib import ExitStack
import os
import socket
import stat
import struct
from types import SimpleNamespace
import unittest

import guest_blocked_readonly as g
from fence import Process
from guest_capture import CaptureAdapter, CapturePolicy, HeldBaseline, FDOwners
from guest_controller import WatchdogWindow
from guest_launch import Refused
from test_guest_launch import CAPTURE, CONTENT, ENDPOINT, EXEC_PROOF, LEADER, OWNER, PLAN, PROOF, VIEWS
from test_guest_capture import HOLD, blocked_for, CHILD_FDS, ROOT_FDS, NULL

NOW=1_000_000_000
STOP=NOW+50_000_000_000


class Fixture:
    def __init__(self):
        self.now=NOW
        self.baseline=HeldBaseline(PLAN,OWNER,HOLD,EXEC_PROOF,VIEWS,CONTENT,100,200)
        self.spec=g.BlockedReadSpec(PLAN,OWNER,PROOF,self.baseline,STOP)
        self.policy=CapturePolicy(PLAN,OWNER,HOLD,self.now,*([True]*11)) # explicit fake only
        self.watch=WatchdogWindow(PLAN.nonce,PLAN.digest,PLAN.dmi_uuid,OWNER,STOP,self.now)
        self.volumes=g.BlockedVolumeWitness(PLAN,OWNER,HOLD,self.now,VIEWS,EXEC_PROOF)
        self.blocked=blocked_for(LEADER,self.now)
        self.origin=g.SocketOriginWitness(PLAN,OWNER,HOLD,self.now,self.blocked.lease)
        self.reader=g.LinuxBlockedReader(self.spec,clock=lambda:self.now)
        self.events=[]
        self.foreign=False; self.drift=False; self.listener=False
        self.proc_calls=0
    def kwargs(self):
        return dict(policy=self.policy,watchdog=self.watch,volumes=self.volumes,origin=self.origin)
    def methods(self,stack):
        def event(name,value=None):
            def call(*args,**kwargs): self.events.append(name); return value
            return call
        def proc(stamp,b):
            self.events.append(("proc",stamp)); self.proc_calls+=1
            if stamp==LEADER:
                child=self.blocked.child
                if self.drift and self.proc_calls==3:
                    row=child.fds[-1]
                    child=replace(child,fds=child.fds[:-1]+(replace(row,target=b"pipe:[999]",target_after=b"pipe:[999]"),))
                return child,(LEADER.pid,)
            return self.blocked.root,(OWNER.supervisor.pid,)
        def scan(*args):
            self.events.append("scan")
            if self.foreign:
                x=self.blocked.owners[0]
                return (replace(x,holders=x.holders+((Process(33,303),9),)),)+self.blocked.owners[1:]
            return self.blocked.owners
        def tables(*args):
            self.events.append("tables")
            listeners=() if self.listener else ((ENDPOINT.listener_inode,"127.0.0.1",ENDPOINT.port),)
            return listeners,(),{ENDPOINT.child_lease_inode:(5,3),self.origin.lease.parent_inode:(5,3)}
        for name,value in (("_gate",event("gate")),("_cgroup",event("cgroup")),("_proc",proc),
                           ("_parent_socket",event("parent")),("_scan_owners",scan),("_tables",tables),("_null",event("null",NULL))):
            stack.enter_context(patch.object(self.reader,name,side_effect=value))


class CollectorTests(unittest.TestCase):
    def test_exact_typed_sample_and_capture_adapter_fake_kernel_only(self):
        f=Fixture()
        with ExitStack() as stack:
            f.methods(stack)
            sample=f.reader.collect(LEADER,ENDPOINT,**f.kwargs())
        self.assertEqual(f.events[0],"gate")
        self.assertEqual(f.events[-1],"gate")
        self.assertEqual(f.events.count("scan"),1)
        self.assertEqual(f.events.count("parent"),2)
        self.assertEqual(f.proc_calls,4)
        self.assertIsNone(f.reader._active)
        a=CaptureAdapter(plan=PLAN,owner=OWNER,preflight=PROOF,baseline=f.baseline,
            policy=lambda:f.policy,watchdog=lambda:f.watch,read_blocked=lambda *_:sample,clock=lambda:f.now)
        self.assertTrue(a.prepare()); self.assertEqual(a(LEADER,ENDPOINT),CAPTURE)

    def test_missing_external_current_proof_no_runtime_reads(self):
        for what in ("policy","watchdog","volume","origin"):
            f=Fixture()
            if what=="policy": f.policy=replace(f.policy,task_inventory_complete=False)
            if what=="watchdog": f.watch=replace(f.watch,stop_ns=STOP+1)
            if what=="volume": f.volumes=replace(f.volumes,observed_ns=NOW-g.MAX_AGE_NS-1)
            if what=="origin": f.origin=replace(f.origin,hold_id="f"*64)
            with patch.object(f.reader,"_gate") as gate, self.assertRaises((Refused,ValueError)):
                f.reader.collect(LEADER,ENDPOINT,**f.kwargs())
            gate.assert_not_called(); self.assertIsNone(f.reader._active)

    def test_foreign_holder_drift_or_listener_absence_never_capture(self):
        for what in ("foreign","drift","listener","creator"):
            f=Fixture()
            if what=="creator": f.origin=replace(f.origin,lease=replace(f.origin.lease,child_peer_pid=LEADER.pid))
            else: setattr(f,what,True)
            with ExitStack() as stack:
                f.methods(stack)
                with self.assertRaises((Refused,ValueError)):
                    f.reader.collect(LEADER,ENDPOINT,**f.kwargs())
            self.assertIsNone(f.reader._active)
            if what=="creator": self.assertNotIn("parent",f.events)

    def test_original_child_socket_creator_actual_getter_contract_mock_only(self):
        class Peer:
            family=socket.AF_UNIX
            def __init__(self,fd,passcred,pid):
                self.fd,self.passcred,self.pid=fd,passcred,pid
            def fileno(self): return self.fd
            def getsockname(self): return ""
            def getpeername(self): return ""
            def getsockopt(self,level,opt,*_):
                assert level==socket.SOL_SOCKET
                if opt==socket.SO_DOMAIN: return socket.AF_UNIX
                if opt==socket.SO_TYPE: return socket.SOCK_SEQPACKET
                if opt==socket.SO_PASSCRED: return self.passcred
                if opt==socket.SO_PEERCRED: return struct.pack("=iII",self.pid,0,0)
                raise AssertionError(opt)
        for wrong in (None,"creator","passcred"):
            f=Fixture()
            parent=Peer(12,0 if wrong=="passcred" else 1,OWNER.supervisor.pid)
            child=Peer(4,0,LEADER.pid if wrong=="creator" else OWNER.supervisor.pid)
            def meta(fd):
                return SimpleNamespace(st_dev=os.makedev(0,9),st_ino=502 if fd==12 else ENDPOINT.child_lease_inode,
                    st_mode=stat.S_IFSOCK|0o777,st_uid=0,st_gid=0,st_nlink=1,st_rdev=0)
            with patch.object(f.reader,"_gate") as gate,patch.object(g.socket,"socket",Peer), \
                 patch.object(g.os,"fstat",side_effect=meta):
                if wrong:
                    with self.assertRaises((Refused,ValueError)):
                        f.reader.observe_socket_origin(parent,child,policy=f.policy,watchdog=f.watch,volumes=f.volumes)
                else:
                    origin=f.reader.observe_socket_origin(parent,child,policy=f.policy,watchdog=f.watch,volumes=f.volumes)
                    self.assertEqual(origin,f.origin)
                    self.assertEqual(gate.call_count,2)

    def test_parent_existing_fd_getters_only_and_exact_identity(self):
        f=Fixture()
        b=g.Budget(lambda:f.now,STOP); f.reader._active=b
        row=next(x for x in f.blocked.root.fds if x.number==f.origin.lease.parent_fd)
        m=row.meta
        st=SimpleNamespace(st_dev=os.makedev(*m.dev),st_ino=m.inode,st_mode=m.mode,
                           st_uid=m.uid,st_gid=m.gid,st_nlink=m.nlink,st_rdev=os.makedev(*m.rdev))
        def getter(fd,key,size,budget):
            self.assertEqual(fd,row.number)
            if key==socket.SO_PEERCRED:
                return struct.pack("=iII",OWNER.supervisor.pid,0,0)
            return struct.pack("=i",{socket.SO_DOMAIN:socket.AF_UNIX,socket.SO_TYPE:socket.SOCK_SEQPACKET,
                                     socket.SO_PASSCRED:1}[key])
        with patch.object(f.reader,"_socket_opt",side_effect=getter) as read, \
             patch.object(g.os,"fstat",return_value=st) as meta,patch.object(g.socket,"fromfd") as duplicate:
            f.reader._parent_socket(f.blocked.root,f.origin.lease,b)
            self.assertEqual(read.call_count,4)
            self.assertEqual(meta.call_count,2); duplicate.assert_not_called()

    def test_budget_expiry_and_clock_regression_refuse(self):
        for later in (NOW+g.MAX_AGE_NS+1,NOW-1,STOP):
            ticks=iter((NOW,later))
            b=g.Budget(lambda:next(ticks),STOP)
            with self.assertRaises(Refused): b.check()

    def test_old_local_bootstrap_phase_before_proc_paths(self):
        f=Fixture()
        b=g.Budget(lambda:f.now,STOP)
        with patch.object(g,"_guest_strings",return_value=(PLAN.dmi_uuid,PLAN.boot_id,"mounvix-r1-plan-"+PLAN.nonce)), \
             patch.object(f.reader,"_open_dir") as op:
            with self.assertRaises(Refused): f.reader._gate(b)
            op.assert_not_called()


class TaskScanTests(unittest.TestCase):
    """Actual scan algorithm, fake directory FD tree and metadata only."""
    def setup_tree(self,f,*,unavailable=False,churn=False):
        root=OWNER.supervisor.pid; child=LEADER.pid; foreign=33
        pids=(1,root,child,foreign)
        tasks={1:(1,),root:(root,),child:(child,),foreign:(foreign,34)}
        ticks={1:1,root:OWNER.supervisor.start_ticks,child:LEADER.start_ticks,foreign:303,34:304}
        # Nonleader task 34 has an exact child lease FD; not visible by
        # scanning TGID leader only. All other fake task FDs empty.
        rows={(child,child):tuple(CHILD_FDS), (root,root):tuple(ROOT_FDS),
              (foreign,34):(replace(CHILD_FDS[4],number=9),)}
        counts={}
        def subdir(fd,name,b):
            path=fd+(name,)
            if unavailable and path==("proc","1","task","1","fd"):
                raise PermissionError("fake unreadable kernel task fd")
            return path
        def names(fd,limit,b):
            if fd[-1]=="task":
                pid=int(fd[-2]); counts[pid]=counts.get(pid,0)+1
                if churn and pid==foreign and counts[pid]>=3: return tuple(str(x) for x in tasks[pid]+(35,))
                return tuple(str(x) for x in tasks[pid])
            if fd[-1]=="fd":
                pid,tid=int(fd[1]),int(fd[3])
                return tuple(str(x.number) for x in rows.get((pid,tid),()))
            raise AssertionError(fd)
        def read(fd,name,limit,b):
            assert name=="stat"
            tid=int(fd[-1])
            return f"{tid} (fake) S ".encode()+b" ".join([b"0"]*18+[str(ticks[tid]).encode()]+[b"0"]*30)+b"\n"
        def rec(fd,name):
            pid,tid=int(fd[1]),int(fd[3])
            return next(x for x in rows.get((pid,tid),()) if x.number==int(name))
        b=g.Budget(lambda:f.now,STOP); f.reader._active=b
        return b,ExitStack(),dict(_open_dir=lambda components,b:tuple(components),_subdir=subdir,
            _pids=lambda proc,b:pids,_names=names,_read_at=read,
            _link=lambda fd,name,b:rec(fd,name).target,
            _stat=lambda fd,name,b,**kw:rec(fd,name).meta)
    def scan(self,f,**options):
        b,stack,methods=self.setup_tree(f,**options)
        with stack:
            for n,fn in methods.items(): stack.enter_context(patch.object(f.reader,n,side_effect=fn))
            stack.enter_context(patch.object(g.os,"close"))
            keys=g.special_keys(f.blocked.child,f.blocked.root,f.origin.lease)
            return f.reader._scan_owners(keys,LEADER,b)
    def test_nonleader_task_fd_holder_detected_not_skipped(self):
        f=Fixture()
        owners=self.scan(f)
        lease=next(x for x in owners if x.inode==ENDPOINT.child_lease_inode)
        self.assertIn((Process(33,303),9),lease.holders)
        self.assertIn((LEADER,4),lease.holders)
    def test_unavailable_kernel_task_or_churn_is_hold(self):
        for options in ({"unavailable":True},{"churn":True}):
            f=Fixture()
            with self.assertRaises((Refused,ValueError,PermissionError)):
                self.scan(f,**options)


if __name__=="__main__":
    unittest.main()
