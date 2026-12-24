"""Pure fake pre-launch snapshots. No kernel access or guest launch."""
from dataclasses import replace
import os
import socket
import stat
import unittest

from fence import Observation, Process
from guest_capture import (CaptureAdapter, CapturePolicy, HeldBaseline, FDOwners,
    BlockedSnapshot, ListenerEvidence, LeaseEvidence, PostExecInventory, PostExecSample, validate_postexec)
from guest_controller import GuestController, WatchdogWindow
from guest_launch import LaunchLifecycle, Refused, CHILD, UID, GID
from linux_observation import FDRecord, ProcSnapshot, StatMeta
from test_guest_launch import CAPTURE, CONTENT, ENDPOINT, EXEC_PROOF, PLAN, PROOF, OWNER, LEADER, VIEWS

HOLD="9"*64
IDMAP=b"         0          0 4294967295\n"
NULL=StatMeta((0,56),3,stat.S_IFCHR|0o666,0,0,1,(1,3))


def fd(n,target,meta,access,clo=False,mid=9):
    flags=access|(os.O_CLOEXEC if clo else 0)
    info=f"pos:\t0\nflags:\t{flags:o}\nmnt_id:\t{mid}\nino:\t{meta.inode}\n".encode()
    return FDRecord(n,target,info,meta,target,info,meta)


def pipe(n,ino,access,clo):
    return fd(n,f"pipe:[{ino}]".encode(),StatMeta((0,19),ino,stat.S_IFIFO|0o600,0,0,1,(0,0)),access,clo)


def sock(n,ino,clo):
    return fd(n,f"socket:[{ino}]".encode(),StatMeta((0,9),ino,stat.S_IFSOCK|0o777,0,0,1,(0,0)),os.O_RDWR,clo)


def proc(stamp,records,child):
    raw=f"{stamp.pid} (trusted) S ".encode()+b" ".join([b"0"]*18+[str(stamp.start_ticks).encode()]+[b"0"]*30)+b"\n"
    uid,gid=(UID,GID) if child else (0,0)
    status=(f"Name:\tfixture\nPid:\t{stamp.pid}\nTgid:\t{stamp.pid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
            f"Gid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t\n".encode()+
            b"".join(f"{key}:\t0000000000000000\n".encode() for key in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))+
            b"NoNewPrivs:\t1\n")
    ns=tuple(f"{k}:[{v}]".encode() for k,v in zip(("mnt","net","pid","user"),(OWNER.mount_ns,OWNER.net_ns,OWNER.pid_ns,5000)))
    cg=f"0::{PLAN.membership if child else '/init.scope'}\n".encode()
    nums=tuple(x.number for x in records)
    return ProcSnapshot(raw,raw,status,status,ns,ns,IDMAP,IDMAP,IDMAP,IDMAP,cg,cg,nums,records,nums)


EXEC=StatMeta(EXEC_PROOF.device,EXEC_PROOF.inode,stat.S_IFREG|0o550,0,GID,1,(0,0))
EXPATH=(PLAN.run_dir+"/"+CHILD).encode()
CHILD_FDS=tuple(fd(n,b"/dev/null",NULL,os.O_RDWR) for n in range(3))+(
    pipe(3,601,os.O_RDONLY,False),sock(4,ENDPOINT.child_lease_inode,False),
    sock(5,ENDPOINT.listener_inode,False),fd(13,EXPATH,EXEC,os.O_RDONLY,True,EXEC_PROOF.mount_id),
    pipe(14,602,os.O_RDONLY,True),pipe(15,603,os.O_WRONLY,True))
ROOT_FDS=(pipe(8,601,os.O_WRONLY,True),pipe(9,602,os.O_WRONLY,True),pipe(10,603,os.O_RDONLY,True),
          fd(11,EXPATH,EXEC,os.O_RDONLY,True,EXEC_PROOF.mount_id),sock(12,502,True))
PAIR=((CHILD_FDS[3],8),(CHILD_FDS[7],9),(CHILD_FDS[8],10),(CHILD_FDS[6],11))
OWNERS=tuple(FDOwners(row.meta.dev,row.meta.inode,((LEADER,row.number),(OWNER.supervisor,pn))) for row,pn in PAIR)+(
    FDOwners((0,9),ENDPOINT.child_lease_inode,((LEADER,4),)),
    FDOwners((0,9),ENDPOINT.listener_inode,((LEADER,5),)),
    FDOwners((0,9),502,((OWNER.supervisor,12),)))


def blocked_for(leader,now):
    owners=tuple(replace(x,holders=tuple((leader if who==LEADER else who,n) for who,n in x.holders)) for x in OWNERS)
    return BlockedSnapshot(PLAN,OWNER,HOLD,now,now,proc(leader,CHILD_FDS,True),
        proc(OWNER.supervisor,ROOT_FDS,False),(leader,),(leader.pid,),(OWNER.supervisor.pid,),NULL,
        LeaseEvidence(ENDPOINT.child_lease_inode,502,12,socket.AF_UNIX,socket.SOCK_SEQPACKET,OWNER.supervisor.pid,0,0,True),
        ListenerEvidence(ENDPOINT.listener_inode,socket.AF_INET,socket.SOCK_STREAM,"127.0.0.1",ENDPOINT.port,OWNER.net_ns,True),
        owners,VIEWS,EXEC_PROOF)


def postexec_for(leader,obs,now,phase,extra=()):
    rows=CHILD_FDS[:3]+(sock(7,ENDPOINT.child_lease_inode,True),)
    if phase=="live":
        rows+=(sock(8,ENDPOINT.listener_inode,True),)
    rows+=extra
    return PostExecSample(obs,PostExecInventory(PLAN,OWNER,HOLD,obs.sequence,now,now,
         proc(leader,rows,True),(leader.pid,),VIEWS,EXEC_PROOF,42,(0,88)))


class Tests(unittest.TestCase):
    def fixture(self):
        self.now=1_000_000_000
        self.stop=self.now+50_000_000_000
        # Old digest time deliberately distinct from fresh policy observation.
        self.baseline=HeldBaseline(PLAN,OWNER,HOLD,EXEC_PROOF,VIEWS,CONTENT,100,200)
        self.policy=CapturePolicy(PLAN,OWNER,HOLD,self.now,*([True]*11))
        self.watch=WatchdogWindow(PLAN.nonce,PLAN.digest,PLAN.dmi_uuid,OWNER,self.stop,self.now)
        self.sample=blocked_for(LEADER,self.now)
        self.reads=0
        def read(*_):
            self.reads+=1; return self.sample
        return CaptureAdapter(plan=PLAN,owner=OWNER,preflight=PROOF,baseline=self.baseline,
            policy=lambda:self.policy,watchdog=lambda:self.watch,read_blocked=read,clock=lambda:self.now)

    def test_prepare_old_digest_same_fresh_hold_then_single_capture(self):
        a=self.fixture()
        self.assertTrue(a.prepare()); self.assertEqual(self.reads,0)
        self.assertEqual(a(LEADER,ENDPOINT),CAPTURE)
        self.assertEqual(self.reads,1); self.assertEqual(a.baseline.completed_ns,200)
        with self.assertRaises(Refused): a(LEADER,ENDPOINT)
        self.assertEqual(self.reads,1)

    def test_no_capture_before_prepare_and_missing_policy(self):
        a=self.fixture()
        with self.assertRaises(Refused): a(LEADER,ENDPOINT)
        self.policy=replace(self.policy,namespace_policy_exact=False)
        with self.assertRaises(Refused): a.prepare()
        self.assertEqual(self.reads,0); self.assertEqual(a.state,"quarantined")

    def test_changed_baseline_or_watchdog_or_hold(self):
        for what in ("baseline","watch","hold","stale"):
            with self.subTest(what=what):
                a=self.fixture()
                if what=="baseline": a.baseline=replace(a.baseline,receipts=())
                if what=="watch": self.watch=replace(self.watch,plan_sha="a"*64)
                if what=="hold": self.policy=replace(self.policy,hold_id="f"*64)
                if what=="stale": self.now+=250_000_001
                with self.assertRaises(Refused): a.prepare()
                self.assertEqual(self.reads,0)

    def test_blocked_exact_task_ns_cgroup_and_root_creator(self):
        for changed in (
            lambda s:replace(s,child_tasks=(LEADER.pid,LEADER.pid+1)),
            lambda s:replace(s,members=(LEADER,Process(21,201))),
            lambda s:replace(s,child=replace(s.child,stat_after=s.child.stat_after.replace(b") S ",b") D "))),
            lambda s:replace(s,child=replace(s.child,cgroup_after=b"0::/unknown\n")),
            lambda s:replace(s,child=replace(s.child,namespaces_after=s.root.namespaces[:-1]+(b"user:[7000]",))),
            lambda s:replace(s,lease=replace(s.lease,child_peer_pid=LEADER.pid)),
            lambda s:replace(s,lease=replace(s.lease,parent_passcred=False)),
            lambda s:replace(s,listener=replace(s.listener,address="0.0.0.0")),
            lambda s:replace(s,owners=s.owners[:-1]),
            lambda s:replace(s,owners=(replace(s.owners[0],holders=s.owners[0].holders+((Process(21,201),5),)),)+s.owners[1:]),
        ):
            a=self.fixture(); self.assertTrue(a.prepare()); self.sample=changed(self.sample)
            with self.assertRaises(Refused): a(LEADER,ENDPOINT)
            self.assertEqual(a.state,"quarantined")

    def test_exact_fds_no_extra_or_cloexec_drift_or_wrong_pipe(self):
        variants=(CHILD_FDS+(pipe(16,606,os.O_RDONLY,True),),
                  CHILD_FDS[:3]+(pipe(3,601,os.O_WRONLY,False),)+CHILD_FDS[4:],
                  CHILD_FDS[:4]+(sock(4,ENDPOINT.child_lease_inode,True),)+CHILD_FDS[5:],
                  CHILD_FDS[:6]+(fd(13,b"/tmp/wrong",EXEC,os.O_RDONLY,True,EXEC_PROOF.mount_id),)+CHILD_FDS[7:],
                  CHILD_FDS[:-1]+(pipe(15,603,os.O_WRONLY,False),),
                  CHILD_FDS[:-1])
        for rows in variants:
            a=self.fixture(); self.assertTrue(a.prepare())
            self.sample=replace(self.sample,child=proc(LEADER,rows,True))
            with self.assertRaises(Refused): a(LEADER,ENDPOINT)
            self.assertEqual(a.state,"quarantined")

    def test_controller_requires_exact_typed_adapter_before_any_launch(self):
        class Backend:
            plan,owner,proof=PLAN,OWNER,PROOF
            def launch_blocked(self):
                raise AssertionError("must not launch")
        a=self.fixture()
        life=LaunchLifecycle(Backend(),clock=lambda:self.now)
        with self.assertRaises(Refused):
            GuestController(life=life,plan=PLAN,owner=OWNER,collect_capture=lambda *_: CAPTURE,
                            collect=lambda *_:None,watchdog=lambda:self.watch,hold_witness=lambda *_:None,
                            collect_historical=lambda *_:None,historical_watchdog=lambda *_:None,clock=lambda:self.now)
        c=GuestController(life=life,plan=PLAN,owner=OWNER,collect_capture=a,
                         collect=lambda *_:None,watchdog=lambda:self.watch,hold_witness=lambda *_:None,
                            collect_historical=lambda *_:None,historical_watchdog=lambda *_:None,clock=lambda:self.now)
        self.policy=replace(self.policy,raw_alias_inventory_complete=False)
        self.assertFalse(c.start())
        self.assertEqual(self.reads,0)
        self.assertEqual(a.state,"quarantined")

    def test_postexec_only_exact_source_roles_and_no_manifest_pipe(self):
        obs=Observation(1,1_000_000_000,OWNER,VIEWS,True,True,True,True,True,
            (LEADER,),(LEADER,),(),LEADER,CAPTURE.credentials,ENDPOINT,
            (LEADER,),(LEADER,),(LEADER,),ENDPOINT.child_lease_inode,())
        for extra in ((),(pipe(9,601,os.O_RDONLY,True),),(sock(9,999,True),),
                      (fd(9,b"/etc/shadow",EXEC,os.O_RDONLY,True,EXEC_PROOF.mount_id),)):
            a=self.fixture(); self.assertTrue(a.prepare()); a(LEADER,ENDPOINT)
            sample=postexec_for(LEADER,obs,self.now,"live",extra)
            if extra:
                with self.assertRaises(Refused): validate_postexec(a,sample,"live")
                self.assertEqual(a.state,"quarantined")
            else:
                self.assertIs(validate_postexec(a,sample,"live"),obs)

    def test_changed_hold_after_fork_no_capture(self):
        a=self.fixture(); self.assertTrue(a.prepare())
        self.policy=replace(self.policy,hold_id="f"*64)
        with self.assertRaises(Refused): a(LEADER,ENDPOINT)
        self.assertEqual(self.reads,0)


if __name__=="__main__":
    unittest.main()
