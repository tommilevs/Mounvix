"""Pure mocked launcher tests; no actual root/VM/namespace/device/signal."""
from dataclasses import replace
import hashlib
import json
import errno
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

import guest_launch as g
from fence import Capture, ContentReceipt, Credentials, Endpoint, EligibilityReceipt, Owner, Process, Volume, VolumeView

NONCE = "a" * 32
DMI = "12345678-1234-1234-1234-123456789abc"
BOOT = "abcdef12-1234-5678-9876-123456789abc"
PRIOR_BOOT = "a1234567-4321-8765-6789-abcdef123456"
PARENT = Process(10, 100)
LEADER = Process(20, 200)
OWNER = Owner(BOOT, PARENT, 1000, 1001, 1002, 999, 998, (0, 31), 128)
CREDS = Credentials(g.UID, g.GID, (), (0, 0, 0, 0, 0), True)
ENDPOINT = Endpoint(500, 49100, "127.0.0.1", OWNER.net_ns, 501)
KEY = b"k" * 32


def plan_object():
    roots = []
    for index, role in enumerate(("state", "content"), 1):
        roots.append(dict(mount_point=f"{g.ROOT}/{NONCE}/{role}",
                          raw_path=f"/dev/mounvix-r1-{role}",
                          uuid=f"{index}"*8+"-" + f"{index}"*4+"-" + f"{index}"*4+"-" + f"{index}"*4+"-" + f"{index}"*12,
                          marker=str(index)*32, dev=[252,index], size=32 << 20))
    return dict(version=1, case_id=g.CASE, nonce=NONCE, dmi_uuid=DMI, boot_id=BOOT,
                prior_boot_id=PRIOR_BOOT, instance_id="mounvix-r1-plan-"+NONCE+"-dedicated-r1", binary_sha="b"*64,
                binary_size=8310944, volumes=roots)


def plan_from(obj):
    raw = json.dumps(obj).encode("ascii")
    return g.checked_plan(raw, hashlib.sha256(raw).hexdigest(), NONCE)


PLAN = plan_from(plan_object())
VOLUMES = tuple(Volume(v.mount_point, v.uuid, v.marker, 40+i, v.dev, 2, 12,
                       (0, 56), 17+i, v.raw_path) for i,v in enumerate(PLAN.volumes))
VIEWS = tuple(VolumeView(v, True, True, True, True, (v.mount_id,), (), (v.raw_path,), "") for v in VOLUMES)
CONTENT = tuple(ContentReceipt(v.dev, v.size, "c"*64, "d"*64) for v in PLAN.volumes)
LOCAL = g.LocalIdentity(DMI, BOOT, PLAN.instance_id, OWNER, True, True, True)
EXEC_PROOF = g.ExecutableProof(80,(0,77),123,PLAN.binary_sha,PLAN.binary_size,True)
PROOF = g.Preflight(OWNER, VIEWS, CONTENT, True, True, True, True, True, True, 1_000_000_000, EXEC_PROOF, PRIOR_BOOT, True)
CAPTURE = Capture(OWNER, LEADER, CREDS, ENDPOINT, VOLUMES, CONTENT)


def fixture_observer(proof=PROOF):
    # Explicit fake independent evidence, inert actual reader; never runs
    # guest metadata or kernel operations in these launcher unit tests.
    from guest_capture import HeldBaseline, CapturePolicy
    from guest_controller import WatchdogWindow
    from guest_blocked_readonly import BlockedReadSpec, LinuxBlockedReader, BlockedVolumeWitness
    from guest_observer_binding import BlockedObserverBinding
    from fence import HoldWitness
    now=1_000_000_000; stop=now+50_000_000_000; hold="9"*64
    baseline=HeldBaseline(PLAN,OWNER,hold,EXEC_PROOF,VIEWS,CONTENT,100,200)
    reader=LinuxBlockedReader(BlockedReadSpec(PLAN,OWNER,proof,baseline,stop),clock=lambda:now)
    policy=lambda:CapturePolicy(PLAN,OWNER,hold,now,*([True]*11))
    watchdog=lambda:WatchdogWindow(PLAN.nonce,PLAN.digest,PLAN.dmi_uuid,OWNER,stop,now)
    volumes=lambda:BlockedVolumeWitness(PLAN,OWNER,hold,now,VIEWS,EXEC_PROOF)
    witness=lambda gen:HoldWitness(gen,now,now+250_000_000,gen.baseline_started_ns,True,True,True,True)
    return BlockedObserverBinding(reader=reader,policy=policy,watchdog=watchdog,volumes=volumes,hold_witness=witness)


class AdmissionTests(unittest.TestCase):
    def test_exact_plan_and_manifest_go_shape(self):
        self.assertTrue(g.admit(PLAN, LOCAL, PROOF, now_ns=1_000_000_000))
        self.assertEqual(PLAN.run_dir, f"{g.ROOT}/{NONCE}")
        self.assertEqual(PLAN.membership, "/mounvix-r1-"+NONCE)
        import base64
        raw = g.manifest_bytes(PLAN, PARENT.pid, KEY, b"cert-fixture", b"key-fixture")
        obj = json.loads(raw)
        self.assertEqual(tuple(obj), ("version","binding","supervisor_pid","lease_key","tls_certificate","tls_private_key"))
        self.assertEqual(obj["binding"], {"state": PLAN.volumes[0].wire(), "content": [PLAN.volumes[1].wire()]})
        self.assertEqual(obj["supervisor_pid"], PARENT.pid)
        self.assertEqual(base64.b64decode(obj["tls_private_key"]), b"key-fixture")
        with self.assertRaises(g.Refused):
            g.manifest_bytes(PLAN, PARENT.pid, bytes(32), b"cert", b"key")

    def test_plan_rejects_wrong_nonce_device_paths_digests_and_aliases(self):
        obj = plan_object()
        raw = json.dumps(obj).encode()
        with self.assertRaises(g.Refused):
            g.checked_plan(raw, "0"*64, NONCE)
        with self.assertRaises(g.Refused):
            g.checked_plan(raw, hashlib.sha256(raw).hexdigest(), "c"*32)
        duplicate = raw.replace(b'"version": 1', b'"version": 1, "version": 1')
        with self.assertRaises(g.Refused):
            g.checked_plan(duplicate, hashlib.sha256(duplicate).hexdigest(), NONCE)
        for key,value in (("case_id","production"),("nonce","0"*32),("dmi_uuid","not-uuid"),
                          ("boot_id","0"*8+"-0000-0000-0000-"+"0"*12),
                          ("instance_id","other-instance"),("instance_id","mounvix-r1-plan-"+NONCE),
                          ("prior_boot_id",BOOT),("prior_boot_id","0"*8+"-0000-0000-0000-"+"0"*12),("binary_sha","z"*64),
                          ("binary_size",g.BIN_MAX+1),("unknown",True)):
            with self.subTest(key=key):
                changed = plan_object(); changed[key] = value
                with self.assertRaises(g.Refused): plan_from(changed)
        for key,value in (("mount_point","/opt/SHARE"),("raw_path","/dev/sda"),
                          ("size",g.DISK_MAX+1),("dev",[252,1]),
                          ("uuid",obj["volumes"][0]["uuid"])):
            with self.subTest(key=key):
                changed = plan_object(); changed["volumes"][1][key] = value
                with self.assertRaises(g.Refused): plan_from(changed)

    def test_independent_preflight_denies_unknown_or_mismatch(self):
        for changed in (replace(LOCAL,qemu=False),replace(LOCAL,lo_only=False),
                        replace(LOCAL,boot_id=DMI),replace(LOCAL,instance_id="other"),
                        replace(LOCAL,root_private_tmpfs=False)):
            with self.assertRaises(g.Refused): g.admit(PLAN,changed,PROOF,now_ns=1_000_000_000)
        for kwargs in ({"empty_cgroup":False},{"nondelegated":False},{"migration_blocked":None},
                       {"device_acl_exact":False},{"host_admission":False},{"raw_child_read_approved":False},
                       {"executable":None},{"prior_boot_id":BOOT},{"boot_transition_verified":False},
                       {"executable":replace(EXEC_PROOF,no_writers=False)},
                       {"executable":replace(EXEC_PROOF,sha256="e"*64)},
                       {"volumes":(replace(VIEWS[0],raw_block_ro=False),VIEWS[1])},
                       {"volumes":(VIEWS[0],replace(VIEWS[1],raw_aliases=("/dev/other",)))},
                       {"content":(replace(CONTENT[0],size_bytes=1),CONTENT[1])}):
            with self.subTest(kwargs=kwargs), self.assertRaises((g.Refused,ValueError)):
                g.admit(PLAN,LOCAL,replace(PROOF,**kwargs),now_ns=1_000_000_000)

    def test_preflight_freshness_refuses_old_or_future(self):
        for now in (0, 1_250_000_001):
            with self.assertRaises(g.Refused): g.admit(PLAN,LOCAL,PROOF,now_ns=now)

    def test_exact_executable_mount_hash_xattr_and_same_inode_mutation(self):
        data=b"exact fixture executable"
        plan=replace(PLAN,binary_sha=hashlib.sha256(data).hexdigest(),binary_size=len(data))
        proof=replace(EXEC_PROOF,sha256=plan.binary_sha,size=plan.binary_size)
        st=SimpleNamespace(st_dev=g.os.makedev(*proof.device),st_ino=proof.inode,
            st_mode=g.stat.S_IFREG|0o550,st_uid=0,st_gid=g.GID,st_nlink=1,
            st_size=len(data),st_mtime_ns=1,st_ctime_ns=1)
        mount=SimpleNamespace(point=plan.run_dir+"/"+g.CHILD,mount_id=proof.mount_id,
            device=proof.device,private=True,mount_options=(b"ro",b"nosuid",b"nodev"),
            super_options=(b"ro",))
        reader=SimpleNamespace(parse_fdinfo=lambda *_: SimpleNamespace(mount_id=proof.mount_id,inode=proof.inode,flags=0),
            parse_mountinfo=lambda *_: (mount,))
        with patch.dict(sys.modules,{"linux_observation":reader}), \
             patch.object(g,"_small",return_value=b"fixture"), patch.object(g.os,"fstat",return_value=st), \
             patch.object(g.os,"fstatvfs",return_value=SimpleNamespace(f_flag=g.os.ST_RDONLY)), \
             patch.object(g.os,"getxattr",side_effect=OSError(errno.ENODATA,"absent")) as xattr, \
             patch.object(g.os,"pread",return_value=data) as raw:
            self.assertTrue(g._verify_executable(7,plan,proof))
            raw.return_value=b"x"*len(data)
            with self.assertRaises(g.Refused):
                g._verify_executable(7,plan,proof)
            raw.return_value=data
            mount.mount_options+=(b"noexec",)
            with self.assertRaises(g.Refused):
                g._verify_executable(7,plan,proof)
            mount.mount_options=(b"ro",b"nosuid",b"nodev")
            mount.super_options=(b"rw",)
            with self.assertRaises(g.Refused):
                g._verify_executable(7,plan,proof)
            mount.super_options=(b"ro",)
            xattr.side_effect=None; xattr.return_value=b"capability"
            with self.assertRaises(g.Refused):
                g._verify_executable(7,plan,proof)

    def test_child_exact_file_modes_owner_links_and_device(self):
        st=SimpleNamespace(st_dev=123,st_mode=g.stat.S_IFREG|0o400,
            st_uid=g.UID,st_gid=g.GID,st_nlink=1)
        root=SimpleNamespace(st_dev=123)
        g._child_file_meta(st,root,0o400)
        for key,value in (("st_mode",g.stat.S_IFREG|0o600),("st_uid",0),("st_gid",0),
                          ("st_nlink",2),("st_dev",124)):
            changed=SimpleNamespace(**vars(st)); setattr(changed,key,value)
            with self.assertRaises(g.Refused): g._child_file_meta(changed,root,0o400)
        with self.assertRaises(g.Refused): g._child_file_meta(st,root,0o600)

    def test_hash_recheck_before_releasing_exec_gate(self):
        backend=object.__new__(g.LinuxGuest)
        backend.phase="dropped"; backend.owner=OWNER; backend.leader=LEADER
        backend.endpoint=ENDPOINT; backend.proof=PROOF; backend.plan=PLAN
        backend.execfd=7; backend.gate_w=8; backend.manifest_w=9
        backend.manifest=b"manifest"; backend.private_key=b"key"
        backend.deadline=2_000_000_000; backend.peer=object(); backend.key=KEY
        with patch.object(backend,"revalidate"), \
             patch.object(g,"_verify_executable",side_effect=g.Refused("changed same inode"),create=True), \
             patch.object(g,"_write_byte") as release, patch.object(backend,"_close"), \
             patch.object(g,"_write_manifest"):
            with self.assertRaises(g.Refused):
                backend.exec_after_capture(CAPTURE)
            release.assert_not_called()

    def test_exact_dedicated_phase_and_actual_new_boot_before_runtime_paths(self):
        missing=plan_object(); missing.pop("prior_boot_id")
        with self.assertRaises(g.Refused): plan_from(missing)
        self.assertEqual(PLAN.prior_boot_id,PRIOR_BOOT)
        self.assertEqual(PLAN.instance_id,"mounvix-r1-plan-"+NONCE+"-dedicated-r1")
        for actual,proof in (((DMI,BOOT,"mounvix-r1-plan-"+NONCE),PROOF),
                             ((DMI,PRIOR_BOOT,PLAN.instance_id),PROOF),
                             ((DMI,BOOT,PLAN.instance_id),replace(PROOF,prior_boot_id=BOOT)),
                             ((DMI,BOOT,PLAN.instance_id),replace(PROOF,boot_transition_verified=False))):
            with patch.object(g,"_guest_strings",return_value=actual), \
                 patch.object(g.os,"open") as op,patch.object(g.os,"fork") as fork:
                with self.assertRaises(g.Refused):
                    g.LinuxGuest(nonce=NONCE,expected_plan_sha=PLAN.digest,proof=proof,observer=fixture_observer())
                op.assert_not_called(); fork.assert_not_called()

    def test_missing_actual_observer_before_identity_gate(self):
        with patch.object(g,"_guest_strings") as read,patch.object(g.os,"open") as op:
            with self.assertRaises(g.Refused):
                g.LinuxGuest(nonce=NONCE,expected_plan_sha=PLAN.digest,proof=PROOF,observer=None)
            read.assert_not_called(); op.assert_not_called()

    def test_no_go_without_exact_accepted_blocked_observer(self):
        backend=object.__new__(g.LinuxGuest)
        backend.phase="dropped"; backend.owner=OWNER; backend.leader=LEADER
        backend.endpoint=ENDPOINT; backend.proof=PROOF; backend.plan=PLAN
        backend.execfd=7; backend.gate_w=8; backend.deadline=2_000_000_000
        backend.observer=fixture_observer()
        with patch.object(backend,"revalidate"),patch.object(g,"_verify_executable") as verify, \
             patch.object(g,"_write_byte") as release:
            with self.assertRaises(g.Refused): backend.exec_after_capture(CAPTURE)
            verify.assert_called_once(); release.assert_not_called()
        self.assertTrue(backend.poisoned)
        self.assertEqual(backend.observer.state,"quarantined")

    def test_original_observer_failure_before_listener_subreaper_or_fork(self):
        backend=object.__new__(g.LinuxGuest)
        backend.phase="admitted"; backend.pid=None; backend.owner=OWNER; backend.plan=PLAN; backend.proof=PROOF
        backend.cgfd=10; backend.cert=b"cert"; backend.private_key=b"key"; backend._fds=[]; backend._sockets=[]
        backend.observer=fixture_observer()
        peer=SimpleNamespace(setsockopt=lambda *_:None,getsockopt=lambda *_:1)
        child=object()
        with patch.object(backend,"revalidate"),patch.object(backend,"_local",return_value=LOCAL), \
             patch.object(g,"admit",return_value=True),patch.object(g,"_cgroup_read",side_effect=(b"",b"populated 0\nfrozen 0\n")), \
             patch.object(g.os,"pipe2",side_effect=((1,2),(3,4),(5,6))),patch.object(g.os,"getpid",return_value=PARENT.pid), \
             patch.object(g.socket,"socketpair",return_value=(peer,child)),patch.object(g.socket,"socket") as listener, \
             patch.object(g.os,"fork") as fork,patch.object(g,"_prctl") as prctl, \
             patch.object(backend.observer,"observe_origin",side_effect=g.Refused("no proof")),patch.object(backend,"close_owned") as close:
            with self.assertRaises(g.Refused): backend.launch_blocked()
            listener.assert_not_called(); prctl.assert_not_called(); fork.assert_not_called(); close.assert_called_once()
        self.assertTrue(backend.poisoned); self.assertEqual(backend.observer.state,"quarantined")

    def test_mismatched_original_pair_never_forks(self):
        from guest_blocked_readonly import SocketOriginWitness
        from guest_capture import LeaseEvidence
        backend=object.__new__(g.LinuxGuest)
        backend.phase="admitted"; backend.pid=None; backend.owner=OWNER; backend.plan=PLAN; backend.proof=PROOF
        backend.cgfd=10; backend.cert=b"cert"; backend.private_key=b"key"; backend._fds=[]; backend._sockets=[]
        backend.observer=fixture_observer()
        peer=SimpleNamespace(fileno=lambda:12,setsockopt=lambda *_:None,getsockopt=lambda *_:1)
        child=SimpleNamespace(fileno=lambda:4,getsockopt=lambda *_:0)
        origin=SocketOriginWitness(PLAN,OWNER,backend.observer.baseline.hold_id,1_000_000_000,
            LeaseEvidence(777,502,12,g.socket.AF_UNIX,g.socket.SOCK_SEQPACKET,PARENT.pid,0,0,True))
        def witnessed(*args):
            backend.observer.origin=origin
            return origin
        with patch.object(backend,"revalidate"),patch.object(backend,"_local",return_value=LOCAL), \
             patch.object(g,"admit",return_value=True),patch.object(g,"_cgroup_read",side_effect=(b"",b"populated 0\nfrozen 0\n")), \
             patch.object(g.os,"pipe2",side_effect=((1,2),(3,4),(5,6))),patch.object(g.os,"getpid",return_value=PARENT.pid), \
             patch.object(g.os,"fstat",side_effect=lambda fd:SimpleNamespace(st_ino=502 if fd==12 else ENDPOINT.child_lease_inode)), \
             patch.object(g.socket,"socketpair",return_value=(peer,child)),patch.object(g.socket,"socket") as listener, \
             patch.object(g.os,"fork") as fork,patch.object(g,"_prctl") as prctl, \
             patch.object(backend.observer,"observe_origin",side_effect=witnessed),patch.object(backend,"close_owned") as close:
            with self.assertRaises(g.Refused): backend.launch_blocked()
            listener.assert_not_called(); prctl.assert_not_called(); fork.assert_not_called(); close.assert_called_once()
        self.assertTrue(backend.poisoned); self.assertEqual(backend.observer.state,"quarantined")

    def test_no_actual_guest_predicate_no_mutation(self):
        with patch.object(g,"_guest_strings",side_effect=g.Refused("not guest")), \
             patch.object(g.os,"open") as op, patch.object(g.os,"fork") as fork:
            with self.assertRaises(g.Refused):
                g.LinuxGuest(nonce=NONCE,expected_plan_sha=PLAN.digest,proof=PROOF,observer=fixture_observer())
            op.assert_not_called(); fork.assert_not_called()


class StubTests(unittest.TestCase):
    def test_fd_mapping_high_duplicates_only_exact_inherited_3_4_5(self):
        with patch.object(g.fcntl,"fcntl",side_effect=range(10,16)) as dup, \
             patch.object(g.os,"dup2") as dup2, \
             patch.object(g.os,"listdir",return_value=[str(i) for i in range(18)]), \
             patch.object(g.os,"close") as close:
            self.assertEqual(g._map_fds(5,3,4,7,8,9),(13,14,15))
            self.assertEqual([x.args[0] for x in dup.call_args_list],[5,3,4,7,8,9])
            self.assertEqual([x.args for x in dup2.call_args_list],[(10,3),(11,4),(12,5)])
            self.assertTrue(all(x.kwargs=={"inheritable":True} for x in dup2.call_args_list))
            self.assertEqual({x.args[0] for x in close.call_args_list},{6,7,8,9,10,11,12,16,17})

    def test_drop_order_mock_only(self):
        events=[]
        status=SimpleNamespace(credentials=lambda: CREDS)
        fake_parser=SimpleNamespace(parse_status=lambda raw: status)
        class Lib:
            @staticmethod
            def capset(*args):
                events.append("capset-zero"); return 0
        with patch.dict(sys.modules,{"linux_observation":fake_parser}), \
             patch.object(g,"_prctl",side_effect=lambda *x: events.append(x)), \
             patch.object(g,"_small",side_effect=lambda path,*x: b"2\n" if path.endswith("cap_last_cap") else b"status"), \
             patch.object(g.os,"getppid",return_value=PARENT.pid), \
             patch.object(g.os,"setgroups",side_effect=lambda x: events.append(("groups",x))), \
             patch.object(g.os,"setresgid",side_effect=lambda *x: events.append(("gid",*x))), \
             patch.object(g.os,"setresuid",side_effect=lambda *x: events.append(("uid",*x))), \
             patch.object(g.ctypes,"CDLL",return_value=Lib()):
            g._drop(PARENT.pid)
        self.assertEqual(events,[(1,g.signal.SIGKILL),(8,0),(47,4),(24,0),(24,1),(24,2),
                                ("groups",[]),("gid",g.GID,g.GID,g.GID),("uid",g.UID,g.UID,g.UID),
                                "capset-zero",(38,1),(1,g.signal.SIGKILL)])



    def test_child_no_exec_before_attach_drop_access_and_capture_gate(self):
        events=[]
        class ExitStub(BaseException): pass
        def byte(fd, expected, deadline):
            events.append(("gate",fd,expected))
        def execute(fd, args, env):
            events.append(("exec",fd,tuple(args)))
        def exit_stub(code):
            events.append(("exit",code)); raise ExitStub()
        with patch.object(g,"_prctl"), patch.object(g.os,"getppid",return_value=PARENT.pid), \
             patch.object(g,"_map_fds",return_value=(13,14,15)), \
             patch.object(g.os,"open",return_value=9), patch.object(g.os,"fstat",return_value=SimpleNamespace(st_mode=g.stat.S_IFCHR,st_rdev=g.os.makedev(1,3))), \
             patch.object(g.os,"dup2"), patch.object(g.os,"close"), \
             patch.object(g,"_byte",side_effect=byte), \
             patch.object(g,"_drop",side_effect=lambda parent: events.append(("drop",parent))), \
             patch.object(g,"_child_access",side_effect=lambda *x: events.append("access-proof")), \
             patch.object(g,"_write_byte",side_effect=lambda *x: events.append(("ready",*x))), \
             patch.object(g.os,"supports_fd",set()), \
             patch.object(g,"_verify_executable",side_effect=lambda *x,**kw: events.append("exec-rehash")), \
             patch.object(g.os,"execve",side_effect=execute) as mock_exec, \
             patch.object(g.os,"_exit",side_effect=exit_stub):
            g.os.supports_fd.add(mock_exec)
            with self.assertRaises(ExitStub):
                g._child(PARENT.pid,PLAN,VIEWS,7,3,4,5,8,9,10,EXEC_PROOF)
        self.assertEqual(events,[("gate",14,b"A"),("drop",PARENT.pid),"access-proof",
                                 ("ready",15,b"R"),("gate",14,b"G"),"exec-rehash",
                                 ("exec",13,(g.CHILD,"-manifest-fd=3","-lease-fd=4","-listener-fd=5")),
                                 ("exit",78)])
        mock_exec.assert_called_once()

class FakeBackend:
    def __init__(self):
        self.events=[]
        self.full=False
        self.fail_kill=False
    def launch_blocked(self):
        self.events.append("blocked"); return LEADER.pid,ENDPOINT
    def attach_and_wait_drop(self):
        self.events.append("attach-drop"); return LEADER
    def exec_after_capture(self,capture):
        self.events.append("exec"); return object(),KEY
    def close_owned(self):
        self.events.append("close-owned")
    def term_leader(self,obs):
        self.events.append("term")
    def revoke_lease(self):
        self.events.append("revoke")
    def kill_tree(self,obs):
        self.events.append("kill-exact")
        if self.fail_kill: raise g.Refused("unknown ownership")
    def populated(self):
        return self.full


class LifecycleTests(unittest.TestCase):
    def fixture(self):
        self.now=1_000_000_000
        backend=FakeBackend()
        life=g.LaunchLifecycle(backend,clock=lambda:self.now)
        def capture(leader,endpoint):
            self.assertEqual((leader,endpoint),(LEADER,ENDPOINT))
            backend.events.append("capture"); return CAPTURE
        return backend,life,capture

    def launch(self):
        backend,life,capture=self.fixture()
        life.launch(capture)
        self.assertEqual(backend.events,["blocked","attach-drop","capture","exec"])
        self.assertTrue(life.fence_held)
        return backend,life

    def test_launch_refuses_bad_capture_before_exec_and_retains(self):
        backend,life,_=self.fixture()
        with self.assertRaises(g.Refused):
            life.launch(lambda *_: replace(CAPTURE,leader=Process(21,201)))
        self.assertEqual(backend.events,["blocked","attach-drop","close-owned"])
        self.assertEqual(life.state,"quarantined")
        self.assertTrue(life.fence_held)

    def test_clean_ack_only_advisory_and_receipt_not_release(self):
        backend,life=self.launch()
        self.assertFalse(life.advisory_ack(True))
        life.graceful_stop(object())
        self.assertTrue(life.advisory_ack(True))
        self.assertEqual(life.state,"reconciling")
        self.now+=10
        receipt=EligibilityReceipt(CAPTURE,1,2,self.now-1,self.now,(LEADER,),CONTENT)
        self.assertTrue(life.advisory_reconciliation(receipt))
        self.assertEqual(life.state,"reconciled-advisory")
        self.assertTrue(life.fence_held)
        self.assertEqual(backend.events[-1],"term")

    def test_expiry_unknown_escalation_or_late_ack_sticky(self):
        backend,life=self.launch()
        self.assertFalse(life.escalate_if_expired(object()))
        self.now=life.deadline
        backend.fail_kill=True
        self.assertFalse(life.escalate_if_expired(object()))
        self.assertEqual(life.state,"quarantined")
        self.assertTrue(life.fence_held)
        self.assertFalse(life.advisory_ack(True))
        self.assertEqual(backend.events[-1],"kill-exact")

    def test_known_revoke_then_bounded_escalation_never_release(self):
        backend,life=self.launch()
        self.assertTrue(life.revoke())
        self.assertFalse(life.clean_wire)
        self.now=life.deadline
        self.assertTrue(life.escalate_if_expired(object()))
        self.assertEqual(life.state,"quarantined")
        self.assertTrue(life.fence_held)

    def test_reconciliation_without_empty_cgroup_refused(self):
        backend,life=self.launch()
        self.assertTrue(life.revoke())
        backend.full=True
        self.now+=10
        receipt=EligibilityReceipt(CAPTURE,1,2,self.now-1,self.now,(LEADER,),CONTENT)
        self.assertFalse(life.advisory_reconciliation(receipt))
        self.assertEqual(life.state,"quarantined")
        self.assertTrue(life.fence_held)




class ReapTests(unittest.TestCase):
    def test_known_reap_and_unobserved_child_quarantine(self):
        backend=object.__new__(g.LinuxGuest)
        backend.pid=LEADER.pid; backend.leader=LEADER
        backend.reaped=None; backend.reaped_tree={}; backend.poisoned=False
        descendant=Process(22,202)
        with patch.object(g.os,"waitpid",side_effect=[(LEADER.pid,0),(descendant.pid,0),(0,0)]):
            self.assertEqual(backend.reap_known((LEADER,descendant)),(LEADER,descendant))
        self.assertEqual(backend.reaped,0)
        with patch.object(g.os,"waitpid",return_value=(23,0)):
            with self.assertRaises(g.Refused):
                backend.reap_known((LEADER,descendant))
        self.assertTrue(backend.poisoned)
if __name__=="__main__":
    unittest.main()
