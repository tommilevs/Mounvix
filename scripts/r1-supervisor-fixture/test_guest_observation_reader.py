from dataclasses import replace
import struct
import unittest

from fence import SyntheticFence
from guest_observation_reader import GuestReadSpec, RuntimeProof, SnapshotCollector, CgroupRead, VolumeRead, SocketRead
from guest_linux_readonly import check_gate_values, decode_dirents, numeric_names, precheck_volume_mounts
from linux_observation import PinFD
from test_fence import CAPTURE, CREDS, LEADER, OWNER
from test_linux_observation import bundle

NONCE="1234567890abcdef1234567890abcdef"
DMI="12345678-1234-1234-1234-123456789def"
ROOT="/run/mounvix-r1-lab/"+NONCE
PLAN="a"*64
PRIOR="cccccccc-dddd-eeee-ffff-111111111111"
CAP=replace(CAPTURE,credentials=replace(CREDS,uid=20001,gid=20001),
            volumes=tuple(replace(v,path=ROOT+"/"+name,raw_path="/dev/mounvix-r1-"+name)
                          for v,name in zip(CAPTURE.volumes,("state","content"))))
SPEC=GuestReadSpec(NONCE,DMI,OWNER.boot_id,PLAN,CAP,PRIOR)


def adapted(final=False):
    b=bundle(final=final)
    mappings=tuple((a.path.encode(),v.path.encode()) for a,v in zip(CAPTURE.volumes,CAP.volumes))+tuple(
        (a.raw_path.encode(),v.raw_path.encode()) for a,v in zip(CAPTURE.volumes,CAP.volumes))
    def path(raw):
        for old,new in mappings:
            raw=raw.replace(old,new)
        return raw
    def owned(m):
        return replace(m,uid=20001 if m.uid==CREDS.uid else m.uid,gid=20001 if m.gid==CREDS.gid else m.gid)
    vols=tuple(replace(v,path=c.path,raw_path=c.raw_path,root=owned(v.root),marker=owned(v.marker),raw=owned(v.raw))
               for v,c in zip(b.volumes,CAP.volumes))
    nodes=tuple(replace(n,path=v.raw_path,meta=v.raw) for n,v in zip(b.block_nodes,vols))
    procs=[]
    for p in b.process_records:
        fds=tuple(replace(fd,target=path(fd.target),meta=owned(fd.meta),
                          target_after=path(fd.target_after),meta_after=owned(fd.meta_after)) for fd in p.fds)
        cg=p.cgroup.replace(b"/mounvix-r1-synthetic",SPEC.cgroup_path.encode())
        status=p.status.replace(str(CREDS.uid).encode(),b"20001")
        procs.append(replace(p,status=status,status_after=status,cgroup=cg,cgroup_after=cg,fds=fds))
    mounts=path(b.mountinfo)
    pins=tuple(PinFD(p.number,p.mount_id,owned(p.meta)) for p in b.pins)
    return replace(b,mountinfo=mounts,mountinfo_after=mounts,volumes=vols,volumes_after=vols,
                   block_nodes=nodes,block_nodes_after=nodes,cgroup_path=SPEC.cgroup_path,
                   process_records=tuple(procs),pins=pins)


def proof(b,now):
    return RuntimeProof(NONCE,PLAN,OWNER,now,True,True,True,True,True,b.tracked,b.reaped,b.pins,b.content,True,True,True,PRIOR,True)


class FakeReader:
    def __init__(self,b,gate=True,fail=None):
        self.b=b
        self.gate=gate
        self.fail=fail
        self.calls=[]
        self.active=False
        self.pid_count=0

    def begin_sample(self,spec,proof,budget):
        self.calls.append("gate")
        check_gate_values(spec,vendor=b"QEMU\n" if self.gate else b"other\n",dmi=DMI.encode(),
                          instance=spec.instance_id.encode(),boot=spec.boot_id.encode(),interfaces=("lo",),
                          lo_target=b"../../devices/virtual/net/lo",lo_type=b"772\n")
        self.active=True

    def record(self,key):
        if not self.active:
            raise AssertionError("runtime before gate")
        self.calls.append(key)
        if self.fail==key:
            raise OSError("fixture read failure")

    def mountinfo(self,budget):
        self.record("mount")
        return self.b.mountinfo

    def cgroup(self,budget):
        self.record("cgroup")
        return CgroupRead(self.b.cgroup_meta,self.b.cgroup_type,self.b.cgroup_procs,self.b.cgroup_events,())

    def volumes(self,budget):
        self.record("volumes")
        return VolumeRead(self.b.volumes,self.b.block_nodes)

    def sockets(self,budget):
        self.record("sockets")
        return SocketRead(self.b.tcp4,self.b.tcp6,self.b.unix_sockets)

    def pids(self,budget):
        self.record("pids")
        self.pid_count+=1
        return self.b.pids_before if self.pid_count==1 else self.b.pids_after

    def proc(self,pid,budget):
        self.record("proc")
        return self.b.process_records[self.b.pids_before.index(pid)]

    def end_gate(self,spec,proof,budget):
        self.record("end_gate")
        return (spec.boot_id+"\n").encode()

    def end_sample(self):
        self.calls.append("end")
        self.active=False


class GuestReaderTests(unittest.TestCase):
    def test_exact_marker_pin_before_data_and_no_newline(self):
        from guest_linux_readonly import check_marker_metadata, check_marker_bytes
        import stat
        b=adapted()
        for v,s in zip(SPEC.capture.volumes,b.volumes):
            root=replace(s.root,mode=stat.S_IFDIR|(0o700 if v is SPEC.capture.volumes[0] else 0o500))
            marker=replace(s.marker,mode=stat.S_IFREG|0o400,uid=20001,gid=20001,nlink=1)
            check_marker_metadata(SPEC,v,root,marker)
            check_marker_bytes(v,v.marker.encode("ascii"))
            for bad in (replace(marker,mode=stat.S_IFREG|0o600),replace(marker,inode=marker.inode+1),
                        replace(marker,mode=stat.S_IFLNK|0o400),replace(marker,nlink=2),replace(marker,uid=0)):
                with self.assertRaises(ValueError): check_marker_metadata(SPEC,v,root,bad)
            with self.assertRaises(ValueError): check_marker_metadata(SPEC,v,replace(root,inode=root.inode+1),marker)
            for raw in (v.marker.encode("ascii")+b"\n",b"x",b""):
                with self.assertRaises(ValueError): check_marker_bytes(v,raw)


    def test_dedicated_phase_rejects_cached_bootstrap_seed_and_prior_boot_reuse(self):
        self.assertEqual(SPEC.instance_id,"mounvix-r1-plan-"+NONCE+"-dedicated-r1")
        with self.assertRaises(ValueError): replace(SPEC,prior_boot_id=SPEC.boot_id).checked()
        with self.assertRaises(ValueError): replace(SPEC,prior_boot_id="00000000-0000-0000-0000-000000000000").checked()
        values=dict(vendor=b"QEMU",dmi=DMI.encode(),instance=SPEC.instance_id.encode(),
                    boot=SPEC.boot_id.encode(),interfaces=("lo",),lo_target=b"../../devices/virtual/net/lo",lo_type=b"772")
        check_gate_values(SPEC,**values)
        for bad in (dict(instance=("mounvix-r1-plan-"+NONCE).encode()),
                    dict(instance=("mounvix-r1-plan-"+NONCE+"-ordinary").encode()),
                    dict(instance=(SPEC.instance_id+"-extra").encode()),
                    dict(boot=SPEC.prior_boot_id.encode())):
            with self.assertRaises(ValueError): check_gate_values(SPEC,**dict(values,**bad))
        b=adapted(); now=1000
        for bad in (dict(prior_boot_id=SPEC.boot_id),dict(prior_boot_id="wrong"),dict(boot_transition_verified=False)):
            reader=FakeReader(b)
            with self.assertRaises(ValueError):
                SnapshotCollector(spec=SPEC,reader=reader,clock=lambda:now).collect(1,replace(proof(b,now),**bad))
            self.assertEqual(reader.calls,[])

    def test_exact_capture_and_guest_gate_values(self):
        self.assertEqual(SPEC.checked(),SPEC)
        for bad in (replace(SPEC,nonce="0"*32),replace(SPEC,dmi_uuid="wrong"),
                    replace(SPEC,plan_sha256="0"*64),replace(SPEC,capture=CAPTURE)):
            with self.assertRaises(ValueError): bad.checked()
        values=dict(vendor=b"QEMU\n",dmi=DMI.encode(),instance=SPEC.instance_id.encode(),boot=OWNER.boot_id.encode(),
                    interfaces=("lo",),lo_target=b"../../devices/virtual/net/lo",lo_type=b"772\n")
        self.assertEqual(check_gate_values(SPEC,**values),(OWNER.boot_id+"\n").encode())
        for field,bad in (("vendor",b"X"),("dmi",b"bad"),("instance",b"bad"),("boot",b"bad"),
                          ("interfaces",("eth0","lo")),("lo_target",b"elsewhere"),("lo_type",b"1")):
            with self.assertRaises(ValueError): check_gate_values(SPEC,**dict(values,**{field:bad}))

    def test_direct_dirent_parser_and_numeric_fd_list(self):
        def row(name):
            body=name.encode()+b"\0"
            size=(19+len(body)+7)//8*8
            return struct.pack("<QqHB",1,1,size,0)+body+b"\0"*(size-19-len(body))
        raw=row(".")+row("..")+row("3")+row("5")
        self.assertEqual(decode_dirents(raw),("3","5"))
        self.assertEqual(numeric_names(("5","3"),8,0),(3,5))
        for bad in (raw[:-1],b"bad",struct.pack("<QqHB",1,1,16,0)+b"0"*8):
            with self.assertRaises(ValueError): decode_dirents(bad)
        for bad in (("03","5"),("3","3"),("x",),("0",)):
            with self.assertRaises(ValueError): numeric_names(bad,8,1)

    def test_preopen_mount_gate_exact_private_dev_and_ro_both(self):
        b=adapted()
        good=b.mountinfo+b"4 1 0:56 / /dev rw,nosuid,noexec - tmpfs tmpfs rw\n"
        precheck_volume_mounts(SPEC,good)
        for bad in (b.mountinfo,good.replace(b"/dev rw,nosuid,noexec",b"/dev rw,nosuid,nodev,noexec"),
                    good.replace(b"ro,nosuid,nodev,noexec",b"ro,nosuid,nodev",1),
                    good+b"6 4 0:57 / /dev/other rw - tmpfs tmpfs rw\n",
                    good+b"60 1 252:1 / /alias ro - ext4 /dev/mounvix-r1-state ro\n"):
            with self.assertRaises(ValueError): precheck_volume_mounts(SPEC,bad)

    def test_outer_identity_maps_propagation_and_aliases_denied_before_raw(self):
        from contextlib import contextmanager
        from guest_linux_readonly import LinuxGuestReader, namespace_identity
        from guest_observation_reader import Budget
        from test_linux_observation import statline,statusline,links,IDMAP
        b=adapted()
        good=b.mountinfo+b"4 1 0:56 / /dev rw,nosuid,noexec - tmpfs tmpfs rw\n"
        outer_mount=b"1 2 0:29 / / rw shared:1 - ext4 /dev/vda rw\n"
        own=namespace_identity(statline(OWNER.supervisor.pid,OWNER.supervisor.start_ticks),
                               statusline(OWNER.supervisor.pid),links(OWNER.mount_ns,OWNER.net_ns,OWNER.pid_ns),
                               IDMAP,IDMAP)
        outer=namespace_identity(statline(1,1),statusline(1),
                                 links(OWNER.outer_mount_ns,OWNER.outer_net_ns,OWNER.pid_ns),IDMAP,IDMAP)
        class FakePreRaw(LinuxGuestReader):
            def __init__(self,outer_id=outer,own_id=own,mount=good,out_mount=outer_mount,alias=False,bad_raw=False,age=False):
                super().__init__(SPEC)
                self.now=1_000_000_000
                self.age=age
                self._active=Budget(lambda:self.now)
                self._proof=proof(b,self.now-200_000_000 if age else self.now)
                self.outer_id,self.own_id,self.mount,self.out_mount=outer_id,own_id,mount,out_mount
                self.alias,self.bad_raw=alias,bad_raw
                self.raw_calls=0
            def _pre_raw_topology(self,budget):
                out=super()._pre_raw_topology(budget)
                if self.age: self.now+=60_000_000
                return out
            def _namespace_identity(self,pid,budget):
                return self.outer_id if pid==1 else self.own_id
            def _read(self,components,limit,budget):
                if components==("proc","1","mountinfo"): return self.out_mount
                raise AssertionError("unexpected path")
            def mountinfo(self,budget): return self.mount
            @contextmanager
            def _dir(self,components,budget):
                if components!=("dev",): raise AssertionError("unexpected dir")
                yield "dev"
            def _names(self,parent,limit,budget):
                return ("mounvix-r1-content","mounvix-r1-state")
            def _lstat_at(self,parent,name,budget):
                v=b.volumes[0 if name.endswith("state") else 1].raw
                return replace(v,rdev=b.volumes[0].raw.rdev) if self.bad_raw and name.endswith("content") else v
            def _uuid_map(self,dev,v,rawmeta,budget):
                if self.alias and v is SPEC.capture.volumes[1]: raise ValueError("fixture alien UUID")
                return "",None
            def _raw_node(self,*args,**kwargs):
                self.raw_calls+=1
                raise RuntimeError("raw API reached")
        cases=(dict(outer_id=replace(outer,namespaces=(OWNER.mount_ns,*outer.namespaces[1:]))),
               dict(outer_id=replace(outer,namespaces=(outer.namespaces[0],OWNER.net_ns,*outer.namespaces[2:]))),
               dict(outer_id=replace(outer,namespaces=(*outer.namespaces[:3],999))),
               dict(outer_id=replace(outer,uid_map=((0,1000,1),))),
               dict(own_id=replace(own,gid_map=((0,1000,1),))),
               dict(mount=good.replace(b"/ / rw -",b"/ / rw shared:1 -",1)),
               dict(out_mount=outer_mount+b"40 1 252:1 / /alias ro - ext4 /dev/vdb ro\n"),
               dict(alias=True),dict(bad_raw=True),dict(age=True))
        for kw in cases:
            r=FakePreRaw(**kw)
            with self.assertRaises(ValueError): r.volumes(r._active)
            self.assertEqual(r.raw_calls,0)
        r=FakePreRaw()
        with self.assertRaisesRegex(RuntimeError,"raw API reached"): r.volumes(r._active)
        self.assertEqual(r.raw_calls,1)


    def test_fake_reader_complete_live_then_retained_final_receipts(self):
        now=[1_000_000_001]
        b=adapted()
        reader=FakeReader(b)
        obs=SnapshotCollector(spec=SPEC,reader=reader,clock=lambda:now[0]).collect(1,proof(b,now[0]))
        self.assertEqual(reader.calls[0],"gate")
        self.assertEqual(reader.calls[-2:],["end_gate","end"])
        self.assertEqual(reader.calls.count("pids"),2)
        self.assertEqual(obs.lease_owners,(LEADER,))
        fence=SyntheticFence(fixture=True,capture=CAP,clock=lambda:now[0])
        self.assertTrue(fence.verify_live(obs))
        fence.begin_reconcile()
        for seq in (2,3):
            now[0]+=1
            b=adapted(final=True)
            out=SnapshotCollector(spec=SPEC,reader=FakeReader(b),clock=lambda:now[0]).collect(seq,proof(b,now[0]))
            receipt=fence.reconcile(out)
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt.final_content,CAP.content)
        self.assertTrue(fence.fence_held)

    def test_bad_gate_and_policy_no_runtime_reads(self):
        b=adapted()
        reader=FakeReader(b,gate=False)
        now=1000
        with self.assertRaises(ValueError):
            SnapshotCollector(spec=SPEC,reader=reader,clock=lambda:now).collect(1,proof(b,now))
        self.assertEqual(reader.calls,["gate","end"])
        for field in ("host_admission","nondelegated","migration_blocked","device_acl_exact","raw_child_read_approved",
                      "namespace_policy_exact","task_inventory_complete","raw_alias_inventory_complete"):
            reader=FakeReader(b)
            with self.assertRaises(ValueError):
                SnapshotCollector(spec=SPEC,reader=reader,clock=lambda:now).collect(1,replace(proof(b,now),**{field:False}))
            self.assertEqual(reader.calls,[])

    def test_read_failure_or_changed_process_inventory_never_absence(self):
        b=adapted()
        now=1000
        reader=FakeReader(b,fail="proc")
        with self.assertRaises(OSError):
            SnapshotCollector(spec=SPEC,reader=reader,clock=lambda:now).collect(1,proof(b,now))
        self.assertEqual(reader.calls[-1],"end")
        b=replace(b,pids_after=b.pids_after[:-1])
        reader=FakeReader(b)
        with self.assertRaises(ValueError):
            SnapshotCollector(spec=SPEC,reader=reader,clock=lambda:now).collect(1,proof(b,now))
        self.assertEqual(reader.calls[-1],"end")

    def test_slow_reader_and_stale_or_future_proof_fail_closed(self):
        b=adapted()
        now=[1_000_000_000]
        class Slow(FakeReader):
            def proc(self,pid,budget):
                out=super().proc(pid,budget)
                now[0]+=250_000_001
                return out
        reader=Slow(b)
        with self.assertRaises(ValueError):
            SnapshotCollector(spec=SPEC,reader=reader,clock=lambda:now[0]).collect(1,proof(b,now[0]))
        self.assertEqual(reader.calls.count("proc"),1)
        self.assertNotIn("end_gate",reader.calls)
        self.assertEqual(reader.calls[-1],"end")
        for t in (now[0]+1,now[0]-250_000_001):
            reader=FakeReader(b)
            with self.assertRaises(ValueError):
                SnapshotCollector(spec=SPEC,reader=reader,clock=lambda:now[0]).collect(1,proof(b,t))
            self.assertEqual(reader.calls,[])


if __name__=="__main__":
    unittest.main()
