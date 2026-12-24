from contextlib import contextmanager
from dataclasses import replace
import stat
import unittest

from guest_baseline_readonly import (PrelaunchLinuxReceiptReader, KernelView, GroupView,
    RawView, MarkerView, ExecutableView, check_kernel_view)
from baseline_receipt import BaselineKeeperWindow, BaselineWitness, BaselineAdmission, BaselineHold
from content_receipt import DigestBudget
from guest_linux_readonly import namespace_identity
from guest_observation_reader import SocketRead
from linux_observation import StatMeta
from test_linux_observation import statline,statusline,links,IDMAP,TCP,TCP6,UNIX
from test_baseline_receipt import fixture, make_admitter, Clock, NOW

def kernel(spec,final):
    o=spec.owner
    root=namespace_identity(statline(o.supervisor.pid,o.supervisor.start_ticks),statusline(o.supervisor.pid),
        links(o.mount_ns,o.net_ns,o.pid_ns),IDMAP,IDMAP)
    outer=namespace_identity(statline(1,1),statusline(1),links(o.outer_mount_ns,o.outer_net_ns,o.pid_ns),IDMAP,IDMAP)
    mt=b"1 2 0:29 / / rw - ext4 /dev/vda rw\n"
    om=mt+b"3 1 0:31 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
    om+=b"4 1 0:56 / /dev rw,nosuid,noexec - tmpfs tmpfs rw\n"
    for p in spec.volumes:
        v=p.volume
        om+=f"{v.mount_id} 1 {v.device[0]}:{v.device[1]} / {v.path} ro,nosuid,nodev,noexec - ext4 {v.raw_path} ro\n".encode()
    e=spec.executable
    om+=f"{e.mount_id} 1 {e.device[0]}:{e.device[1]} /mounvix-dedicated /run/mounvix-r1-lab/{spec.nonce}/mounvix-dedicated ro,nosuid,nodev - tmpfs tmpfs ro\n".encode()
    group=GroupView(StatMeta(o.cgroup_device,o.cgroup_inode,stat.S_IFDIR|0o755,0,0,1,(0,0)),
        b"domain\n",b"",b"",b"populated 0\nfrozen 0\n",(),b"0::/init.scope\n",(o.supervisor.pid,))
    raws=tuple(RawView(v.raw,v.view.uuid_target,None) for v in final.volumes)
    markers=tuple(MarkerView(StatMeta(p.volume.device,p.volume.root_inode,
        stat.S_IFDIR|(0o700 if i==0 else 0o500),20001,20001,3,(0,0)),
        StatMeta(p.volume.device,p.volume.marker_inode,stat.S_IFREG|0o400,20001,20001,1,(0,0)),
        p.volume.marker.encode("ascii")) for i,p in enumerate(spec.volumes))
    exe=ExecutableView(StatMeta(e.device,e.inode,stat.S_IFREG|0o550,0,20001,1,(0,0)),e.mount_id,e.size,True)
    return KernelView(root,outer,om,mt,group,SocketRead(TCP,TCP6,UNIX),raws,markers,exe,spec.pins)

class Tests(unittest.TestCase):
    def test_exact_kernel_gate_before_raw_and_no_fake_capture(self):
        spec,final=fixture(); c=Clock(); admission=make_admitter(spec,final,c)()
        good=kernel(spec,final)
        class FakeReader(PrelaunchLinuxReceiptReader):
            def __init__(self,view=good,old_seed=False,drift=False,late_seed=False):
                super().__init__(spec,final)
                self.view,self.old_seed=view,old_seed
                self.raw_calls=0
                self.drift,self.late_seed=drift,late_seed
                self.kernel_calls=self.guest_calls=0
            def _now(self): return c.now
            def _platform_check(self): pass
            def _guest_values(self,budget):
                self.guest_calls+=1
                return dict(vendor=b"QEMU",dmi=spec.dmi_uuid.encode(),instance=(("mounvix-r1-plan-"+spec.nonce) if self.old_seed or (self.late_seed and self.guest_calls>1) else spec.instance_id).encode(),
                    boot=spec.boot_id.encode(),interfaces=("lo",),lo_target=b"../../devices/virtual/net/lo",lo_type=b"772")
            def _kernel_snapshot(self,budget):
                self.kernel_calls+=1
                return replace(self.view,group=replace(self.view.group,procs=b"999\n")) if self.drift and self.kernel_calls>1 else self.view
            @contextmanager
            def _open_volume(self,*args,**kwargs):
                self.raw_calls+=1
                raise RuntimeError("raw API reached")
                yield None
        check_kernel_view(spec,final,good)
        cases=(dict(old_seed=True),dict(late_seed=True),dict(drift=True),dict(view=replace(good,outer_ns=replace(good.outer_ns,uid_map=((0,1,1),)))),
               dict(view=replace(good,own_mounts=good.own_mounts.replace(b"/ / rw -",b"/ / rw shared:1 -",1))),
               dict(view=replace(good,group=replace(good.group,procs=b"999\n"))),
               dict(view=replace(good,group=replace(good.group,threads=b"999\n"))),
               dict(view=replace(good,group=replace(good.group,root_tasks=(spec.owner.supervisor.pid,999)))),
               dict(view=replace(good,raws=(good.raws[0],replace(good.raws[1],meta=replace(good.raws[1].meta,rdev=good.raws[0].meta.rdev))))),
               dict(view=replace(good,markers=(replace(good.markers[0],marker_bytes=b"wrong"),good.markers[1]))),
               dict(view=replace(good,executable=replace(good.executable,no_xattrs=False))),
               dict(view=replace(good,pins=())))
        for kw in cases:
            r=FakeReader(**kw)
            with self.assertRaises(ValueError):
                with r.volume(spec.volumes[0],admission,DigestBudget(c)): pass
            self.assertEqual(r.raw_calls,0)
        r=FakeReader()
        with self.assertRaisesRegex(RuntimeError,"raw API reached"):
            with r.volume(spec.volumes[0],admission,DigestBudget(c)): pass
        self.assertEqual(r.raw_calls,1)

    def test_keeper_deadline_and_identity_mandatory(self):
        spec,final=fixture(); c=Clock()
        a=make_admitter(spec,final,c)()
        k=a.witness.keeper
        self.assertIs(type(k),BaselineKeeperWindow)
        for bad in (None,replace(k,phase="wrong"),replace(k,stop_ns=c.now),
                    replace(k,hard_stop_armed=False),replace(k,hold=replace(k.hold,hold_id="d"*64))):
            with self.assertRaises(ValueError): replace(a,witness=replace(a.witness,keeper=bad)).checked(spec,final,c.now)
        b=DigestBudget(c); b.limit_until(c.now+5)
        c.now+=6
        with self.assertRaises(ValueError): b.check()
