from dataclasses import replace
import hashlib
import json
import unittest

from inventory import (GIB, PREFIX, MAX_BLOCKS, MAX_MOUNT_BYTES, Manifest,
                       ReviewedDisk, parse_mounts, probe_inventory, canonical)
from provision import Refused, Role

NONCE="1234567890abcdef1234567890abcdef"
DMI="11111111-2222-3333-4444-555555555555"
BOOT="66666666-7777-8888-9999-aaaaaaaaaaaa"
DEST="../../devices/pci0000:00/0000:00:04.0/host1/target1:0:0/1:0:0:0/block/"


class Fake:
    """Pure memory; deliberately no live reader or os calls."""
    def __init__(self,seed=True):
        self.identity_values={"dmi_uuid":DMI+"\n","boot_id":BOOT+"\n",
                              "instance":"mounvix-r1-plan-"+NONCE+"-dedicated-r1",
                              "vendor":"QEMU\n"}
        self.ifaces=("lo",); self.lo="772\n"; self.calls=[]
        self.entries=["sda","sda1","sdb","sdc"]
        if seed: self.entries.append("sr0")
        self.block={}
        self.links={}
        self.hold={}
        def add(n,d,sectors,ro,serial_value=None,part=None,parent=None):
            self.block[n]={"dev":d+"\n","size":str(sectors)+"\n","ro":str(ro)+"\n"}
            if serial_value: self.block[n]["device/serial"]=serial_value+"\n"
            if part: self.block[n]["partition"]=str(part)+"\n"
            self.links[n]=DEST+(parent+"/"+n if parent else n)
            self.hold[n]=()
        add("sda","8:0",8*GIB//512,0,"mvr1b-"+NONCE[:12])
        add("sda1","8:1",(8*GIB-1024*1024)//512,0,part=1,parent="sda")
        add("sdb","8:16",GIB//512,0,"mvr1s-"+NONCE[:12])
        add("sdc","8:32",GIB//512,0,"mvr1c-"+NONCE[:12])
        if seed: add("sr0","11:0",4096,1,"seed-exact")
        self.mounts="36 25 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n37 36 0:5 / /proc rw,nosuid - proc proc rw\n"
        self.label="../../sr0"
    def identity(self,k):
        self.calls.append("identity:"+k);return self.identity_values[k]
    def interfaces(self):
        self.calls.append("interfaces");return self.ifaces
    def loopback_type(self):
        self.calls.append("loopback_type");return self.lo
    def block_names(self):
        self.calls.append("block_names");return tuple(self.entries)
    def block_link(self,n):
        self.calls.append("block_link");return self.links[n]
    def block_field(self,n,f,optional=False):
        self.calls.append("block_field")
        if f in self.block[n]: return self.block[n][f]
        if optional:return None
        raise Refused("fake missing required")
    def holders(self,n):
        self.calls.append("holders");return self.hold[n]
    def mountinfo(self):
        self.calls.append("mountinfo");return self.mounts
    def cidata_link(self):
        self.calls.append("cidata_link");return self.label


def manifest(seed=True):
    return Manifest(NONCE,DMI,ReviewedDisk(Role.BOOT,"mvr1b-"+NONCE[:12],8*GIB,(8,0)),
                    ReviewedDisk(Role.STATE,"mvr1s-"+NONCE[:12],GIB),
                    ReviewedDisk(Role.CONTENT,"mvr1c-"+NONCE[:12],GIB),
                    "99999999-8888-7777-6666-555555555555",ReviewedDisk(Role.CIDATA,"seed-exact",2*1024*1024,(11,0)) if seed else None)


class InventoryTests(unittest.TestCase):
    def refused(self,m,f):
        with self.assertRaises(Refused):probe_inventory(m,f)

    def test_inventory_and_receipt_no_authority(self):
        for seed in (True,False):
            with self.subTest(seed=seed):
                m=manifest(seed); f=Fake(seed)
                r=probe_inventory(m,f)
                self.assertEqual(r.root_device,(8,1))
                self.assertEqual(r.root_disk,(8,0))
                self.assertEqual(r.status,"INVENTORY_ONLY")
                fields=json.loads(r.line[len(PREFIX):])
                checksum=fields.pop("receipt_sha256")
                self.assertEqual(checksum,hashlib.sha256(PREFIX+canonical(fields)).hexdigest())
                self.assertEqual(fields["full_zero"],"not_performed")
                self.assertEqual(fields["writers"],"unproven")
                self.assertEqual(fields["raw_aliases"],"unproven")
                self.assertEqual(fields["hypervisor_no_nic"],"unproven")
                self.assertEqual(fields["authority"],"unavailable")
                self.assertEqual(fields["provenance"],"supplied_metadata_not_live")
                self.assertEqual([x["role"] for x in fields["disks"]],
                                 ["boot","state","content"]+(["cidata"] if seed else []))
                self.assertGreaterEqual(f.calls.count("block_names"),2)
                self.assertLess(f.calls.index("loopback_type"),f.calls.index("block_names"))

    def test_identity_refuses_before_block_reads(self):
        for attr,value in (("dmi_uuid","bad\n"),("boot_id","bad\n"),("instance","wrong"),
                           ("vendor","not-qemu\n")):
            f=Fake();f.identity_values[attr]=value
            with self.subTest(attr=attr):
                self.refused(manifest(),f)
                self.assertNotIn("block_names",f.calls)
        for ifaces,lo in ((("lo","eth0"),"772\n"),(("lo",),"1\n")):
            f=Fake();f.ifaces=ifaces;f.lo=lo
            self.refused(manifest(),f)
            self.assertNotIn("block_names",f.calls)
        f=Fake();self.refused(replace(manifest(),reviewed_boot_id="bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),f)
        self.assertNotIn("block_names",f.calls)

    def test_dedicated_instance_only_before_block_reads(self):
        m=manifest()
        dedicated="mounvix-r1-plan-"+NONCE+"-dedicated-r1"
        self.assertEqual(m.instance_id,dedicated)
        for instance in ("mounvix-r1-plan-"+NONCE,
                         "mounvix-r1-plan-"+NONCE+"-ordinary-7830-r1",
                         dedicated+"-other",dedicated+" "):
            f=Fake();f.identity_values["instance"]=instance
            with self.subTest(instance=instance):
                self.refused(m,f)
                self.assertEqual(f.calls,["identity:instance"])
        for instance in (dedicated,dedicated+"\n"):
            f=Fake();f.identity_values["instance"]=instance
            self.assertEqual(probe_inventory(m,f).instance_id,dedicated)

    def test_prior_boot_transition_before_block_reads(self):
        prior="99999999-8888-7777-6666-555555555555"
        m=replace(manifest(),prior_boot_id=prior)
        r=probe_inventory(m,Fake())
        self.assertEqual(r.prior_boot_id,prior)
        self.assertIs(r.boot_transition_verified,True)
        fields=json.loads(r.line[len(PREFIX):])
        self.assertEqual(fields["prior_boot_id"],prior)
        self.assertIs(fields["boot_transition_verified"],True)
        f=Fake();f.identity_values["boot_id"]=prior+"\n"
        self.refused(m,f)
        self.assertNotIn("block_names",f.calls)
        for previous in (None,"bad","00000000-0000-0000-0000-000000000000",BOOT):
            f=Fake()
            self.refused(replace(m,prior_boot_id=previous),f)
            self.assertNotIn("block_names",f.calls)
        f=Fake()
        self.refused(replace(m,reviewed_boot_id=prior),f)
        self.assertNotIn("block_names",f.calls)

    def test_bad_inventory_matrix(self):
        changes=[
            lambda f:f.entries.append("loop0"),
            lambda f:f.entries.append("sdb"),
            lambda f:f.entries.remove("sr0"),
            lambda f:f.block["sdb"].update(size="2047\n"),
            lambda f:f.block["sdb"].update(ro="1\n"),
            lambda f:f.block["sdb"].update(dev="8:32\n"),
            lambda f:f.block["sdb"].update(serial="foreign\n"),
            lambda f:f.block["sdb"].pop("device/serial"),
            lambda f:f.hold.update(sdb=("dm-0",)),
            lambda f:f.links.update(sdb="../../devices/virtual/block/sdb"),
            lambda f:f.block["sda1"].update(partition="2\n"),
            lambda f:f.links.update(sda1=DEST+"sdb/sda1"),
            lambda f:f.block["sr0"].update(ro="0\n"),
            lambda f:setattr(f,"label","../../sdb"),
            lambda f:setattr(f,"mounts",f.mounts+"38 36 8:16 / /mnt/a rw - ext4 /dev/sdb rw\n"),
            lambda f:setattr(f,"mounts",f.mounts.replace("8:1 / /","8:16 / /")),
            lambda f:setattr(f,"mounts",f.mounts.replace("8:1 / /","8:1 /sub /")),
            lambda f:setattr(f,"mounts",f.mounts+"38 36 11:0 / /mnt/c rw - iso9660 /dev/sr0 rw\n"),
        ]
        for n,change in enumerate(changes):
            with self.subTest(case=n):
                f=Fake();change(f);self.refused(manifest(),f)
        f=Fake();f.entries+=["sdb1"];f.block["sdb1"]={"dev":"8:17\n","size":"2048\n","ro":"0\n","partition":"1\n"};f.links["sdb1"]=DEST+"sdb/sdb1";f.hold["sdb1"]=()
        self.refused(manifest(),f)
        f=Fake();m=manifest();self.refused(replace(m,state=replace(m.state,device=(8,32))),f)
        f=Fake();self.refused(replace(m,boot=replace(m.boot,size=GIB)),f)
        f=Fake();self.refused(replace(m,boot=replace(m.boot,serial="other")),f)
        f=Fake();self.refused(replace(m,cidata=replace(m.cidata,size=129*1024*1024)),f)

    def test_mountinfo_strict(self):
        for raw in ("", "x"*MAX_MOUNT_BYTES,
                    "36 25 8:1 / / rw - ext4 /dev/sda1 rw",
                    "36 25 8:1 / / rw - ext4 /dev/sda1 rw\n36 25 8:2 / /tmp rw - ext4 /dev/sda2 rw\n",
                    "36 25 8:1 / / rw - ext4 /dev/sda1 rw\n37 25 8:2 / / rw - ext4 /dev/sda2 rw\n",
                    "36 25 8:1 / / ro,rw - ext4 /dev/sda1 rw\n",
                    "36 25 8:1 / /bad\\099 rw - ext4 /dev/sda1 rw\n"):
            with self.subTest(raw_len=len(raw)):
                with self.assertRaises(Refused):parse_mounts(raw)
        self.assertEqual(parse_mounts("36 25 8:1 / /a\\040b ro - ext4 /dev/sda1 ro\n")[0].point,"/a b")

    def test_changed_observation_refuses(self):
        class Changing(Fake):
            def block_names(self):
                ret=super().block_names()
                if self.calls.count("block_names")==2:return ret[:-1]
                return ret
        self.refused(manifest(),Changing())
        class MountChanging(Fake):
            def mountinfo(self):
                ret=super().mountinfo()
                if self.calls.count("mountinfo")==2:return ret+"39 36 8:0 / /mnt/new rw - ext4 /dev/sda rw\n"
                return ret
        self.refused(manifest(),MountChanging())
        class MetadataChanging(Fake):
            def block_field(self,n,f,optional=False):
                if self.calls.count("block_names")==2 and n=="sdb" and f=="ro":return "1\n"
                return super().block_field(n,f,optional)
        self.refused(manifest(),MetadataChanging())

if __name__=="__main__":
    unittest.main()
