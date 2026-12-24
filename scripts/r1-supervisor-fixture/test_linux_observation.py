from dataclasses import replace
import stat
import unittest

from fence import SyntheticFence
from linux_observation import (
    BlockNode, FDRecord, INITIAL_ID_MAP, PinFD, ProcSnapshot, SnapshotBundle, StatMeta, VolumeSnapshot,
    assemble_observation, ext4_uuid, parse_cgroup_events, parse_cgroup_membership, parse_cgroup_procs,
    parse_fdinfo, parse_id_map, parse_mountinfo, parse_ns_link, parse_proc_stat, parse_status,
    tcp_listeners, unix_socket_types, volume_views,
)
from test_fence import CAPTURE, CONTENT, CREDS, DIGESTS, ENDPOINT, LEADER, OWNER, STATE, SUPERVISOR

MOUNTINFO = (b"1 2 0:29 / / rw - ext4 /dev/vda rw\n"
             b"3 1 0:31 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
             + b"".join(f"{v.mount_id} 1 {v.device[0]}:{v.device[1]} / {v.path} ro,nosuid,nodev,noexec - ext4 {v.raw_path} ro\n".encode()
                        for v in CAPTURE.volumes))
CGPATH = "/mounvix-r1-synthetic"
IDMAP = b"         0          0 4294967295\n"
TCP = b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
TCP6 = TCP.replace(b"rem_address", b"remote_address")
UNIX = b"Num       RefCount Protocol Flags    Type St Inode Path\n"


def meta(dev, inode, mode, uid=0, gid=0, nlink=1, rdev=(0, 0)):
    return StatMeta(dev, inode, mode, uid, gid, nlink, rdev)


def superblock(uuid):
    raw = bytearray(128)
    raw[0x38:0x3a] = b"\x53\xef"
    raw[0x68:0x78] = bytes.fromhex(uuid.replace("-", ""))
    return bytes(raw)


def volume_snapshot(v):
    root = meta(v.device, v.root_inode, stat.S_IFDIR | 0o700, CREDS.uid, CREDS.gid, 2)
    marker = meta(v.device, v.marker_inode, stat.S_IFREG | 0o600, CREDS.uid, CREDS.gid)
    node = meta(v.raw_node_fs, v.raw_node_inode, stat.S_IFBLK | 0o440, 0, CREDS.gid, rdev=v.device)
    return VolumeSnapshot(v.path, root, marker, v.marker.encode(), v.raw_path, node,
                          superblock(v.uuid), b"1\n", "", None)


VOLUMES = tuple(volume_snapshot(v) for v in CAPTURE.volumes)
NODES = tuple(BlockNode(v.raw_path, v.raw) for v in VOLUMES)
CGMETA = meta(OWNER.cgroup_device, OWNER.cgroup_inode, stat.S_IFDIR | 0o755)
PIN = PinFD(3, STATE.mount_id, VOLUMES[0].root)


def statline(pid, tick):
    return f"{pid} (owned ) tricky\ncomm) S ".encode() + b" ".join([b"0"]*18+[str(tick).encode()]+[b"0"]*30) + b"\n"


def statusline(pid, uid=0, gid=0, caps=0, groups=b""):
    return (f"Name:\tfixture\nPid:\t{pid}\nTgid:\t{pid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
            f"Gid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t".encode() + groups + b"\n"
            + b"".join(f"{key}:\t{caps:016x}\n".encode() for key in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
            + b"NoNewPrivs:\t1\n")


def links(mnt, net, pidns, user=5000):
    return tuple(f"{k}:[{n}]".encode() for k,n in zip(("mnt","net","pid","user"),(mnt,net,pidns,user)))


def fd(num, target, info_mid, metadata, flags=b"0100000"):
    info = b"pos:\t0\nflags:\t"+flags+b"\nmnt_id:\t"+str(info_mid).encode()+b"\nino:\t"+str(metadata.inode).encode()+b"\n"
    return FDRecord(num, target, info, metadata, target, info, metadata)


def proc(pid, tick, *, child=False, outer=False, fds=(), cgroup=None):
    raw = statline(pid,tick)
    st = statusline(pid, CREDS.uid if child else 0, CREDS.gid if child else 0)
    ns = links(OWNER.outer_mount_ns if outer else OWNER.mount_ns,
               OWNER.outer_net_ns if outer else OWNER.net_ns, OWNER.pid_ns)
    cg = f"0::{cgroup or (CGPATH if child else '/init.scope')}\n".encode()
    numbers = tuple(x.number for x in fds)
    return ProcSnapshot(raw, raw, st, st, ns, ns, IDMAP, IDMAP, IDMAP, IDMAP,
                        cg, cg, numbers, fds, numbers)


def live_fds():
    return (
        fd(4, f"socket:[{ENDPOINT.child_lease_inode}]".encode(), 9,
           meta((0,9), ENDPOINT.child_lease_inode, stat.S_IFSOCK|0o777), b"02"),
        fd(5, f"socket:[{ENDPOINT.listener_inode}]".encode(), 9,
           meta((0,9), ENDPOINT.listener_inode, stat.S_IFSOCK|0o777), b"02"),
        fd(6, STATE.raw_path.encode(), 11, VOLUMES[0].raw),
    )


def bundle(final=False, seq=1):
    p1 = proc(1, 1, outer=True)
    supervisor = proc(SUPERVISOR.pid, SUPERVISOR.start_ticks,
                      fds=(fd(3, STATE.path.encode(), STATE.mount_id, VOLUMES[0].root),))
    records = (p1, supervisor) if final else (p1, supervisor, proc(LEADER.pid, LEADER.start_ticks, child=True, fds=live_fds()))
    pids = (1, SUPERVISOR.pid) if final else (1, SUPERVISOR.pid, LEADER.pid)
    cp = b"" if final else f"{LEADER.pid}\n".encode()
    events = b"populated 0\nfrozen 0\n" if final else b"populated 1\nfrozen 0\n"
    tcp = TCP if final else TCP + f"  0: 0100007F:{ENDPOINT.port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000 20001 0 {ENDPOINT.listener_inode} 1 0000000000000000\n".encode()
    unix = UNIX if final else UNIX + f"0000000000000000: 00000003 00000000 00000000 0005 03 {ENDPOINT.child_lease_inode}\n".encode()
    return SnapshotBundle(
        seq, 1_000_000_000+seq, (OWNER.boot_id+"\n").encode(), MOUNTINFO, MOUNTINFO,
        VOLUMES, VOLUMES, NODES, NODES, True, CGPATH, CGMETA, CGMETA, b"domain\n", cp, cp, events, events, (),
        True, True, True, pids, records, pids, True, (LEADER,), (LEADER,) if final else (), (PIN,),
        tcp, TCP6, tcp, TCP6, unix, unix, DIGESTS if final else (),
    )


class LinuxObservationTests(unittest.TestCase):
    def test_mountinfo_escaped_fields_and_exact_records(self):
        records = parse_mountinfo(MOUNTINFO)
        self.assertEqual(records[-1].mount_id, CONTENT.mount_id)
        self.assertTrue(records[-1].private)
        record, = parse_mountinfo(b"33 1 8:1 / /escaped\\040space\\134name ro - ext4 /dev/vdb ro\n")
        self.assertEqual(record.point, "/escaped space\\name")
        for raw in (MOUNTINFO[:-1], MOUNTINFO+b"40 1 1:1 / /x ro - ext4 /dev/b ro\n",
                    b"1 2 8:01 / /x ro - ext4 /dev/b ro\n", b"1 2 8:1 / /bad\\999 ro - ext4 /dev/b ro\n",
                    b"1 2 8:1 / /x ro,rw - ext4 /dev/b ro\n", b"1 2 8:1 / /x ro strange:4 - ext4 /dev/b ro\n"):
            with self.subTest(raw_len=len(raw)), self.assertRaises(ValueError):
                parse_mountinfo(raw)

    def test_proc_stat_uses_exact_field22_and_robust_comm(self):
        stamp = parse_proc_stat(statline(LEADER.pid, LEADER.start_ticks))
        self.assertEqual(stamp.process(), LEADER)
        for raw in (b"1 (x) S 0\n", statline(20,0), statline(20,200)[:-1],
                    statline(20,200).replace(b") S ", b") Z bad ")):
            with self.assertRaises(ValueError):
                parse_proc_stat(raw)

    def test_status_namespace_and_id_map(self):
        raw = statusline(LEADER.pid, CREDS.uid, CREDS.gid)
        self.assertEqual(parse_status(raw).credentials(), CREDS)
        self.assertEqual(parse_ns_link(b"mnt:[1000]","mnt"), OWNER.mount_ns)
        self.assertEqual(parse_id_map(IDMAP), INITIAL_ID_MAP)
        self.assertEqual(parse_id_map(b"0 1000 1\n1 1001 3\n"), ((0,1000,1),(1,1001,3)))
        for invalid in (b"mnt:[0]",b"mnt:[01]",b"net:[1000]",b"mnt:[1000]\n"):
            with self.assertRaises(ValueError): parse_ns_link(invalid,"mnt")
        for invalid in (b"0 1 0\n",b"0 0 4294967296\n",b"0 0 10\n1 20 2\n",
                        b"0 0 10\n11 1 2\n"):
            with self.assertRaises(ValueError): parse_id_map(invalid)
        for bad in (raw.replace(b"CapAmb:",b"CapBnd:"), raw.replace(b"NoNewPrivs:\t1",b"NoNewPrivs:\t0"),
                    raw.replace(b"Groups:\t\n",b"Groups:\t1\n"),
                    raw.replace(b"0000000000000000",b"0000000000000001",1)):
            with self.assertRaises(ValueError): parse_status(bad).credentials()

    def test_cgroup_and_fdinfo_bounded_strict(self):
        self.assertEqual(parse_cgroup_procs(b"42\n20\n"),(20,42))
        self.assertEqual(parse_cgroup_procs(b""),())
        self.assertEqual(parse_cgroup_events(b"frozen 0\npopulated 1\n"),(True,False))
        self.assertEqual(parse_cgroup_membership(b"0::/some-group\n"),"/some-group")
        for x in (b"20\n20\n", b"0\n", b"1", b"\n", b"01\n"):
            with self.assertRaises(ValueError): parse_cgroup_procs(x)
        for x in (b"populated 0\n", b"populated 0\nfrozen 2\n",b"populated 0\npopulated 1\nfrozen 0\n"):
            with self.assertRaises(ValueError): parse_cgroup_events(x)
        for x in (b"0::/../x\n",b"1:cpu:/x\n",b"0::/x\n0::/y\n"):
            with self.assertRaises(ValueError): parse_cgroup_membership(x)
        info = live_fds()[0].info
        self.assertEqual(parse_fdinfo(info).inode, ENDPOINT.child_lease_inode)
        for raw in (info.replace(b"ino:",b"mnt_id:"), info.replace(b"flags:\t02",b"flags:\t08"),info[:-1]):
            with self.assertRaises(ValueError): parse_fdinfo(raw)

    def test_volume_raw_uuid_alias_and_unknown(self):
        self.assertEqual(ext4_uuid(superblock(STATE.uuid)),STATE.uuid)
        self.assertEqual(tuple(x.volume for x in volume_views(CAPTURE,MOUNTINFO,VOLUMES,NODES,True)),CAPTURE.volumes)
        for bad in (
            replace(VOLUMES[0], superblock=superblock(CONTENT.uuid)),
            replace(VOLUMES[0], superblock=bytes(128)),
            replace(VOLUMES[0], block_ro=b"0\n"),
            replace(VOLUMES[0], raw=replace(VOLUMES[0].raw, mode=stat.S_IFBLK|0o660)),
            replace(VOLUMES[0], uuid_target=None),
            replace(VOLUMES[0], uuid_target=STATE.raw_path),
            replace(VOLUMES[0], marker_bytes=b"wrong"),
            replace(VOLUMES[0], root=replace(VOLUMES[0].root,uid=0)),
        ):
            with self.assertRaises(ValueError): volume_views(CAPTURE,MOUNTINFO,(bad,VOLUMES[1]),NODES,True)
        for bad in (MOUNTINFO.replace(b"ext4 /dev/vdb ro", b"ext4 /dev/vdb rw"),
                    MOUNTINFO.replace(b"ro,nosuid,nodev,noexec -", b"ro,nosuid,nodev,noexec shared:9 -",1),
                    MOUNTINFO+b"60 40 252:1 / /state-fixture/new ro - ext4 /dev/vdb ro\n",
                    MOUNTINFO+b"60 1 252:1 / /alias ro - ext4 /dev/vdb ro\n"):
            with self.assertRaises(ValueError): volume_views(CAPTURE,bad,VOLUMES,NODES,True)
        with self.assertRaises(ValueError): volume_views(CAPTURE,MOUNTINFO,VOLUMES,NODES,None)

    def test_tcp4_tcp6_and_unix_listener_identity(self):
        b = bundle()
        self.assertEqual(tcp_listeners(b.tcp4),((ENDPOINT.listener_inode,ENDPOINT.address,ENDPOINT.port),))
        ipv6 = TCP6 + b" 0: 00000000000000000000000001000000:1234 00000000000000000000000000000000:0000 0A 0:0 00:0 0 1 0 123\n"
        self.assertEqual(tcp_listeners(ipv6,ipv6=True),((123,"::1",0x1234),))
        self.assertEqual(unix_socket_types(b.unix_sockets)[ENDPOINT.child_lease_inode],(5,3))
        with self.assertRaises(ValueError): tcp_listeners(b.tcp4+b.tcp4.splitlines()[1]+b"\n")

    def test_assembly_live_and_complete_retained_fence_reconcile(self):
        live = bundle()
        now = [live.observed_ns]
        f = SyntheticFence(fixture=True,capture=CAPTURE,clock=lambda:now[0])
        obs = assemble_observation(CAPTURE,live)
        self.assertEqual(obs.owner,OWNER)
        self.assertEqual(obs.members,(LEADER,))
        self.assertEqual(obs.fd_holders,(LEADER,))
        self.assertEqual(obs.listener_owners,(LEADER,))
        self.assertTrue(f.verify_live(obs))
        f.begin_reconcile()
        for seq in (2,3):
            sample = bundle(final=True,seq=seq)
            now[0] = sample.observed_ns
            receipt = f.reconcile(assemble_observation(CAPTURE,sample))
        self.assertEqual(receipt.final_content,DIGESTS)
        self.assertTrue(f.fence_held)

    def test_incomplete_or_changed_capture_refuses_assembly(self):
        b = bundle()
        child = b.process_records[-1]
        bad_fd = replace(child.fds[0], info_after=child.fds[0].info.replace(b"flags:\t02",b"flags:\t00"))
        for bad in (
            replace(b,process_inventory_complete=None),replace(b,pids_after=b.pids_after[:-1]),
            replace(b,process_records=b.process_records[:-1]),replace(b,device_inventory_complete=False),
            replace(b,cgroup_events_after=b"populated 0\nfrozen 0\n"),replace(b,cgroup_children=("nested",)),
            replace(b,cgroup_procs_after=b""),replace(b,device_acl_exact=None),
            replace(b,mountinfo_after=MOUNTINFO+b"60 1 252:1 / /alias ro - ext4 /dev/vdb ro\n"),
            replace(b,process_records=(*b.process_records[:-1],replace(child,fd_after=child.fd_after[:-1]))),
            replace(b,process_records=(*b.process_records[:-1],replace(child,stat_after=statline(LEADER.pid,300)))),
            replace(b,process_records=(*b.process_records[:-1],replace(child,uid_map_after=b"0 1000 1\n"))),
            replace(b,process_records=(*b.process_records[:-1],replace(child,fd_before=child.fd_before[:-1]))),
            replace(b,process_records=(*b.process_records[:-1],replace(child,fds=(bad_fd,*child.fds[1:])))),
            replace(b,tcp4_after=TCP),
            replace(b,unix_sockets=b.unix_sockets.replace(b"0005 03",b"0001 03"),
                      unix_sockets_after=b.unix_sockets.replace(b"0005 03",b"0001 03")),
        ):
            with self.assertRaises(ValueError): assemble_observation(CAPTURE,bad)

    def test_unexpected_raw_fd_or_pin_identity_cannot_disappear(self):
        b = bundle()
        supervisor = b.process_records[1]
        # Unknown pin metadata cannot be silently excluded.
        with self.assertRaises(ValueError):
            assemble_observation(CAPTURE,replace(b,pins=(replace(PIN,mount_id=999),)))
        # Even a caller-supplied pin receipt cannot exclude an alias mount.
        aliased = fd(3, b"/alias", 999, VOLUMES[0].root)
        aliased_sup = replace(supervisor, fds=(aliased,))
        with self.assertRaises(ValueError):
            assemble_observation(CAPTURE,replace(b,pins=(replace(PIN,mount_id=999),),
                                 process_records=(b.process_records[0], aliased_sup, b.process_records[2])))
        # Without the independently supplied exact supervisor pin, its FD is
        # retained in the derived observation; the existing fence rejects it.
        obs = assemble_observation(CAPTURE,replace(b,pins=()))
        self.assertIn(SUPERVISOR,obs.fd_holders)
        f = SyntheticFence(fixture=True,capture=CAPTURE,clock=lambda:b.observed_ns)
        self.assertFalse(f.verify_live(obs))
        self.assertTrue(f.fence_held)


if __name__ == "__main__":
    unittest.main()
