from dataclasses import FrozenInstanceError, replace
import unittest

from fence import (
    Capture, ContentReceipt, Credentials, Endpoint, MAX_AGE_NS,
    MAX_PROCESSES, Observation, Owner, Process, SyntheticFence, Volume, VolumeView,
)
from supervisor import SyntheticLease
from test_supervisor import KEY, BINDING, ack, packet

SUPERVISOR = Process(10, 100)
LEADER = Process(20, 200)
DESCENDANT = Process(21, 201)
STRANGER = Process(22, 202)
OWNER = Owner("12345678-1234-1234-1234-123456789abc", SUPERVISOR, 1000, 1001, 1002,
              999, 998, (0, 31), 128)
CREDS = Credentials(61000, 61000, (), (0, 0, 0, 0, 0), True)
ENDPOINT = Endpoint(500, 49100, "127.0.0.1", OWNER.net_ns, 501)
MARKER = "0123456789abcdef0123456789abcdef"
STATE = Volume("/state-fixture", "11111111-1111-1111-1111-111111111111", MARKER,
               40, (252, 1), 2, 12, (0, 56), 17, "/dev/vdb")
CONTENT = Volume("/content-fixture", "22222222-2222-2222-2222-222222222222", MARKER,
                 41, (252, 2), 2, 15, (0, 56), 18, "/dev/vdc")
DIGESTS = (ContentReceipt(STATE.device, 32 << 20, "a"*64, "b"*64),
           ContentReceipt(CONTENT.device, 32 << 20, "c"*64, "d"*64))
CAPTURE = Capture(OWNER, LEADER, CREDS, ENDPOINT, (STATE, CONTENT), DIGESTS)
VIEWS = tuple(VolumeView(v, True, True, True, True, (v.mount_id,), (), (v.raw_path,), "")
              for v in CAPTURE.volumes)


class Fixture:
    def __init__(self):
        self.now = 1_000_000_000
        self.seq = 0
        self.fence = SyntheticFence(fixture=True, capture=CAPTURE, clock=lambda: self.now)

    def sample(self, *, final=False, **change):
        self.seq += 1
        self.now += 1
        base = Observation(self.seq, self.now, OWNER, VIEWS, True, not final, True, True, True,
                           (LEADER,), () if final else (LEADER,), (LEADER,) if final else (),
                           None if final else LEADER, None if final else CREDS,
                           None if final else ENDPOINT, () if final else (LEADER,),
                           () if final else (LEADER,), () if final else (LEADER,),
                           None if final else ENDPOINT.child_lease_inode, DIGESTS if final else ())
        return replace(base, **change)

    def wire(self):
        def observe():
            if self.fence.state == "draining":
                return self.sample(endpoint=None, listener_owners=())
            return self.sample()
        return self.fence.make_wire(key=KEY, observation=observe)


class FenceTests(unittest.TestCase):
    def assert_quarantined(self, f):
        self.assertEqual(f.fence.state, "quarantined")
        self.assertTrue(f.fence.fence_held)
        self.assertIsNone(f.fence.receipt)
        f.fence.begin_reconcile()
        self.assertIsNone(f.fence.reconcile(f.sample(final=True)))
        self.assertEqual(f.fence.state, "quarantined")

    def drain(self):
        f = Fixture()
        self.assertTrue(f.fence.verify_live(f.sample()))
        f.fence.begin_reconcile()
        return f

    def test_explicit_immutable_capture_and_bad_identity(self):
        with self.assertRaises(ValueError):
            SyntheticFence(capture=CAPTURE)
        with self.assertRaises(FrozenInstanceError):
            CAPTURE.volumes[0].mount_id = 99
        for bad in (
            replace(CAPTURE, volumes=list(CAPTURE.volumes)),
            replace(CAPTURE, owner=replace(OWNER, net_ns=OWNER.outer_net_ns)),
            replace(CAPTURE, leader=replace(LEADER, pid=SUPERVISOR.pid)),
            replace(CAPTURE, endpoint=replace(ENDPOINT, address="192.168.10.1")),
            replace(CAPTURE, endpoint=replace(ENDPOINT, net_ns=OWNER.outer_net_ns)),
            replace(CAPTURE, volumes=(STATE, replace(CONTENT, device=STATE.device))),
            replace(CAPTURE, volumes=(STATE, replace(CONTENT, raw_node_inode=STATE.raw_node_inode))),
            replace(CAPTURE, content=(DIGESTS[1], DIGESTS[0])),
            replace(CAPTURE, credentials=replace(CREDS, caps=(0, 0, 0, 0, False))),
        ):
            with self.subTest(case=type(bad).__name__), self.assertRaises(ValueError):
                SyntheticFence(fixture=True, capture=bad)

    def test_wire_ack_never_releases_fence_and_two_fresh_final_receipts(self):
        f = Fixture()
        lease = f.wire()
        with self.assertRaises(ValueError):
            f.wire()
        for kind, sequence in (("acquire", 1), ("verify", 2)):
            ack(lease.respond(packet(kind, sequence)), kind, sequence)
        self.assertTrue(f.fence.begin_graceful_stop(f.sample()))
        ack(lease.respond(packet("drain", 3)), "drain", 3)
        self.assertTrue(lease.clean_receipt)
        self.assertTrue(f.fence.note_wire(lease))
        self.assertTrue(f.fence.clean_wire)
        self.assertTrue(f.fence.fence_held)
        self.assertIsNone(f.fence.receipt)
        self.assertIsNone(f.fence.reconcile(f.sample(final=True)))
        receipt = f.fence.reconcile(f.sample(final=True))
        self.assertEqual(receipt.capture, CAPTURE)
        self.assertEqual(receipt.reaped, (LEADER,))
        self.assertEqual(receipt.final_content, DIGESTS)
        self.assertLess(receipt.first_observed_ns, receipt.observed_ns)
        self.assertEqual((receipt.first_sequence, receipt.final_sequence), (5, 6))
        self.assertTrue(f.fence.fence_held)
        self.assertEqual(f.fence.state, "eligible-synthetic")
        self.assertFalse(f.fence.note_wire(lease))
        self.assertIsNone(lease.respond(packet("verify", 4)))

    def test_unrelated_or_late_wire_cannot_make_receipt(self):
        f = Fixture()
        unrelated = SyntheticLease(fixture=True, key=KEY, binding=BINDING, observation=lambda: True)
        ack(unrelated.respond(packet()), "acquire", 1)
        ack(unrelated.respond(packet("drain", 2)), "drain", 2)
        self.assertFalse(f.fence.note_wire(unrelated))
        self.assertFalse(f.fence.clean_wire)
        actual = f.wire()
        ack(actual.respond(packet()), "acquire", 1)
        self.assertTrue(f.fence.begin_graceful_stop(f.sample()))
        # Actual clean application receipt came in, but owner independently
        # began reconciliation before consuming it. Late ACK is not evidence.
        ack(actual.respond(packet("drain", 2)), "drain", 2)
        f.fence.begin_reconcile()
        self.assertFalse(f.fence.note_wire(actual))
        self.assertFalse(f.fence.clean_wire)
        self.assertIsNone(f.fence.receipt)

    def test_unknown_or_changed_kernel_observations_sticky(self):
        for bad in (
            {"complete": None}, {"owner": None},
            {"owner": replace(OWNER, boot_id="12345678-1234-1234-1234-123456789abd")},
            {"owner": replace(OWNER, mount_ns=2000)},
            {"owner": replace(OWNER, net_ns=2001)},
            {"owner": replace(OWNER, pid_ns=2002)},
            {"owner": replace(OWNER, supervisor=replace(SUPERVISOR, start_ticks=101))},
            {"owner": replace(OWNER, cgroup_inode=129)},
            {"nondelegated": None}, {"migration_blocked": False}, {"device_acl_exact": None},
            {"credentials": replace(CREDS, uid=0)},
            {"credentials": replace(CREDS, caps=(0, 0, 1, 0, 0))},
            {"credentials": replace(CREDS, supplementary=(12,))},
            {"credentials": replace(CREDS, no_new_privs=False)},
            {"credentials": None}, {"endpoint": replace(ENDPOINT, child_lease_inode=999)},
            {"endpoint": replace(ENDPOINT, listener_inode=999)},
            {"populated": 1}, {"populated": False}, {"fd_holders": None},
            {"fd_holders": (STRANGER,)}, {"listener_owners": ()}, {"leader_now": None},
        ):
            with self.subTest(field=next(iter(bad))):
                f = Fixture()
                self.assertFalse(f.fence.verify_live(f.sample(**bad)))
                self.assert_quarantined(f)

    def test_exact_volume_identity_read_only_and_alias_fence(self):
        for view in (
            replace(VIEWS[0], mount_ro=False),
            replace(VIEWS[0], superblock_ro=None),
            replace(VIEWS[0], raw_block_ro=False),
            replace(VIEWS[0], private_propagation=False),
            replace(VIEWS[0], aliases=(40, 42)),
            replace(VIEWS[0], nested_mounts=(42,)),
            replace(VIEWS[0], raw_aliases=(STATE.raw_path, "/dev/alias")),
            replace(VIEWS[0], uuid_target=None),
            replace(VIEWS[0], uuid_target=CONTENT.raw_path),
            replace(VIEWS[0], volume=replace(STATE, mount_id=50)),
            replace(VIEWS[0], volume=replace(STATE, root_inode=3)),
            replace(VIEWS[0], volume=replace(STATE, marker_inode=13)),
            replace(VIEWS[0], volume=replace(STATE, raw_node_inode=20)),
            replace(VIEWS[0], volume=replace(STATE, raw_path="/dev/vdd")),
            replace(VIEWS[0], volume=replace(STATE, uuid=CONTENT.uuid)),
            replace(VIEWS[0], volume=replace(STATE, device=(252, 9))),
        ):
            f = Fixture()
            self.assertFalse(f.fence.verify_live(f.sample(volumes=(view, VIEWS[1]))))
            self.assert_quarantined(f)

    def test_replayed_stale_future_rollback_and_unbounded_observations(self):
        f = Fixture()
        first = f.sample()
        self.assertTrue(f.fence.verify_live(first))
        self.assertFalse(f.fence.verify_live(first))
        self.assert_quarantined(f)
        for make in (
            lambda f: f.sample(sequence=True), lambda f: f.sample(sequence=2),
            lambda f: f.sample(observed_ns=f.now-MAX_AGE_NS-100),
            lambda f: f.sample(observed_ns=f.now+100),
            lambda f: f.sample(tracked=tuple(Process(1000+i, 3000+i) for i in range(MAX_PROCESSES+1))),
        ):
            f = Fixture()
            self.assertFalse(f.fence.verify_live(make(f)))
            self.assert_quarantined(f)
        f = Fixture()
        self.assertTrue(f.fence.verify_live(f.sample()))
        f.now -= 100
        self.assertFalse(f.fence.verify_live(f.sample()))
        self.assert_quarantined(f)

    def test_known_descendant_denies_serving_until_whole_tree_reaped(self):
        f = Fixture()
        lease = f.wire()
        ack(lease.respond(packet()), "acquire", 1)
        # A known descendant needs complete physical reconciliation. No
        # release merely because the known original leader later disappears.
        self.assertFalse(f.fence.verify_live(f.sample(tracked=(LEADER, DESCENDANT),
            members=(LEADER, DESCENDANT), fd_holders=(LEADER, DESCENDANT))))
        self.assertEqual(f.fence.state, "reconciling")
        self.assertIsNone(lease.respond(packet("verify", 2)))
        self.assertFalse(f.fence.note_wire(lease))
        lingering = f.sample(final=True, tracked=(LEADER, DESCENDANT), members=(DESCENDANT,),
                             populated=True, fd_holders=(DESCENDANT,), listener_owners=(DESCENDANT,),
                             endpoint=ENDPOINT, lease_owners=(DESCENDANT,),
                             lease_inode=ENDPOINT.child_lease_inode, content=())
        self.assertIsNone(f.fence.reconcile(lingering))
        self.assertTrue(f.fence.fence_held)
        fully = dict(tracked=(LEADER, DESCENDANT), reaped=(LEADER, DESCENDANT))
        self.assertIsNone(f.fence.reconcile(f.sample(final=True, **fully)))
        receipt = f.fence.reconcile(f.sample(final=True, **fully))
        self.assertEqual(receipt.reaped, (LEADER, DESCENDANT))
        self.assertTrue(f.fence.fence_held)

    def test_disappearance_pid_reuse_or_reap_without_exact_identity_denied(self):
        f = Fixture()
        self.assertTrue(f.fence.verify_live(f.sample()))
        reused = replace(LEADER, start_ticks=300)
        self.assertFalse(f.fence.verify_live(f.sample(tracked=(reused,), members=(reused,), leader_now=reused)))
        self.assert_quarantined(f)
        f = self.drain()
        self.assertIsNone(f.fence.reconcile(f.sample(final=True, tracked=(reused,), reaped=(reused,))))
        self.assert_quarantined(f)
        f = self.drain()
        self.assertIsNone(f.fence.reconcile(f.sample(final=True, reaped=(), content=())))
        self.assertEqual(f.fence.state, "reconciling")
        self.assertIsNone(f.fence.receipt)
        self.assertIsNone(f.fence.reconcile(f.sample(final=True)))
        self.assertIsNotNone(f.fence.reconcile(f.sample(final=True)))
        f = self.drain()
        self.assertIsNone(f.fence.reconcile(f.sample(final=True)))
        self.assertIsNone(f.fence.reconcile(f.sample(final=True, reaped=(), content=())))
        self.assert_quarantined(f)

    def test_unknown_fd_listener_and_content_receipt_fail_closed(self):
        for bad in (
            {"fd_holders": None}, {"fd_holders": (STRANGER,)}, {"listener_owners": (LEADER,)},
            {"content": ()}, {"content": (DIGESTS[0],)},
            {"content": (replace(DIGESTS[0], raw_sha256="e"*64), DIGESTS[1])},
            {"content": (replace(DIGESTS[0], tree_sha256="e"*64), DIGESTS[1])},
            {"content": (replace(DIGESTS[0], size_bytes=1), DIGESTS[1])},
            {"content": (DIGESTS[1], DIGESTS[0])},
            {"volumes": (replace(VIEWS[0], raw_block_ro=None), VIEWS[1])},
        ):
            f = self.drain()
            self.assertIsNone(f.fence.reconcile(f.sample(final=True, **bad)))
            self.assert_quarantined(f)

    def test_final_receipt_requires_two_adjacent_fresh_snapshots_and_expires(self):
        f = self.drain()
        self.assertIsNone(f.fence.reconcile(f.sample(final=True)))
        f.now += MAX_AGE_NS + 1
        self.assertIsNone(f.fence.reconcile(f.sample(final=True)))
        self.assertIsNotNone(f.fence.reconcile(f.sample(final=True)))
        f.now += MAX_AGE_NS + 1
        self.assertIsNone(f.fence.receipt)
        self.assertEqual(f.fence.state, "reconciling")
        self.assertTrue(f.fence.fence_held)
        self.assertIsNone(f.fence.reconcile(f.sample(final=True)))
        self.assertIsNotNone(f.fence.reconcile(f.sample(final=True)))
        # Retained later uncertainty invalidates the previously issued receipt.
        self.assertIsNone(f.fence.reconcile(f.sample(final=True, complete=None)))
        self.assert_quarantined(f)

    def test_actual_wire_observation_unknown_or_late_ack_stays_quarantined(self):
        f = Fixture()
        def bad_source():
            raise RuntimeError("opaque fixture observation failed")
        lease = f.fence.make_wire(key=KEY, observation=bad_source)
        self.assertIsNone(lease.respond(packet()))
        self.assertFalse(f.fence.note_wire(lease))
        self.assert_quarantined(f)
        f = Fixture()
        lease = f.wire()
        ack(lease.respond(packet()), "acquire", 1)
        lease.disconnect()
        self.assertTrue(f.fence.note_wire(lease))
        self.assertFalse(f.fence.clean_wire)
        self.assertEqual(f.fence.state, "reconciling")
        self.assertIsNone(f.fence.receipt)


if __name__ == "__main__":
    unittest.main()
