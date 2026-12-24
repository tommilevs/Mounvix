from dataclasses import replace
import unittest

from fence import SyntheticFence
from linux_observation import assemble_observation
from supervisor import SyntheticLease, TTL_NS
from test_fence import CAPTURE, CREDS, ENDPOINT, Fixture, LEADER, OWNER, VIEWS
from test_linux_observation import bundle, TCP
from test_supervisor import BINDING, KEY, ack, packet


class DrainPhaseTests(unittest.TestCase):
    def assert_uncertain(self, fixture, lease):
        self.assertEqual(lease.protocol_state, "reconcile-required")
        self.assertFalse(lease.clean_receipt)
        self.assertFalse(fixture.fence.clean_wire)
        self.assertTrue(fixture.fence.fence_held)
        self.assertIsNone(fixture.fence.receipt)

    def test_kind_is_observed_only_after_authenticated_request(self):
        kinds = []
        lease = SyntheticLease(fixture=True, key=KEY, binding=BINDING,
                               operation_observation=lambda kind: kinds.append(kind) or True)
        ack(lease.respond(packet()), "acquire", 1)
        ack(lease.respond(packet("verify", 2)), "verify", 2)
        ack(lease.respond(packet("drain", 3)), "drain", 3)
        self.assertEqual(kinds, ["acquire", "verify", "drain"])
        unexpected = []
        denied = SyntheticLease(fixture=True, key=KEY, binding=BINDING,
                                operation_observation=lambda kind: unexpected.append(kind) or True)
        self.assertIsNone(denied.respond(packet().replace(b"acquire", b"verify")))
        self.assertEqual(unexpected, [])
        with self.assertRaises(ValueError):
            SyntheticLease(fixture=True, key=KEY, binding=BINDING,
                           observation=lambda: True, operation_observation=lambda kind: True)

    def test_explicit_stop_then_clean_listener_closed_drain_and_full_reap(self):
        f = Fixture()
        lease = f.wire()
        ack(lease.respond(packet()), "acquire", 1)
        ack(lease.respond(packet("verify", 2)), "verify", 2)
        self.assertTrue(f.fence.begin_graceful_stop(f.sample()))
        self.assertEqual(f.fence.state, "draining")
        ack(lease.respond(packet("drain", 3)), "drain", 3)
        self.assertTrue(f.fence.note_wire(lease))
        self.assertTrue(f.fence.clean_wire)
        self.assertTrue(f.fence.fence_held)
        self.assertIsNone(f.fence.receipt)
        self.assertIsNone(f.fence.reconcile(f.sample(final=True)))
        receipt = f.fence.reconcile(f.sample(final=True))
        self.assertEqual(receipt.reaped, (LEADER,))
        self.assertTrue(f.fence.fence_held)

    def test_unexpected_or_duplicate_drain_cannot_grant(self):
        f = Fixture()
        lease = f.wire()
        ack(lease.respond(packet()), "acquire", 1)
        seq = f.seq
        self.assertIsNone(lease.respond(packet("drain", 2)))
        self.assertEqual(f.seq, seq, "unexpected drain collected evidence")
        self.assert_uncertain(f, lease)
        self.assertFalse(f.fence.note_wire(lease))
        f = Fixture()
        lease = f.wire()
        ack(lease.respond(packet()), "acquire", 1)
        self.assertTrue(f.fence.begin_graceful_stop(f.sample()))
        ack(lease.respond(packet("drain", 2)), "drain", 2)
        self.assertIsNone(lease.respond(packet("drain", 2)))
        self.assert_uncertain(f, lease)
        self.assertTrue(f.fence.note_wire(lease))
        self.assertFalse(f.fence.clean_wire)

    def test_late_packet_after_recorded_ack_invalidates_current_wire_receipt(self):
        f = Fixture()
        lease = f.wire()
        ack(lease.respond(packet()), "acquire", 1)
        self.assertTrue(f.fence.begin_graceful_stop(f.sample()))
        ack(lease.respond(packet("drain", 2)), "drain", 2)
        self.assertTrue(f.fence.note_wire(lease))
        self.assertTrue(f.fence.clean_wire)
        self.assertIsNone(lease.respond(packet("drain", 2)))
        self.assertFalse(lease.clean_receipt)
        self.assertFalse(f.fence.clean_wire)
        self.assertFalse(f.fence.note_wire(lease))
        self.assertTrue(f.fence.fence_held)
        self.assertIsNone(f.fence.receipt)
        # Reconciliation evidence is independently permitted even when the
        # wire receipt is no longer clean; it still cannot release the fence.
        self.assertIsNone(f.fence.reconcile(f.sample(final=True)))
        self.assertIsNotNone(f.fence.reconcile(f.sample(final=True)))
        self.assertFalse(f.fence.clean_wire)
        self.assertTrue(f.fence.fence_held)

    def test_slow_shutdown_verify_ticker_denied_and_late_drain_uncertain(self):
        for kind in ("acquire", "verify"):
            with self.subTest(kind=kind):
                f = Fixture()
                lease = f.wire()
                ack(lease.respond(packet()), "acquire", 1)
                self.assertTrue(f.fence.begin_graceful_stop(f.sample()))
                seq = f.seq
                self.assertIsNone(lease.respond(packet(kind, 2)))
                self.assertEqual(f.seq, seq, "revoked operation collected evidence")
                self.assert_uncertain(f, lease)
                self.assertIsNone(lease.respond(packet("drain", 3)))
                # Repeated acquire is rejected by the authenticated wire
                # state machine before calling the observation callback.
                if kind == "acquire":
                    self.assertTrue(f.fence.note_wire(lease))
                else:
                    self.assertFalse(f.fence.note_wire(lease))
                self.assertEqual(f.fence.state, "reconciling")
                # Uncertain wire state does not erase the separate physical
                # reconciliation requirement or free anything.
                self.assertIsNone(f.fence.reconcile(f.sample(final=True)))
                self.assertIsNotNone(f.fence.reconcile(f.sample(final=True)))
                self.assertTrue(f.fence.fence_held)

    def test_stop_requires_active_wire_fresh_full_live_observation(self):
        f = Fixture()
        f.wire()
        self.assertFalse(f.fence.begin_graceful_stop(f.sample()))
        f = Fixture()
        lease = f.wire()
        ack(lease.respond(packet()), "acquire", 1)
        f.now += TTL_NS
        self.assertFalse(f.fence.begin_graceful_stop(f.sample()))
        self.assert_uncertain(f, lease)
        self.assertEqual(f.fence.state, "reconciling")
        for change in ({"endpoint": None, "listener_owners": ()}, {"lease_owners": ()},
                       {"credentials": replace(CREDS, uid=0)},
                       {"owner": replace(OWNER, net_ns=9999)}):
            f = Fixture()
            lease = f.wire()
            ack(lease.respond(packet()), "acquire", 1)
            self.assertFalse(f.fence.begin_graceful_stop(f.sample(**change)))
            self.assertEqual(f.fence.state, "quarantined")
            self.assertTrue(f.fence.fence_held)

    def test_drain_listener_absence_exact_lease_and_owner_required(self):
        for bad in ({"endpoint": ENDPOINT, "listener_owners": (LEADER,)},
                    {"lease_owners": (), "lease_inode": None},
                    {"lease_inode": ENDPOINT.child_lease_inode+1},
                    {"lease_owners": None},
                    {"credentials": replace(CREDS, caps=(0,0,1,0,0))},
                    {"volumes": (replace(VIEWS[0], raw_block_ro=False), VIEWS[1])},
                    {"complete": None}):
            f = Fixture()
            def observation():
                if f.fence.state == "draining":
                    defaults = {"endpoint": None, "listener_owners": ()}
                    defaults.update(bad)
                    return f.sample(**defaults)
                return f.sample()
            lease = f.fence.make_wire(key=KEY, observation=observation)
            ack(lease.respond(packet()), "acquire", 1)
            self.assertTrue(f.fence.begin_graceful_stop(f.sample()))
            self.assertIsNone(lease.respond(packet("drain", 2)))
            self.assertEqual(f.fence.state, "quarantined")
            self.assert_uncertain(f, lease)

    def test_uncertain_app_drain_ack_still_reconcile_only(self):
        f = Fixture()
        lease = f.wire()
        ack(lease.respond(packet()), "acquire", 1)
        self.assertTrue(f.fence.begin_graceful_stop(f.sample()))
        ack(lease.respond(packet("drain", 2, uncertain=True)), "drain", 2, uncertain=True)
        self.assertTrue(f.fence.note_wire(lease))
        self.assert_uncertain(f, lease)

    def test_parser_separates_closed_listener_from_live_lease_socket(self):
        base = bundle()
        child = base.process_records[-1]
        fds = tuple(f for f in child.fds if f.number != 5)
        ids = tuple(f.number for f in fds)
        child = replace(child, fds=fds, fd_before=ids, fd_after=ids)
        raw = replace(base, process_records=(*base.process_records[:-1], child),
                      tcp4=TCP, tcp4_after=TCP)
        obs = assemble_observation(CAPTURE,raw)
        self.assertIsNone(obs.endpoint)
        self.assertEqual(obs.listener_owners,())
        self.assertEqual(obs.lease_owners,(LEADER,))
        self.assertEqual(obs.lease_inode,ENDPOINT.child_lease_inode)
        self.assertEqual(obs.fd_holders,(LEADER,))
        f = SyntheticFence(fixture=True,capture=CAPTURE,clock=lambda:obs.observed_ns)
        self.assertFalse(f.verify_live(obs), "listener-less observation allowed as serving")
        self.assertEqual(f.state,"quarantined")


if __name__ == "__main__":
    unittest.main()
