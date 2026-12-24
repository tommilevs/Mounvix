import array
import hashlib
import socket
import unittest

from supervisor import (
    PACKET_MAX, MAX_MESSAGES, RPC_NS, TTL_NS, TTL_MS, Rejected,
    SyntheticLease, binding_digest, canonical, envelope, serve_one,
)

KEY = bytes(range(1, 33))  # deliberately public test vector, never a real key
STATE = {"mount_point": "/state-fixture", "uuid": "11111111-1111-1111-1111-111111111111",
         "marker": "0123456789abcdef0123456789abcdef"}
CONTENT = {"mount_point": "/content-fixture", "uuid": "22222222-2222-2222-2222-222222222222",
           "marker": STATE["marker"]}
BINDING = binding_digest(STATE, [CONTENT])


class Clock:
    def __init__(self):
        self.now = 1_000_000_000

    def __call__(self):
        return self.now


def request(kind="acquire", seq=1, **change):
    fields = {"version": 1, "kind": kind, "sequence": seq, "challenge": f"{seq:032x}",
              "binding": BINDING, "ok": False, "ttl_ms": 0, "uncertain": False}
    fields.update(change)
    return fields


def packet(kind="acquire", seq=1, **change):
    return envelope(KEY, request(kind, seq, **change))


def ack(raw, kind, seq, uncertain=False):
    if raw is None:
        raise AssertionError("ack missing")
    msg = request(kind, seq, uncertain=uncertain)
    msg.update(kind=kind + "_ack", ok=True, ttl_ms=0 if kind == "drain" else TTL_MS)
    if raw != envelope(KEY, msg):
        raise AssertionError("ack does not match canonical signed request")


class SupervisorTests(unittest.TestCase):
    def make(self, observation=lambda: True):
        self.clock = Clock()
        return SyntheticLease(fixture=True, key=KEY, binding=BINDING,
                              observation=observation, clock=self.clock)

    def rejected(self, lease, raw):
        self.assertIsNone(lease.respond(raw))
        self.assertEqual(lease.protocol_state, "reconcile-required")
        self.assertTrue(lease.fence_held)
        self.assertFalse(lease.clean_receipt)
        self.assertIsNone(lease.respond(packet()))

    def test_explicit_fixture_and_binding(self):
        with self.assertRaises(Rejected):
            SyntheticLease(key=KEY, binding=BINDING, observation=lambda: True)
        with self.assertRaises(Rejected):
            SyntheticLease(fixture=True, key=bytes(32), binding=BINDING, observation=lambda: True)
        for roots in ([], [STATE], [dict(CONTENT, uuid=STATE["uuid"])],
                      [dict(CONTENT, mount_point="/a/../b")], [CONTENT] * 33):
            with self.subTest(count=len(roots)), self.assertRaises(Rejected):
                binding_digest(STATE, roots)

    def test_go_json_order_and_escaping(self):
        sample = dict(STATE, mount_point="/state<&>\u2028\u2029-é")
        expected = (
            '{"state":{"mount_point":"/state\\u003c\\u0026\\u003e\\u2028\\u2029-é",'
            '"uuid":"11111111-1111-1111-1111-111111111111","marker":"0123456789abcdef0123456789abcdef"},'
            '"content":[{"mount_point":"/content-fixture","uuid":"22222222-2222-2222-2222-222222222222",'
            '"marker":"0123456789abcdef0123456789abcdef"}]}'
        ).encode()
        # Insertion order of supplied identity must not change wire digest.
        self.assertEqual(binding_digest(dict(reversed(list(sample.items()))), [CONTENT]),
                         hashlib.sha256(expected).hexdigest())
        self.assertEqual(canonical({"test": "\x00\n\\\"" }), b'{"test":"\\u0000\\n\\\\\\\""}')

    def test_verified_acquire_renew_drain_never_releases_fence(self):
        calls = []
        lease = self.make(lambda: calls.append(1) or True)
        ack(lease.respond(packet()), "acquire", 1)
        self.clock.now += TTL_NS - 1
        ack(lease.respond(packet("verify", 2)), "verify", 2)
        self.clock.now += TTL_NS - 1
        ack(lease.respond(packet("drain", 3)), "drain", 3)
        self.assertEqual(len(calls), 3)
        self.assertEqual(lease.protocol_state, "drained-wire-only")
        self.assertTrue(lease.clean_receipt)
        self.assertTrue(lease.fence_held)
        self.assertIsNone(lease.respond(packet("verify", 4)))
        lease.disconnect()
        self.assertTrue(lease.fence_held)

    def test_uncertain_drain_and_disconnect(self):
        lease = self.make()
        ack(lease.respond(packet()), "acquire", 1)
        ack(lease.respond(packet("drain", 2, uncertain=True)), "drain", 2, uncertain=True)
        self.assertEqual(lease.protocol_state, "reconcile-required")
        self.assertTrue(lease.fence_held)
        self.assertFalse(lease.clean_receipt)
        lease = self.make()
        ack(lease.respond(packet()), "acquire", 1)
        lease.disconnect()
        self.rejected(lease, packet("verify", 2))

    def test_strict_envelope_and_request_types(self):
        valid = packet()
        for raw in (
            b"", b"x" * (PACKET_MAX + 1), b"[]", b"null", valid + b"{}",
            valid.replace(b'"version":1', b'"version":1,"version":1'),
            valid.replace(b'"version":1', b'"Version":1,"version":1'),
            valid.replace(b'"version":1', b'"Version":1'),
            valid.replace(b'"message":', b'"unknown":'),
            valid.replace(b'"mac":', b'"mac":null,"mac":'),
            valid.replace(b'"kind":"acquire"', b'"kind":"verify"'),
            envelope(KEY, request(version=True)), envelope(KEY, request(version=2)),
            envelope(KEY, request(sequence=True)), envelope(KEY, request(sequence=2**64)),
            envelope(KEY, request(challenge="F"*32)), envelope(KEY, request(binding="a"*64)),
            envelope(KEY, request(ok=True)), envelope(KEY, request(ttl_ms=False)),
            envelope(KEY, request(ttl_ms=1)), envelope(KEY, request(uncertain=True)),
            envelope(KEY, request(uncertain=0)), envelope(KEY, request(kind="acquire_ack")),
            packet("verify"), packet("drain"), packet(seq=2),
            envelope(b"z"*32, request()),
        ):
            with self.subTest(length=len(raw)):
                self.rejected(self.make(), raw)

    def test_replay_nonce_sequence_and_frame_budget(self):
        for raw in (packet(), packet("verify", 3),
                    packet("verify", 2, challenge=f"{1:032x}"), packet("acquire", 2)):
            lease = self.make()
            ack(lease.respond(packet()), "acquire", 1)
            self.rejected(lease, raw)
        lease = self.make()
        ack(lease.respond(packet()), "acquire", 1)
        for i in range(2, MAX_MESSAGES+1):
            self.assertIsNotNone(lease.respond(packet("verify", i)))
        self.rejected(lease, packet("verify", MAX_MESSAGES + 1))

    def test_expiry_boundary_and_no_late_renewal_or_drain(self):
        for kind in ("verify", "drain"):
            lease = self.make()
            ack(lease.respond(packet()), "acquire", 1)
            self.clock.now += TTL_NS
            self.rejected(lease, packet(kind, 2))
        lease = self.make()
        ack(lease.respond(packet()), "acquire", 1)
        self.clock.now += TTL_NS
        lease.check_expiry()
        self.rejected(lease, packet("verify", 2))

    def test_observation_delay_crosses_rpc_or_lease_boundary(self):
        def slow():
            self.clock.now += RPC_NS
            return True
        self.rejected(self.make(slow), packet())
        for kind in ("verify", "drain"):
            calls = []
            def expires_mid_observation():
                calls.append(1)
                if len(calls) == 2:
                    self.clock.now += 1
                return True
            lease = self.make(expires_mid_observation)
            ack(lease.respond(packet()), "acquire", 1)
            self.clock.now += TTL_NS - 1
            self.rejected(lease, packet(kind, 2))

    def test_unknown_observation_and_clock_rollback(self):
        def broken():
            raise RuntimeError("not a diagnostic")
        for provider in (lambda: False, lambda: None, lambda: 1, broken):
            self.rejected(self.make(provider), packet())
        lease = self.make()
        ack(lease.respond(packet()), "acquire", 1)
        self.clock.now -= 1
        self.rejected(lease, packet("verify", 2))

    def sockets(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.settimeout(1)
        return a, b

    def test_real_local_socketpair_roundtrip(self):
        client, server = self.sockets()
        lease = self.make()
        for kind, sequence in (("acquire", 1), ("verify", 2), ("drain", 3)):
            client.send(packet(kind, sequence))
            self.assertTrue(serve_one(server, lease))
            ack(client.recv(PACKET_MAX), kind, sequence)
        self.assertTrue(lease.clean_receipt)
        self.assertTrue(lease.fence_held)

    def test_late_or_broken_ack_never_releases_fence(self):
        class LateSend:
            def __init__(self, sock, clock):
                self.sock, self.clock = sock, clock
            def __getattr__(self, name):
                return getattr(self.sock, name)
            def send(self, raw):
                n = self.sock.send(raw)
                self.clock.now += RPC_NS
                return n

        client, server = self.sockets()
        lease = self.make()
        client.send(packet())
        self.assertTrue(serve_one(server, lease))
        ack(client.recv(PACKET_MAX), "acquire", 1)
        client.send(packet("drain", 2))
        self.assertFalse(serve_one(LateSend(server, self.clock), lease))
        # Even if the packet was queued, a late send is uncertain. Child also
        # checks its independent deadline; the supervisor never frees a fence.
        self.assertEqual(lease.protocol_state, "reconcile-required")
        self.assertFalse(lease.clean_receipt)
        self.assertTrue(lease.fence_held)

        client, server = self.sockets()
        lease = self.make()
        client.send(packet())
        client.close()
        self.assertFalse(serve_one(server, lease))
        self.rejected(lease, packet())

    def test_real_local_socketpair_oversize_ancillary_disconnect(self):
        for case in ("oversize", "ancillary", "disconnect"):
            with self.subTest(case=case):
                client, server = self.sockets()
                lease = self.make()
                if case == "oversize":
                    client.send(b"x" * (PACKET_MAX + 64))
                elif case == "ancillary":
                    rights = array.array("i", [client.fileno()])
                    client.sendmsg([packet()], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])
                else:
                    client.close()
                self.assertFalse(serve_one(server, lease))
                self.rejected(lease, packet())


if __name__ == "__main__":
    unittest.main()
