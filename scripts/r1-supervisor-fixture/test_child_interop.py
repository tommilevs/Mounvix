"""Optional actual child compatibility test; only an explicit local test binary."""
import os
import socket
import subprocess
import unittest

from supervisor import SyntheticLease, binding_digest, serve_one
from test_supervisor import KEY, STATE, CONTENT

CHILD = os.environ.get("MOUNVIX_R1_TEST_CHILD")


@unittest.skipUnless(CHILD, "actual Go child test binary not explicitly supplied")
class ActualChildCompatibility(unittest.TestCase):
    def test_exact_go_wire_and_peer_pin(self):
        if os.geteuid() == 0 or os.getuid() != os.geteuid():
            self.fail("unprivileged local socketpair fixture only")
        b = binding_digest(dict(STATE, mount_point="/state<&>\u2028\u2029-é"), [CONTENT])
        for mode in ("clean", "uncertain", "disconnect"):
            with self.subTest(mode=mode):
                kinds = []
                lease = SyntheticLease(fixture=True, key=KEY, binding=b,
                                       operation_observation=lambda kind: kinds.append(kind) or True)
                client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                # The actual child binary has its own hard 5s Go test deadline.
                # No process signalling, privilege or external service here.
                with client, server:
                    env = {
                        "MOUNVIX_R1_CHILD_FIXTURE": "1",
                        "GOMAXPROCS": "2",
                        "MOUNVIX_R1_FIXTURE_FD": str(client.fileno()),
                        "MOUNVIX_R1_FIXTURE_PEER_PID": str(os.getpid()),
                        "MOUNVIX_R1_FIXTURE_MODE": mode,
                    }
                    with subprocess.Popen(
                        [CHILD, "-test.run=^TestIndependentPythonSupervisorWire$", "-test.timeout=5s", "-test.v"],
                        env=env, pass_fds=(client.fileno(),),
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    ) as child:
                        client.close()
                        try:
                            self.assertTrue(serve_one(server, lease), "actual acquire failed")
                            if mode != "disconnect":
                                self.assertTrue(serve_one(server, lease), "actual verify failed")
                                self.assertTrue(serve_one(server, lease), "actual drain failed")
                        finally:
                            server.close()
                            lease.disconnect()
                            # The test child already fails closed on EOF/750ms reply
                            # timeout, plus its own bounded runtime. Output is generic.
                            output, _ = child.communicate(timeout=8)
                        self.assertEqual(child.returncode, 0, "actual child test failed")
                        self.assertIn(b"PASS: TestIndependentPythonSupervisorWire", output)
                self.assertEqual(kinds, ["acquire"] if mode == "disconnect" else ["acquire", "verify", "drain"])
                self.assertTrue(lease.fence_held)
                self.assertEqual(lease.clean_receipt, mode == "clean")
                self.assertEqual(lease.protocol_state,
                                 "drained-wire-only" if mode == "clean" else "reconcile-required")


if __name__ == "__main__":
    unittest.main()
