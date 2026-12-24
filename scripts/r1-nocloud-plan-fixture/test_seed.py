"""Inert synthetic tests: never execute guest user-data or touch a device."""
import json
import subprocess
import unittest

from seed import (
    CASE_IDS, MAX_SERIAL_BYTES, PREFIX, PlanIdentity, SeedPlanError,
    build_seed, parse_serial_receipt,
)


class SeedPlanTests(unittest.TestCase):
    def setUp(self):
        self.identity = PlanIdentity("r1-synthetic-bootstrap", "ab" * 16, "cd" * 32)
        self.plan = build_seed(self.identity)
        self.ok = self.plan.expected_receipt.line
        self.refusal = self.plan.refused_receipt.line

    def test_exact_deterministic_payload(self):
        self.assertEqual(self.plan, build_seed(self.identity))
        self.assertEqual(set(self.plan.files), {"meta-data", "user-data", "network-config"})
        self.assertEqual(json.loads(self.plan.files["meta-data"]), {
            "instance-id": "mounvix-r1-plan-" + self.identity.nonce,
            "local-hostname": "mounvix-r1-plan",
        })
        self.assertEqual(self.plan.files["network-config"], b"version: 1\nconfig: []\n")
        script = self.plan.files["user-data"]
        self.assertTrue(script.startswith(b"#!/bin/sh\n"))
        self.assertIn(self.ok.rstrip(b"\n"), script)
        self.assertIn(self.refusal.rstrip(b"\n"), script)
        self.assertIn(b"/var/lib/cloud/data/instance-id", script)
        self.assertIn(b"/sys/class/net/", script)
        self.assertIn(b"/dev/ttyS0", script)
        for word in (b"password", b"ssh_", b"apt ", b"curl ", b"wget ", b"mount ",
                     b"mkfs", b"poweroff", b"qm ", b"ip link", b"sudo "):
            self.assertNotIn(word, script)
        result = subprocess.run(["sh", "-n"], input=script, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_all_allowlisted_cases(self):
        for case in CASE_IDS:
            with self.subTest(case=case):
                identity = PlanIdentity(case, "12" * 16, "34" * 32)
                plan = build_seed(identity)
                receipt = parse_serial_receipt(plan.expected_receipt.line, identity)
                self.assertEqual(receipt.identity, identity)
                self.assertEqual(receipt.status, "PLAN_ONLY")

    def test_identity_rejects_unsynthetic_and_injection(self):
        for case in ("production", "r1-synthetic-unknown", "../case", "a\nb",
                     "r1-synthetic-bootstrap;echo", "", None, 1):
            with self.subTest(case=case), self.assertRaises(SeedPlanError):
                PlanIdentity(case, self.identity.nonce, self.identity.manifest_sha256)
        for nonce in ("00" * 16, "AB" * 16, "ab" * 15, "ab" * 17,
                      "ab" * 16 + "\n", b"a" * 32, None):
            with self.subTest(nonce=nonce), self.assertRaises(SeedPlanError):
                PlanIdentity(self.identity.case_id, nonce, self.identity.manifest_sha256)
        for digest in ("00" * 32, "CD" * 32, "cd" * 31, "cd" * 33,
                       "cd" * 32 + "'", b"a" * 64, None):
            with self.subTest(digest=digest), self.assertRaises(SeedPlanError):
                PlanIdentity(self.identity.case_id, self.identity.nonce, digest)

    def test_lf_and_crlf_complete_serial(self):
        for data in (b"boot\n" + self.ok + b"finished\n",
                     b"boot\r\n" + self.ok.replace(b"\n", b"\r\n") + b"finished\r\n"):
            with self.subTest(data=data):
                receipt = parse_serial_receipt(data, self.identity)
                self.assertEqual(receipt, self.plan.expected_receipt)
                self.assertEqual(receipt.exit_code, 0)
                self.assertTrue(receipt.completed_plan_only)

    def test_explicit_refusal_not_success(self):
        receipt = parse_serial_receipt(self.refusal, self.identity)
        self.assertEqual(receipt, self.plan.refused_receipt)
        self.assertEqual(receipt.status, "PLAN_REFUSED")
        self.assertEqual(receipt.exit_code, 78)
        self.assertFalse(receipt.completed_plan_only)

    def test_missing_and_truncated_receipts(self):
        for data in (b"", b"boot\n", self.ok[:-1], self.ok[:40] + b"\n",
                     self.ok + b"incomplete", PREFIX + b"\n"):
            with self.subTest(data=data), self.assertRaises(SeedPlanError):
                parse_serial_receipt(data, self.identity)

    def test_duplicate_and_conflicting_receipts(self):
        another = build_seed(PlanIdentity(self.identity.case_id, "ef" * 16, "cd" * 32))
        for data in (self.ok * 2, self.ok + self.refusal, self.ok + another.expected_receipt.line,
                     b"echo " + self.ok, b"echo " + self.ok + self.ok,
                     self.ok + b"MOUNVIX_R1_PLAN_RECEIPT_V1\n"):
            with self.subTest(data=data), self.assertRaises(SeedPlanError):
                parse_serial_receipt(data, self.identity)

    def test_wrong_expected_identity(self):
        for identity in (
            PlanIdentity("r1-synthetic-volume-identity", "ab" * 16, "cd" * 32),
            PlanIdentity(self.identity.case_id, "ef" * 16, "cd" * 32),
            PlanIdentity(self.identity.case_id, "ab" * 16, "ef" * 32),
        ):
            with self.subTest(identity=identity), self.assertRaises(SeedPlanError):
                parse_serial_receipt(self.ok, identity)

    def test_mutation_not_a_receipt(self):
        for data in (self.ok.replace(b"PLAN_ONLY", b"PASS"),
                     self.ok.replace(b'"exit_code":0', b'"exit_code":1'),
                     self.ok.replace(b'"exit_code":0', b'"exit_code":0,"exit_code":0'),
                     self.ok.replace(b'"receipt_sha256":"', b'"receipt_sha256":"0'),
                     self.ok.replace(b'{"case_id"', b'{ "case_id"'),
                     self.ok.rstrip(b"\n") + b" garbage\n",
                     self.ok.rstrip(b"\n") + b"\r\r\n"):
            with self.subTest(data=data), self.assertRaises(SeedPlanError):
                parse_serial_receipt(data, self.identity)

    def test_capture_is_bounded_and_bytes_only(self):
        prefix = b"x" * (MAX_SERIAL_BYTES - len(self.ok) - 1) + b"\n"
        self.assertTrue(parse_serial_receipt(prefix + self.ok, self.identity).completed_plan_only)
        for data in (b"x" + prefix + self.ok, self.ok.decode(), bytearray(self.ok)):
            with self.subTest(data_type=type(data)), self.assertRaises(SeedPlanError):
                parse_serial_receipt(data, self.identity)

    def test_receipt_digest_changes_with_status_and_manifest(self):
        self.assertNotEqual(self.plan.expected_receipt.receipt_sha256,
                            self.plan.refused_receipt.receipt_sha256)
        other = build_seed(PlanIdentity(self.identity.case_id, self.identity.nonce, "01" * 32))
        self.assertNotEqual(self.plan.expected_receipt.receipt_sha256,
                            other.expected_receipt.receipt_sha256)


    def test_independent_fixed_receipt_vector(self):
        # .NET SHA256 of explicit ASCII protocol prefix and canonical fields:
        # this fixed vector is not computed by either seed helper or parser.
        self.assertEqual(self.plan.expected_receipt.receipt_sha256,
                         "81c5edc540ea5c9aacccdfb39a0c8abff991eaf6f539b82ccf01c1378f5c192b")
        self.assertIn(b'"receipt_sha256":"81c5edc540ea5c9aacccdfb39a0c8abff991eaf6f539b82ccf01c1378f5c192b"',
                      self.ok)

    def test_immutable_seed_and_exact_identity_type(self):
        with self.assertRaises(TypeError):
            self.plan.files["user-data"] = b"changed"
        for identity in (None, {}, self.identity.case_id):
            with self.subTest(identity=identity):
                with self.assertRaises(SeedPlanError):
                    build_seed(identity)
                with self.assertRaises(SeedPlanError):
                    parse_serial_receipt(self.ok, identity)

    def test_no_fake_authority_status(self):
        self.assertNotIn(b'"status":"PASS"', self.plan.files["user-data"])
        self.assertNotIn(b'"status":"GRANTED"', self.plan.files["user-data"])
        self.assertFalse(hasattr(self.plan.expected_receipt, "authority_verified"))


if __name__ == "__main__":
    unittest.main()
