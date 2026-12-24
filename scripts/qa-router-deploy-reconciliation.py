#!/usr/bin/env python3
"""Synthetic release-transaction contract, NOT an opkg controller.

The existing generated IPK postinst can return zero after restart or config
copy failure. Its caller currently invokes rollback on a nonzero install
command, including uncertain transport. Neither status is service readiness
or proof of a settled package database.

This offline fixture models decisions only. Evidence is stipulated by tests,
not collected, authenticated, fenced or persisted here. REVIEW is not action
authority; no branch executes package/service commands, retries, rolls back,
or removes artifacts. No claim about actual Entware database semantics.
"""
from dataclasses import dataclass, replace
from enum import Enum
import re
import unittest


class Result(Enum):
    HOLD = "hold"
    START_REVIEW = "start-review"
    ROLLBACK_REVIEW = "rollback-review"
    BASELINE_PRESENT_REVIEW = "baseline-present-review"
    TARGET_READY = "target-ready-observed"


class DBStatus(Enum):
    # Normalized synthetic states, not a parser for actual opkg status text.
    INSTALLED = "installed"
    UNPACKED = "unpacked"
    HALF_CONFIGURED = "half-configured"
    ABSENT = "absent"
    UNKNOWN = "unknown"


class Start(Enum):
    UNKNOWN = "unknown"
    NOT_ATTEMPTED = "proved-not-attempted"
    FAILED = "proved-failed"
    READY = "independently-observed-ready"


@dataclass(frozen=True)
class Installed:
    package: str
    architecture: str
    version: str
    binary_sha: str


@dataclass(frozen=True)
class Plan:
    txn: str
    previous: Installed
    target: Installed
    config_sha: str
    backup_sha: str
    rollback_ipk_sha: str
    target_ipk_sha: str


@dataclass(frozen=True)
class Receipt:
    txn: str
    durable: bool
    completed: bool
    exit_code: int | None
    attempted_ipk_sha: str | None
    preinstall_stop_verified: bool | None
    preinstall_manager_idle: bool | None


@dataclass(frozen=True)
class Service:
    start: Start
    stopped: bool | None = None
    tree_absent: bool | None = None
    listener_absent: bool | None = None
    other_writers_absent: bool | None = None
    running_identity_verified: bool | None = None
    health_ok: bool | None = None
    health_version: str | None = None
    running_binary_sha: str | None = None


@dataclass(frozen=True)
class Observation:
    txn: str
    current: bool
    exclusive_maintenance: bool
    db_supported: bool
    db_settled: bool
    db_status: DBStatus
    package_manager_active: bool | None
    installed: Installed | None
    config_sha: str | None
    backup_sha: str | None
    rollback_ipk_sha: str | None
    quiesced_backup_verified: bool
    rollback_state_compatible: bool | None
    service: Service


@dataclass(frozen=True)
class Decision:
    result: Result
    retain_artifacts: bool = True
    automatic_action: None = None


def sha(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def version(value):
    return type(value) is str and re.fullmatch(
        r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", value
    ) is not None


def valid_plan(p):
    return (
        isinstance(p, Plan)
        and type(p.txn) is str and bool(p.txn)
        and isinstance(p.previous, Installed) and isinstance(p.target, Installed)
        and p.previous.package == p.target.package == "mounvix"
        and type(p.previous.architecture) is str and bool(p.previous.architecture)
        and p.previous.architecture == p.target.architecture
        and version(p.previous.version) and version(p.target.version)
        and p.previous.version != p.target.version
        and sha(p.previous.binary_sha) and sha(p.target.binary_sha)
        and p.previous.binary_sha != p.target.binary_sha
        and all(sha(x) for x in (p.config_sha, p.backup_sha, p.rollback_ipk_sha, p.target_ipk_sha))
        and p.rollback_ipk_sha != p.target_ipk_sha
    )


def stopped(s):
    return (
        s.stopped is True and s.tree_absent is True and s.listener_absent is True
        and s.other_writers_absent is True and s.running_identity_verified is False
        and s.health_ok is None and s.health_version is None
        and s.running_binary_sha is None
    )


def ready(s, expected):
    return (
        s.start is Start.READY and s.stopped is False
        and s.tree_absent is False and s.listener_absent is False
        and s.running_identity_verified is True
        and s.health_ok is True and s.health_version == expected.version
        and s.running_binary_sha == expected.binary_sha
    )


def reconcile(plan, receipt, obs):
    hold = Decision(Result.HOLD)
    if not valid_plan(plan) or not isinstance(receipt, Receipt) or not isinstance(obs, Observation):
        return hold
    if receipt.txn != plan.txn or obs.txn != plan.txn:
        return hold
    if (receipt.durable is not True or receipt.completed is not True
            or type(receipt.exit_code) is not int or not 0 <= receipt.exit_code <= 255
            or receipt.attempted_ipk_sha != plan.target_ipk_sha
            or receipt.preinstall_stop_verified is not True
            or receipt.preinstall_manager_idle is not True):
        return hold
    if (obs.current is not True or obs.exclusive_maintenance is not True
            or obs.db_supported is not True or obs.db_settled is not True
            or obs.db_status is not DBStatus.INSTALLED
            or obs.package_manager_active is not False):
        return hold
    if (not isinstance(obs.installed, Installed) or obs.config_sha != plan.config_sha
            or obs.backup_sha != plan.backup_sha or obs.rollback_ipk_sha != plan.rollback_ipk_sha
            or obs.quiesced_backup_verified is not True or not isinstance(obs.service, Service)):
        return hold

    s = obs.service
    if obs.installed == plan.previous:
        # A reported successful upgrade cannot simultaneously be the
        # exact old package. A known failure with old package present
        # needs review, not another installation.
        if receipt.exit_code != 0 and stopped(s) and s.start in (Start.FAILED, Start.NOT_ATTEMPTED):
            return Decision(Result.BASELINE_PRESENT_REVIEW)
        return hold
    if obs.installed != plan.target:
        return hold

    if receipt.exit_code == 0:
        if ready(s, plan.target):
            return Decision(Result.TARGET_READY)
        if stopped(s) and s.start is Start.NOT_ATTEMPTED:
            # This requires proof no start occurred; current postinst zero
            # alone cannot establish that (it may already have restarted).
            return Decision(Result.START_REVIEW)
    # A known failed install or a positively known failed readiness attempt
    # can reach rollback REVIEW only while all package/state/stop evidence
    # is coherent and old-binary state compatibility is independently known.
    if (stopped(s) and obs.rollback_state_compatible is True
            and (receipt.exit_code != 0 or s.start is Start.FAILED)
            and s.start in (Start.FAILED, Start.NOT_ATTEMPTED)):
        return Decision(Result.ROLLBACK_REVIEW)
    return hold


class ReconciliationContract(unittest.TestCase):
    def setUp(self):
        self.plan = Plan(
            "synthetic-transaction",
            Installed("mounvix", "aarch64-3.10", "0.2.8", "a" * 64),
            Installed("mounvix", "aarch64-3.10", "0.2.9", "b" * 64),
            "c" * 64, "d" * 64, "e" * 64, "f" * 64,
        )
        self.receipt = Receipt(self.plan.txn, True, True, 0, self.plan.target_ipk_sha, True, True)
        self.stopped = Service(Start.NOT_ATTEMPTED, True, True, True, True, False)
        self.ready = Service(Start.READY, False, False, False, None, True, True, "0.2.9", "b" * 64)
        self.obs = Observation(
            self.plan.txn, True, True, True, True, DBStatus.INSTALLED, False,
            self.plan.target, self.plan.config_sha, self.plan.backup_sha,
            self.plan.rollback_ipk_sha, True, True, self.stopped,
        )

    def assert_decision(self, expected, *, plan=None, receipt=None, obs=None):
        d = reconcile(plan if plan is not None else self.plan,
                      receipt if receipt is not None else self.receipt,
                      obs if obs is not None else self.obs)
        self.assertEqual(d.result, expected)
        self.assertIs(d.retain_artifacts, True)
        self.assertIsNone(d.automatic_action)

    def test_explicit_positive_independent_readiness(self):
        self.assert_decision(Result.START_REVIEW)
        self.assert_decision(Result.TARGET_READY, obs=replace(self.obs, service=self.ready))

    def test_postinst_zero_is_not_readiness_or_retry_permission(self):
        # Actual generated IPK previously returned 0 even after failed
        # restart, absent init and config recovery failure.
        for service in (Service(Start.UNKNOWN), replace(self.stopped, start=Start.UNKNOWN),
                        replace(self.ready, start=Start.UNKNOWN),
                        replace(self.ready, health_ok=False),
                        replace(self.ready, health_version="0.2.8"),
                        replace(self.ready, running_binary_sha="f" * 64),
                        replace(self.ready, running_binary_sha=None)):
            with self.subTest(service=service):
                self.assert_decision(Result.HOLD, obs=replace(self.obs, service=service))
        self.assert_decision(Result.HOLD, obs=replace(self.obs, config_sha="f" * 64))

    def test_unknown_install_cannot_authorize_even_exact_healthy_target(self):
        for receipt in (None, replace(self.receipt, durable=False),
                        replace(self.receipt, completed=False),
                        replace(self.receipt, exit_code=None),
                        replace(self.receipt, exit_code=255, durable=False),
                        replace(self.receipt, exit_code=True),
                        replace(self.receipt, exit_code=256),
                        replace(self.receipt, attempted_ipk_sha=self.plan.rollback_ipk_sha),
                        replace(self.receipt, preinstall_stop_verified=None),
                        replace(self.receipt, preinstall_manager_idle=False),
                        replace(self.receipt, txn="old-transaction")):
            with self.subTest(receipt=receipt):
                d = reconcile(self.plan, receipt, replace(self.obs, service=self.ready))
                self.assertEqual(d, Decision(Result.HOLD))

    def test_unsupported_stale_active_or_unsettled_evidence(self):
        for kwargs in ({"txn": "old-transaction"}, {"current": False},
                       {"exclusive_maintenance": None}, {"db_supported": False},
                       {"db_settled": None}, {"db_status": DBStatus.UNKNOWN},
                       {"db_status": DBStatus.UNPACKED}, {"db_status": DBStatus.HALF_CONFIGURED},
                       {"db_status": DBStatus.ABSENT}, {"db_status": "installed"},
                       {"package_manager_active": True},
                       {"package_manager_active": None}, {"package_manager_active": 0}):
            with self.subTest(kwargs=kwargs):
                self.assert_decision(Result.HOLD, obs=replace(self.obs, **kwargs))

    def test_exact_package_and_recovery_evidence_required(self):
        for kwargs in ({"installed": None}, {"installed": replace(self.plan.target, version="0.2.10")},
                       {"installed": replace(self.plan.target, binary_sha="f" * 64)},
                       {"installed": replace(self.plan.target, architecture="other")},
                       {"installed": replace(self.plan.target, package="other")},
                       {"config_sha": None}, {"backup_sha": "f" * 64},
                       {"rollback_ipk_sha": None}, {"quiesced_backup_verified": False}):
            with self.subTest(kwargs=kwargs):
                self.assert_decision(Result.HOLD, obs=replace(self.obs, **kwargs))

    def test_stopped_evidence_is_not_inferred_from_empty_health(self):
        for kwargs in ({"stopped": None}, {"tree_absent": False},
                       {"listener_absent": None}, {"other_writers_absent": None},
                       {"running_identity_verified": True}, {"health_ok": True}):
            with self.subTest(kwargs=kwargs):
                self.assert_decision(Result.HOLD, obs=replace(
                    self.obs, service=replace(self.stopped, **kwargs)))
        self.assert_decision(Result.HOLD, obs=replace(
            self.obs, service=replace(self.ready, running_identity_verified=False)))

    def test_known_failure_review_only_no_blind_rollback_or_reinstall(self):
        failed = replace(self.receipt, exit_code=42)
        failed_start = replace(self.obs, service=replace(self.stopped, start=Start.FAILED))
        self.assert_decision(Result.ROLLBACK_REVIEW, receipt=failed)
        self.assert_decision(Result.ROLLBACK_REVIEW, obs=failed_start)
        self.assert_decision(Result.HOLD, receipt=failed, obs=replace(self.obs, db_settled=False))
        self.assert_decision(Result.HOLD, obs=replace(failed_start, rollback_state_compatible=None))
        self.assert_decision(Result.HOLD, receipt=failed, obs=replace(self.obs, service=self.ready))
        old = replace(self.obs, installed=self.plan.previous)
        self.assert_decision(Result.BASELINE_PRESENT_REVIEW, receipt=failed, obs=old)
        self.assert_decision(Result.HOLD, obs=old)  # contradictory install success

    def test_invalid_plan_and_absent_observation_fail_closed(self):
        self.assert_decision(Result.HOLD, plan=replace(self.plan, backup_sha="bad"))
        self.assert_decision(Result.HOLD, plan=replace(self.plan, target=self.plan.previous))
        self.assertEqual(reconcile(self.plan, self.receipt, None), Decision(Result.HOLD))


if __name__ == "__main__":
    unittest.main()
