#!/usr/bin/env python3
"""
Complete Finding-Code Coverage & Regression Test Suite for StateFence v0.1.3-recovery.4
- Table-driven tests covering 100% of finding codes emitted by statefence.py
- Automated guard test that parses add_finding("...") calls in statefence.py and fails
  if any finding code is missing from the regression matrix
- Regression tests for R3 findings C1, H1, M1, M2, L1-L5 plus deterministic byte comparison
"""

from __future__ import annotations

import errno
import io
import os
import stat
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import statefence


SAMPLE_POLICY = {
    "policy_version": "1.0.0",
    "initial_state": "DRAFT",
    "initial_revision": 0,
    "states": ["DRAFT", "PENDING_APPROVAL", "APPROVED", "EXECUTED", "CANCELLED"],
    "immutable_payload_fields": ["amount_cents", "currency", "recipient"],
    "require_initial_state": True,
    "transitions": [
        {
            "operation": "submit",
            "from": "DRAFT",
            "to": "PENDING_APPROVAL",
            "requires_approval": False,
            "requires_idempotency": True,
        },
        {
            "operation": "reopen",
            "from": "PENDING_APPROVAL",
            "to": "DRAFT",
            "requires_approval": False,
            "requires_idempotency": False,
        },
        {
            "operation": "approve",
            "from": "PENDING_APPROVAL",
            "to": "APPROVED",
            "requires_approval": True,
            "requires_idempotency": True,
        },
        {
            "operation": "execute",
            "from": "APPROVED",
            "to": "EXECUTED",
            "requires_approval": False,
            "requires_idempotency": True,
        },
    ],
}

P_STD = {"amount_cents": 25000, "currency": "CAD", "recipient": "acct_99"}
P_ALT = {"amount_cents": 99999, "currency": "CAD", "recipient": "mallory"}


# Minimal table-driven scenarios exercising every finding code in statefence.py
FINDING_CODE_MATRIX: list[tuple[str, dict | None, list[dict], list[str]]] = [
    (
        "DUPLICATE_EVENT_ID",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["DUPLICATE_EVENT_ID"],
    ),
    (
        "EVENT_ID_PAYLOAD_MISMATCH",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 2, "entity_id": "e1", "event_id": "ev1", "operation": "execute", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["EVENT_ID_PAYLOAD_MISMATCH"],
    ),
    (
        "MISSING_INITIAL_HISTORY",
        None,
        [
            {"kind": "transition", "seq": 2, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["MISSING_INITIAL_HISTORY"],
    ),
    (
        "OUT_OF_ORDER_SEQUENCE",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev2", "operation": "reopen", "from_state": "PENDING_APPROVAL", "to_state": "DRAFT", "revision_before": 1, "revision_after": 2, "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["OUT_OF_ORDER_SEQUENCE"],
    ),
    (
        "SEQUENCE_GAP",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 4, "entity_id": "e1", "event_id": "ev2", "operation": "reopen", "from_state": "PENDING_APPROVAL", "to_state": "DRAFT", "revision_before": 1, "revision_after": 2, "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["SEQUENCE_GAP"],
    ),
    (
        "UNKNOWN_APPROVAL_OPERATION",
        None,
        [
            {"kind": "approval", "seq": 1, "entity_id": "e1", "event_id": "app1", "operation": "launch_missiles", "approved_revision": 0, "payload": P_STD},
        ],
        ["UNKNOWN_APPROVAL_OPERATION"],
    ),
    (
        "APPROVAL_FOR_UNAPPROVED_OP",
        None,
        [
            {"kind": "approval", "seq": 1, "entity_id": "e1", "event_id": "app1", "operation": "execute", "approved_revision": 0, "payload": P_STD},
        ],
        ["APPROVAL_FOR_UNAPPROVED_OP"],
    ),
    (
        "APPROVAL_REVISION_OUT_OF_SYNC",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "approval", "seq": 2, "entity_id": "e1", "event_id": "app1", "operation": "approve", "approved_revision": 7, "payload": P_STD},
        ],
        ["APPROVAL_REVISION_OUT_OF_SYNC"],
    ),
    (
        "MISSING_BOUND_FIELD",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": {"amount_cents": 100, "currency": "CAD"}},
        ],
        ["MISSING_BOUND_FIELD"],
    ),
    (
        "UNKNOWN_STATE",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "TELEPORTED", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["UNKNOWN_STATE"],
    ),
    (
        "INVALID_INITIAL_STATE_AND_REVISION",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "reopen", "from_state": "PENDING_APPROVAL", "to_state": "DRAFT", "revision_before": 5, "revision_after": 6, "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["INVALID_INITIAL_STATE", "INVALID_INITIAL_REVISION"],
    ),
    (
        "NOOP_MISSING_IDEMPOTENCY_KEY_AND_MUTATED_REVISION",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 2, "entity_id": "e1", "event_id": "ev2", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 1, "revision_after": 2, "outcome": "NOOP_REPLAY", "payload": P_STD},
        ],
        ["NOOP_MISSING_IDEMPOTENCY_KEY", "NOOP_MUTATED_REVISION"],
    ),
    (
        "ORPHAN_NOOP_REPLAY",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "DRAFT", "revision_before": 0, "revision_after": 0, "idempotency_key": "unknown_k", "outcome": "NOOP_REPLAY", "payload": P_STD},
        ],
        ["ORPHAN_NOOP_REPLAY"],
    ),
    (
        "NOOP_STATE_AND_ORIGIN_MISMATCH",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 2, "entity_id": "e1", "event_id": "ev2", "operation": "submit", "from_state": "APPROVED", "to_state": "EXECUTED", "revision_before": 1, "revision_after": 1, "idempotency_key": "k1", "original_event_id": "wrong_ev", "outcome": "NOOP_REPLAY", "payload": P_STD},
        ],
        ["NOOP_STATE_MISMATCH", "NOOP_ORIGIN_MISMATCH"],
    ),
    (
        "REJECTED_MUTATED_REVISION",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "DRAFT", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "REJECTED", "payload": P_STD},
        ],
        ["REJECTED_MUTATED_REVISION"],
    ),
    (
        "REJECTED_INSTEAD_OF_NOOP",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 2, "entity_id": "e1", "event_id": "ev2", "operation": "submit", "from_state": "PENDING_APPROVAL", "to_state": "PENDING_APPROVAL", "revision_before": 1, "revision_after": 1, "idempotency_key": "k1", "outcome": "REJECTED", "payload": P_STD},
        ],
        ["REJECTED_INSTEAD_OF_NOOP"],
    ),
    (
        "STATE_CONTINUITY_BROKEN_AND_REVISION_MISMATCH",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 2, "entity_id": "e1", "event_id": "ev2", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k2", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["STATE_CONTINUITY_BROKEN", "REVISION_MISMATCH"],
    ),
    (
        "NON_MONOTONIC_REVISION",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 3, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["NON_MONOTONIC_REVISION"],
    ),
    (
        "ILLEGAL_TRANSITION",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "execute", "from_state": "DRAFT", "to_state": "EXECUTED", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["ILLEGAL_TRANSITION"],
    ),
    (
        "MISSING_IDEMPOTENCY_KEY",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["MISSING_IDEMPOTENCY_KEY"],
    ),
    (
        "IDEMPOTENCY_PAYLOAD_CONFLICT_AND_DUPLICATE_COMMITTED_MUTATION",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 2, "entity_id": "e1", "event_id": "ev2", "operation": "reopen", "from_state": "PENDING_APPROVAL", "to_state": "DRAFT", "revision_before": 1, "revision_after": 2, "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 3, "entity_id": "e1", "event_id": "ev3", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 2, "revision_after": 3, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_ALT},
            {"kind": "transition", "seq": 4, "entity_id": "e1", "event_id": "ev4", "operation": "reopen", "from_state": "PENDING_APPROVAL", "to_state": "DRAFT", "revision_before": 3, "revision_after": 4, "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 5, "entity_id": "e1", "event_id": "ev5", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 4, "revision_after": 5, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["IDEMPOTENCY_PAYLOAD_CONFLICT", "DUPLICATE_COMMITTED_MUTATION"],
    ),
    (
        "MISSING_APPROVAL_REF",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 2, "entity_id": "e1", "event_id": "ev2", "operation": "approve", "from_state": "PENDING_APPROVAL", "to_state": "APPROVED", "revision_before": 1, "revision_after": 2, "idempotency_key": "k2", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["MISSING_APPROVAL_REF"],
    ),
    (
        "UNKNOWN_APPROVAL_REF",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 2, "entity_id": "e1", "event_id": "ev2", "operation": "approve", "from_state": "PENDING_APPROVAL", "to_state": "APPROVED", "revision_before": 1, "revision_after": 2, "idempotency_key": "k2", "approval_event_id": "nonexistent_app", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["UNKNOWN_APPROVAL_REF"],
    ),
    (
        "CROSS_ENTITY_APPROVAL_AND_PAYLOAD_MISMATCH",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "other_ent", "event_id": "other_submit", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k_other", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "approval", "seq": 2, "entity_id": "other_ent", "event_id": "app1", "operation": "approve", "approved_revision": 1, "payload": P_STD},
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 2, "entity_id": "e1", "event_id": "ev2", "operation": "approve", "from_state": "PENDING_APPROVAL", "to_state": "APPROVED", "revision_before": 1, "revision_after": 2, "idempotency_key": "k2", "approval_event_id": "app1", "outcome": "COMMITTED", "payload": P_ALT},
        ],
        ["CROSS_ENTITY_APPROVAL", "APPROVAL_PAYLOAD_MISMATCH"],
    ),
    (
        "APPROVAL_OPERATION_MISMATCH",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "approval", "seq": 2, "entity_id": "e1", "event_id": "app1", "operation": "submit", "approved_revision": 1, "payload": P_STD},
            {"kind": "transition", "seq": 3, "entity_id": "e1", "event_id": "ev2", "operation": "approve", "from_state": "PENDING_APPROVAL", "to_state": "APPROVED", "revision_before": 1, "revision_after": 2, "idempotency_key": "k2", "approval_event_id": "app1", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["APPROVAL_FOR_UNAPPROVED_OP", "APPROVAL_OPERATION_MISMATCH"],
    ),
    (
        "STALE_APPROVAL_REVISION_ABA",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "approval", "seq": 2, "entity_id": "e1", "event_id": "app1", "operation": "approve", "approved_revision": 1, "payload": P_STD},
            {"kind": "transition", "seq": 3, "entity_id": "e1", "event_id": "ev2", "operation": "reopen", "from_state": "PENDING_APPROVAL", "to_state": "DRAFT", "revision_before": 1, "revision_after": 2, "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 4, "entity_id": "e1", "event_id": "ev3", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 2, "revision_after": 3, "idempotency_key": "k2", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 5, "entity_id": "e1", "event_id": "ev4", "operation": "approve", "from_state": "PENDING_APPROVAL", "to_state": "APPROVED", "revision_before": 3, "revision_after": 4, "idempotency_key": "k3", "approval_event_id": "app1", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["STALE_APPROVAL_REVISION"],
    ),
    (
        "APPROVAL_REPLAY",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "approval", "seq": 2, "entity_id": "e1", "event_id": "app1", "operation": "approve", "approved_revision": 1, "payload": P_STD},
            {"kind": "transition", "seq": 3, "entity_id": "e1", "event_id": "ev2", "operation": "approve", "from_state": "PENDING_APPROVAL", "to_state": "APPROVED", "revision_before": 1, "revision_after": 2, "idempotency_key": "k2", "approval_event_id": "app1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 4, "entity_id": "e1", "event_id": "ev3", "operation": "approve", "from_state": "PENDING_APPROVAL", "to_state": "APPROVED", "revision_before": 1, "revision_after": 2, "idempotency_key": "k3", "approval_event_id": "app1", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["STATE_CONTINUITY_BROKEN", "REVISION_MISMATCH", "STALE_APPROVAL_REVISION", "APPROVAL_REPLAY"],
    ),
    (
        "UNEXPECTED_APPROVAL_REF",
        None,
        [
            {"kind": "transition", "seq": 1, "entity_id": "e1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "approval_event_id": "app_unwanted", "outcome": "COMMITTED", "payload": P_STD},
        ],
        ["UNEXPECTED_APPROVAL_REF"],
    ),
]


class StateFenceRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.policy_path = self.root / "policy.json"
        self.policy_path.write_text(json.dumps(SAMPLE_POLICY, indent=2), encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run_cli(
        self,
        events: list[dict],
        policy_override: dict | None = None,
        extra_args: list[str] | None = None,
    ) -> tuple[int, dict | None, str]:
        p_path = self.policy_path
        if policy_override is not None:
            p_path = self.root / "custom_policy.json"
            p_path.write_text(json.dumps(policy_override, indent=2), encoding="utf-8")
        events_path = self.root / "events.jsonl"
        events_path.write_text(
            "\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n",
            encoding="utf-8",
        )
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        argv = ["check", "--policy", str(p_path), "--events", str(events_path)]
        if extra_args:
            argv.extend(extra_args)
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            code = statefence.main(argv)
        parsed = json.loads(out_buf.getvalue()) if out_buf.getvalue().strip() else None
        return code, parsed, err_buf.getvalue()

    def _run_raw_files(self, policy_bytes: bytes, events_bytes: bytes) -> tuple[int, str, str]:
        p_path = self.root / "raw_policy.json"
        e_path = self.root / "raw_events.jsonl"
        p_path.write_bytes(policy_bytes)
        e_path.write_bytes(events_bytes)
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            code = statefence.main(["check", "--policy", str(p_path), "--events", str(e_path)])
        return code, out_buf.getvalue(), err_buf.getvalue()

    def test_01_clean_lifecycle_noop_replay_and_unconsumed_tracking(self) -> None:
        events = [
            {"kind": "transition", "seq": 1, "entity_id": "ord_1", "event_id": "ev_1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "approval", "seq": 2, "entity_id": "ord_1", "event_id": "app_1", "operation": "approve", "approved_revision": 1, "payload": P_STD},
            {"kind": "transition", "seq": 3, "entity_id": "ord_1", "event_id": "ev_2", "operation": "approve", "from_state": "PENDING_APPROVAL", "to_state": "APPROVED", "revision_before": 1, "revision_after": 2, "idempotency_key": "k2", "approval_event_id": "app_1", "outcome": "COMMITTED", "payload": {**P_STD, "extra": "ignored"}},
            {"kind": "transition", "seq": 4, "entity_id": "ord_1", "event_id": "ev_3", "operation": "approve", "from_state": "PENDING_APPROVAL", "to_state": "APPROVED", "revision_before": 2, "revision_after": 2, "idempotency_key": "k2", "original_event_id": "ev_2", "outcome": "NOOP_REPLAY", "payload": P_STD},
        ]
        code, report, err = self._run_cli(events)
        self.assertEqual(code, 0, err)
        self.assertEqual(report["version"], "0.1.3-recovery.4")
        self.assertEqual(report["summary"]["verdict"], "PASS")
        self.assertEqual(report["summary"]["unconsumed_approvals"], [])
        self.assertEqual(report["findings"], [])

    def test_02_table_driven_complete_finding_matrix_and_guard(self) -> None:
        # Guard: parse every add_finding("CODE", ...) in statefence.py and ensure 100% coverage
        src = Path(statefence.__file__).read_text(encoding="utf-8")
        defined_codes = set(re.findall(r'add_finding\(\s*"([A-Z0-9_]+)"', src))
        self.assertGreaterEqual(len(defined_codes), 25)

        exercised_codes: set[str] = set()
        for label, pol_override, events, expected_codes in FINDING_CODE_MATRIX:
            with self.subTest(case=label):
                code, report, err = self._run_cli(events, policy_override=pol_override)
                self.assertEqual(code, 1, f"{label} expected exit 1, stderr={err}")
                actual_codes = [f["code"] for f in report["findings"]]
                self.assertEqual(actual_codes, expected_codes)
                exercised_codes.update(actual_codes)

        missing_from_suite = sorted(defined_codes - exercised_codes)
        self.assertEqual(
            missing_from_suite,
            [],
            f"Finding codes defined in statefence.py without regression test: {missing_from_suite}",
        )

    def test_03_r3_h1_missing_bound_field_does_not_bypass_idempotency(self) -> None:
        """Omitting 'recipient' on non-approval 'submit' must still catch double commit and payload conflict."""
        partial_1 = {"amount_cents": 100, "currency": "CAD"}
        partial_2 = {"amount_cents": 999, "currency": "CAD"}
        events = [
            {"kind": "transition", "seq": 1, "entity_id": "ord_h1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k_h1", "outcome": "COMMITTED", "payload": partial_1},
            {"kind": "transition", "seq": 2, "entity_id": "ord_h1", "event_id": "ev2", "operation": "reopen", "from_state": "PENDING_APPROVAL", "to_state": "DRAFT", "revision_before": 1, "revision_after": 2, "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 3, "entity_id": "ord_h1", "event_id": "ev3", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 2, "revision_after": 3, "idempotency_key": "k_h1", "outcome": "COMMITTED", "payload": partial_1},
            {"kind": "transition", "seq": 4, "entity_id": "ord_h1", "event_id": "ev4", "operation": "reopen", "from_state": "PENDING_APPROVAL", "to_state": "DRAFT", "revision_before": 3, "revision_after": 4, "outcome": "COMMITTED", "payload": P_STD},
            {"kind": "transition", "seq": 5, "entity_id": "ord_h1", "event_id": "ev5", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 4, "revision_after": 5, "idempotency_key": "k_h1", "outcome": "COMMITTED", "payload": partial_2},
        ]
        code, report, _ = self._run_cli(events)
        self.assertEqual(code, 1)
        self.assertEqual(
            [f["code"] for f in report["findings"]],
            [
                "MISSING_BOUND_FIELD",
                "MISSING_BOUND_FIELD",
                "DUPLICATE_COMMITTED_MUTATION",
                "MISSING_BOUND_FIELD",
                "IDEMPOTENCY_PAYLOAD_CONFLICT",
            ],
        )

    def test_04_r3_m1_absent_payload_produces_consistent_finding_exit_1(self) -> None:
        """Absent/null payload on approval, gated op, and non-gated op all emit MISSING_BOUND_FIELD (exit 1)."""
        events = [
            {"kind": "transition", "seq": 1, "entity_id": "ord_m1", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k1", "outcome": "COMMITTED"},
            {"kind": "approval", "seq": 2, "entity_id": "ord_m1", "event_id": "app1", "operation": "approve", "approved_revision": 1},
            {"kind": "transition", "seq": 3, "entity_id": "ord_m1", "event_id": "ev2", "operation": "approve", "from_state": "PENDING_APPROVAL", "to_state": "APPROVED", "revision_before": 1, "revision_after": 2, "idempotency_key": "k2", "approval_event_id": "app1", "outcome": "COMMITTED"},
        ]
        code, report, _ = self._run_cli(events)
        self.assertEqual(code, 1)
        self.assertEqual(
            [f["code"] for f in report["findings"]],
            ["MISSING_BOUND_FIELD", "MISSING_BOUND_FIELD", "MISSING_BOUND_FIELD"],
        )

    def test_05_h1_exit_2_on_nan_surrogate_true_recursion_and_huge_int(self) -> None:
        pol_bytes = self.policy_path.read_bytes()

        # 1. NaN constant -> Exit 2
        rc1, _, err1 = self._run_raw_files(
            pol_bytes,
            b'{"kind":"transition","seq":1,"entity_id":"e1","event_id":"ev1","operation":"submit","from_state":"DRAFT","to_state":"PENDING_APPROVAL","revision_before":0,"revision_after":1,"outcome":"COMMITTED","payload":{"amount_cents":NaN}}\n',
        )
        self.assertEqual(rc1, 2)
        self.assertIn("ERROR:", err1)

        # 2. Lone surrogate -> Exit 2
        rc2, _, err2 = self._run_raw_files(
            pol_bytes,
            b'{"kind":"transition","seq":1,"entity_id":"e1","event_id":"ev1","operation":"submit","from_state":"DRAFT","to_state":"PENDING_APPROVAL","revision_before":0,"revision_after":1,"outcome":"COMMITTED","payload":{"amount_cents":10,"currency":"CAD","recipient":"\\ud800"}}\n',
        )
        self.assertEqual(rc2, 2)
        self.assertIn("ERROR:", err2)

        # 3. True RecursionError inside event object (100k nesting under 256 KiB line limit) -> Exit 2
        deep_inside = (
            b'{"kind":"transition","seq":1,"entity_id":"e1","event_id":"ev1","operation":"submit","from_state":"DRAFT","to_state":"PENDING_APPROVAL","revision_before":0,"revision_after":1,"outcome":"COMMITTED","payload":{"x":'
            + b"[" * 100000
            + b"]" * 100000
            + b"}}\n"
        )
        rc3, _, err3 = self._run_raw_files(pol_bytes, deep_inside)
        self.assertEqual(rc3, 2)
        self.assertIn("ERROR:", err3)

        # 4. >4300 digit int literal -> Exit 2
        huge_int = (
            b'{"kind":"transition","seq":1,"entity_id":"e1","event_id":"ev1","operation":"submit","from_state":"DRAFT","to_state":"PENDING_APPROVAL","revision_before":0,"revision_after":1,"outcome":"COMMITTED","payload":{"amount_cents":'
            + b"9" * 5000
            + b"}}\n"
        )
        rc4, _, err4 = self._run_raw_files(pol_bytes, huge_int)
        self.assertEqual(rc4, 2)
        self.assertIn("ERROR:", err4)

    def test_06_policy_fail_closed_typos_empty_immutable_and_ambiguity(self) -> None:
        bad_tr = json.loads(json.dumps(SAMPLE_POLICY))
        bad_tr["transitions"][2].pop("requires_approval")
        bad_tr["transitions"][2]["require_approval"] = True
        self.assertEqual(self._run_cli([], policy_override=bad_tr)[0], 2)

        empty_imm = json.loads(json.dumps(SAMPLE_POLICY))
        empty_imm["immutable_payload_fields"] = []
        self.assertEqual(self._run_cli([], policy_override=empty_imm)[0], 2)

        ambig = json.loads(json.dumps(SAMPLE_POLICY))
        ambig["transitions"].append(
            {"operation": "approve", "from": "PENDING_APPROVAL", "to": "EXECUTED", "requires_approval": True, "requires_idempotency": True}
        )
        self.assertEqual(self._run_cli([], policy_override=ambig)[0], 2)

    def test_07_partial_history_mode_bom_and_u2028(self) -> None:
        partial_pol = json.loads(json.dumps(SAMPLE_POLICY))
        partial_pol["require_initial_state"] = False
        events = [
            {"kind": "transition", "seq": 5, "entity_id": "ord_part", "event_id": "ev5", "operation": "execute", "from_state": "APPROVED", "to_state": "EXECUTED", "revision_before": 4, "revision_after": 5, "idempotency_key": "kp", "outcome": "COMMITTED", "payload": {"amount_cents": 10, "currency": "CAD", "recipient": "a\u2028b"}},
        ]
        code, report, err = self._run_cli(events, policy_override=partial_pol)
        self.assertEqual(code, 0, err)
        self.assertEqual(report["summary"]["partial_history_entities"], ["ord_part"])

        # UTF-8 BOM on both policy and events
        bom = b"\xef\xbb\xbf"
        rc_bom, out_bom, err_bom = self._run_raw_files(
            bom + (self.root / "custom_policy.json").read_bytes(),
            bom + (self.root / "events.jsonl").read_bytes(),
        )
        self.assertEqual(rc_bom, 0, err_bom)
        self.assertEqual(json.loads(out_bom)["summary"]["verdict"], "PASS")

    def test_08_r3_l1_help_exits_0_and_l2_link_fallback_and_determinism(self) -> None:
        # L1: --help returns 0 cleanly
        out_h = io.StringIO()
        err_h = io.StringIO()
        with redirect_stdout(out_h), redirect_stderr(err_h):
            rc_help = statefence.main(["--help"])
        self.assertEqual(rc_help, 0)
        self.assertEqual(err_h.getvalue(), "")

        events_ok = [
            {"kind": "transition", "seq": 1, "entity_id": "ord_ok", "event_id": "ev1", "operation": "submit", "from_state": "DRAFT", "to_state": "PENDING_APPROVAL", "revision_before": 0, "revision_after": 1, "idempotency_key": "k_ok", "outcome": "COMMITTED", "payload": P_STD},
        ]
        out_1 = self.root / "report_1.json"
        out_2 = self.root / "report_2.json"

        rc1, _, err1 = self._run_cli(events_ok, extra_args=["--out", str(out_1)])
        self.assertEqual(rc1, 0, err1)

        # Overwrite refusal without --force
        rc_refuse, _, _ = self._run_cli(events_ok, extra_args=["--out", str(out_1)])
        self.assertEqual(rc_refuse, 2)

        # L2: Simulate filesystem without hard links (os.link raises OSError) -> fallback still writes & refuses overwrite
        with mock.patch.object(os, "link", side_effect=OSError(errno.ENOSYS, "no hard links"), create=True):
            rc_fb, _, err_fb = self._run_cli(events_ok, extra_args=["--out", str(out_2)])
            self.assertEqual(rc_fb, 0, err_fb)
            rc_fb_dup, _, _ = self._run_cli(events_ok, extra_args=["--out", str(out_2)])
            self.assertEqual(rc_fb_dup, 2)

        self.assertEqual(out_1.read_bytes(), out_2.read_bytes())


    def test_09_initial_and_unused_approval(self):
        event = {"kind":"approval","seq":1,"entity_id":"e","event_id":"a","operation":"approve","approved_revision":7,"payload":P_STD}
        rc, report, _ = self._run_cli([event])
        self.assertEqual(rc, 1)
        self.assertEqual([f["code"] for f in report["findings"]], ["APPROVAL_REVISION_OUT_OF_SYNC"])
        event["approved_revision"] = 0
        rc, report, _ = self._run_cli([event])
        self.assertEqual(rc, 0)
        self.assertTrue(report["summary"]["unconsumed_approvals"])

    def test_10_dangling_output_link(self):
        out, victim = self.root / "out.json", self.root / "absent.json"
        try: out.symlink_to(victim)
        except (OSError, NotImplementedError): self.skipTest("symlinks unavailable")
        rc, _, _ = self._run_cli([self._submit()], extra_args=["--out",str(out)])
        self.assertEqual(rc,2)
        self.assertFalse(victim.exists())
        self.assertTrue(out.is_symlink())

    def test_11_exclusive_temp_path(self):
        out, victim = self.root / "out.json", self.root / "victim"
        victim.write_text("unchanged")
        tmp = self.root / f".out.json.tmp.{os.getpid()}.{'a'*16}"
        try: tmp.symlink_to(victim)
        except (OSError, NotImplementedError): self.skipTest("symlinks unavailable")
        with mock.patch("secrets.token_hex", return_value="a"*16):
            rc, _, _ = self._run_cli([self._submit()], extra_args=["--out",str(out)])
        self.assertEqual(rc,2)
        self.assertEqual(victim.read_text(),"unchanged")
        self.assertFalse(out.exists())
        self.assertTrue(tmp.is_symlink())

    def _submit(self, seq=1, eid="ev1", outcome="COMMITTED", payload=P_STD, before=0, after=1):
        return {"kind":"transition","seq":seq,"entity_id":"e","event_id":eid,"operation":"submit","from_state":"DRAFT","to_state":"PENDING_APPROVAL","revision_before":before,"revision_after":after,"idempotency_key":"k","outcome":outcome,"payload":payload}

    def test_12_rejected_incomplete(self):
        a=self._submit(outcome="REJECTED",after=0,payload={"amount_cents":100,"currency":"CAD"})
        b=self._submit(seq=2,eid="ev2",outcome="REJECTED",after=0); b.pop("payload")
        c=self._submit(seq=3,eid="ev3")
        rc,r,_=self._run_cli([a,b,c]); self.assertEqual(rc,0); self.assertEqual(r["findings"],[]); self.assertEqual(r["summary"]["rejected_events"],2)

    def test_13_rejected_retry(self):
        partial={"amount_cents":100,"currency":"CAD"}
        for payload,retry,expected in [(P_STD,P_STD,["REJECTED_INSTEAD_OF_NOOP"]),(partial,partial,["MISSING_BOUND_FIELD","REJECTED_INSTEAD_OF_NOOP"]),(P_STD,P_ALT,[])]:
            with self.subTest(expected=expected):
                rc,r,_=self._run_cli([self._submit(payload=payload),self._submit(seq=2,eid="ev2",outcome="REJECTED",payload=retry,before=1,after=1)])
                self.assertEqual(rc,1 if expected else 0);self.assertEqual([f["code"] for f in r["findings"]],expected)

    def test_14_tracked_revision(self):
        events=next(row[2] for row in FINDING_CODE_MATRIX if row[0]=="STALE_APPROVAL_REVISION_ABA")
        events=json.loads(json.dumps(events));events[-1].update(revision_before=1,revision_after=2)
        rc,r,_=self._run_cli(events);self.assertEqual(rc,1)
        self.assertEqual([f["code"] for f in r["findings"]],["REVISION_MISMATCH","STALE_APPROVAL_REVISION"])
        self.assertIn("tracked entity revision is 3",r["findings"][-1]["detail"])

    def test_15_output_permissions_and_help(self):
        if os.name != "posix": self.skipTest("POSIX modes only")
        old=os.umask(0o077)
        try:
            a,b=self.root/"a.json",self.root/"b.json"
            with mock.patch("os.open",wraps=os.open) as op:
                self.assertEqual(self._run_cli([self._submit()],extra_args=["--out",str(a)])[0],0)
                self.assertTrue(any(len(c.args)>=3 and c.args[2]==0o600 for c in op.call_args_list))
            with mock.patch.object(os, "link", side_effect=OSError(errno.ENOSYS, "no hard links"), create=True):
                self.assertEqual(self._run_cli([self._submit()],extra_args=["--out",str(b)])[0],0)
            a.chmod(0o600)
            self.assertEqual(self._run_cli([self._submit()],extra_args=["--out",str(a),"--force"])[0],0)
            self.assertEqual(stat.S_IMODE(a.stat().st_mode),0o644)
            self.assertEqual(stat.S_IMODE(b.stat().st_mode),0o644)
        finally: os.umask(old)
        for args in [["--help"],["check","--help"]]:
            out=io.StringIO()
            with redirect_stdout(out): self.assertEqual(statefence.main(args),0)
            self.assertIn("non-atomic",out.getvalue())


    def _alias_fixture(self):
        events_path = self.root / "events.jsonl"
        events_path.write_text(json.dumps(self._submit()) + "\n", encoding="utf-8")
        return self.policy_path, events_path

    def _check_paths(self, policy, events, output, force):
        argv = ["check", "--policy", str(policy), "--events", str(events), "--out", str(output)]
        if force:
            argv.append("--force")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = statefence.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _assert_alias_refused(self, policy, events, output):
        before = (policy.read_bytes(), events.read_bytes(), output.read_bytes())
        identities = [(p.stat().st_dev, p.stat().st_ino) for p in (policy, events, output)]
        for force in (False, True):
            rc, out, err = self._check_paths(policy, events, output, force)
            self.assertEqual(rc, 2, err)
            self.assertIn("must not alias", err)
            self.assertEqual(out, "")
            self.assertEqual(before, (policy.read_bytes(), events.read_bytes(), output.read_bytes()))
            self.assertEqual(identities, [(p.stat().st_dev, p.stat().st_ino) for p in (policy, events, output)])
            self.assertFalse(list(self.root.glob(".*.tmp.*")))

    def test_16_direct_and_relative_input_aliases(self):
        policy, events = self._alias_fixture()
        nested = self.root / "nested"
        nested.mkdir()
        for path in (policy, events):
            for output in (path, nested / ".." / path.name):
                with self.subTest(output=output):
                    self._assert_alias_refused(policy, events, output)

    def test_17_hardlink_input_aliases(self):
        policy, events = self._alias_fixture()
        for n, path in enumerate((policy, events)):
            alias = self.root / f"hard{n}"
            try:
                os.link(path, alias)
            except (AttributeError, NotImplementedError):
                native_link = False
            except OSError as exc:
                if exc.errno not in (errno.EPERM, errno.EACCES, errno.ENOSYS, errno.EXDEV,
                                     getattr(errno, "ENOTSUP", -1), getattr(errno, "EOPNOTSUPP", -1)):
                    raise
                native_link = False
            else:
                native_link = True
            if native_link:
                self.assertTrue(os.path.samefile(path, alias))
                self._assert_alias_refused(policy, events, alias)
            else:
                # No native hard link possible: test the same-inode guard via an explicit mock.
                # This is not evidence of native hard-link support on this platform.
                alias.write_bytes(path.read_bytes())
                real_samefile = os.path.samefile
                def simulated_samefile(a, b):
                    if Path(a) == alias and Path(b) == path:
                        return True
                    return real_samefile(a, b)
                with mock.patch.object(os.path, "samefile", side_effect=simulated_samefile):
                    self._assert_alias_refused(policy, events, alias)

    def test_18_symlink_input_and_output_aliases(self):
        policy, events = self._alias_fixture()
        for n, path in enumerate((policy, events)):
            alias = self.root / f"sym{n}"
            try:
                alias.symlink_to(path)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            self._assert_alias_refused(policy, events, alias)
            p, e = (alias, events) if path == policy else (policy, alias)
            self._assert_alias_refused(p, e, path)
            self._assert_alias_refused(p, e, alias)
            self.assertTrue(alias.is_symlink())

    def test_19_distinct_output_force_and_fallback_warning(self):
        policy, events = self._alias_fixture()
        original = policy.read_bytes(), events.read_bytes()
        report = self.root / "report.json"
        report.write_text("old report")
        rc, _, err = self._check_paths(policy, events, report, True)
        self.assertEqual(rc, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(report.read_text())["summary"]["verdict"], "PASS")
        allowed = {errno.EPERM, errno.EACCES, errno.ENOSYS, errno.EXDEV,
                   getattr(errno, "ENOTSUP", -1), getattr(errno, "EOPNOTSUPP", -1)} - {-1}
        errors = [AttributeError("os.link unavailable")] + [OSError(n, "link unavailable") for n in sorted(allowed)]
        for n, error in enumerate(errors):
            with self.subTest(fallback=repr(error)):
                direct = self.root / f"direct{n}.json"
                with mock.patch.object(os, "link", side_effect=error, create=True):
                    rc, _, err = self._check_paths(policy, events, direct, False)
                    self.assertEqual(rc, 0, err)
                    self.assertIn("WARNING: Non-atomic output fallback", err)
                    self.assertEqual(self._check_paths(policy, events, direct, False)[0], 2)
                    self.assertEqual(report.read_bytes(), direct.read_bytes())
                self.assertFalse(list(self.root.glob(".*.tmp.*")))
        for n in (errno.EIO, errno.ENOSPC, errno.ENOENT):
            with self.subTest(real_io_error=n):
                direct = self.root / f"io{n}.json"
                with mock.patch.object(os, "link", side_effect=OSError(n, "real I/O failure"), create=True):
                    rc, _, err = self._check_paths(policy, events, direct, False)
                self.assertEqual(rc, 2, err)
                self.assertIn("I/O ERROR", err)
                self.assertNotIn("Non-atomic output fallback", err)
                self.assertFalse(direct.exists())
                self.assertFalse(list(self.root.glob(".*.tmp.*")))
        competitor = self.root / "competitor.json"
        def racing_link(src, dst):
            Path(dst).write_text("existing report", encoding="utf-8")
            raise OSError(errno.EPERM, "link unavailable")
        with mock.patch.object(os, "link", side_effect=racing_link, create=True):
            rc, _, err = self._check_paths(policy, events, competitor, False)
        self.assertEqual(rc, 2, err)
        self.assertEqual(competitor.read_text(), "existing report")
        self.assertFalse(list(self.root.glob(".*.tmp.*")))
        self.assertEqual(original, (policy.read_bytes(), events.read_bytes()))


    def test_20_null_bound_field_on_each_event_type(self):
        # Every configured field, not just the example recipient.
        for field in SAMPLE_POLICY["immutable_payload_fields"]:
            incomplete = {**P_STD, field: None}
            approval = {"kind":"approval", "seq":2, "entity_id":"e", "event_id":"app1", "operation":"approve", "approved_revision":1, "payload":P_STD}
            gated = {"kind":"transition", "seq":3, "entity_id":"e", "event_id":"ev2", "operation":"approve", "from_state":"PENDING_APPROVAL", "to_state":"APPROVED", "revision_before":1, "revision_after":2, "idempotency_key":"k2", "approval_event_id":"app1", "outcome":"COMMITTED", "payload":P_STD}
            replay = {**self._submit(seq=2,eid="ev2",outcome="NOOP_REPLAY",payload=incomplete,before=1,after=1), "original_event_id":"ev1"}
            cases = [[self._submit(payload=incomplete)], [self._submit(), {**approval,"payload":incomplete}], [self._submit(), approval, {**gated,"payload":incomplete}], [self._submit(), replay]]
            for i, events in enumerate(cases):
                with self.subTest(field=field,event_type=i):
                    rc, report, err = self._run_cli(events)
                    self.assertEqual(rc,1,err)
                    missing = [f for f in report["findings"] if f["code"]=="MISSING_BOUND_FIELD"]
                    self.assertEqual(len(missing),1,report)
                    self.assertIn(field,missing[0]["detail"])

    def test_21_null_absent_binding_and_nonnull_controls(self):
        fields = SAMPLE_POLICY["immutable_payload_fields"]
        for field in fields:
            absent = {k:v for k,v in P_STD.items() if k!=field}
            null = {**absent,field:None}
            self.assertEqual(statefence._bind_payload({"payload":absent},fields,"test"), statefence._bind_payload({"payload":null},fields,"test"))
            self.assertEqual(statefence._bind_payload({"payload":null},fields,"test")[1],[field])
            for value in (0, False, "", [], {}):
                with self.subTest(field=field,value=value):
                    payload = {**P_STD,field:value}
                    self.assertEqual(statefence._bind_payload({"payload":payload},fields,"test")[1],[])
                    rc,report,err=self._run_cli([self._submit(payload=payload)])
                    self.assertEqual(rc,0,err)
                    self.assertEqual(report["findings"],[])
        self.assertEqual(statefence._bind_payload({"payload":{"recipient":None}},None,"test")[1],[])
        self.assertNotEqual(statefence._bind_payload({"payload":{"recipient":None}},None,"test")[0],statefence._bind_payload({"payload":{}},None,"test")[0])

    def test_22_null_rejection_and_retry_tracking(self):
        incomplete = {**P_STD,"recipient":None}
        absent = {k:v for k,v in P_STD.items() if k!="recipient"}
        rc,r,err=self._run_cli([self._submit(outcome="REJECTED",after=0,payload=incomplete), self._submit(seq=2,eid="ev2")])
        self.assertEqual(rc,0,err);self.assertEqual(r["findings"],[])
        rc,r,err=self._run_cli([self._submit(payload=incomplete),self._submit(seq=2,eid="ev2",outcome="REJECTED",payload=absent,before=1,after=1)])
        self.assertEqual(rc,1,err);self.assertEqual([f["code"] for f in r["findings"]],["MISSING_BOUND_FIELD","REJECTED_INSTEAD_OF_NOOP"])

    def test_23_binding_contract_visible_and_deferrals_preserved(self):
        rc,r,err=self._run_cli([self._submit()]);self.assertEqual(rc,0,err)
        limits=" ".join(r["limitations"])
        for phrase in ("non-null", "every approval-relevant field", "unlisted fields are not bound", "Owner-approved deferral to v0.2", "UNKNOWN_STATE", "int/float"):
            self.assertIn(phrase,limits)
        self.assertNotEqual(statefence._canonical_hash({"amount":100},"test"),statefence._canonical_hash({"amount":100.0},"test"))
        self.assertEqual(statefence._bind_payload({"payload":P_STD},SAMPLE_POLICY["immutable_payload_fields"],"test"),statefence._bind_payload({"payload":{**P_STD,"extra":"unlisted"}},SAMPLE_POLICY["immutable_payload_fields"],"test"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
