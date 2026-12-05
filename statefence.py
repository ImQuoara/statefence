#!/usr/bin/env python3
"""
StateFence v0.1.3-recovery.4 — Offline State-Transition, Revision-Fencing & Idempotency Trace Validator
Zero external dependencies (Python 3.9+ standard library only).

Recovery candidate 2026-12-04: reconstructed from v0.1.2 and R5 notes; not the locked original.
Historical revision v0.1.2 (2026-12-03) — Resolves R3 Cross-AI Audit Findings (C1, H1, M1, M2, L1-L5):
- Fixes approval lookup key to 'approval_event_id' (C1)
- Emits MISSING_BOUND_FIELD consistently for absent/null payloads or missing immutable fields
  across ALL transitions and approvals, while still computing a structured canonical hash so
  idempotency ledger checks cannot be bypassed by omitting a field (H1, M1)
- Fixes '--help' exiting with code 0 (L1)
- Uses O_CREAT|O_EXCL|O_NOFOLLOW + secrets.token_hex temp files and O_CREAT|O_EXCL fallback
  when os.link is unsupported on FAT32/exFAT/SMB (L2, L3, L4)
- Validates approval target operation requires_approval, checks approved_revision against current
  entity revision at approval time, and reports unconsumed_approvals in summary (L5)
- Defers numeric int/float coercion (R1-L5) and UNKNOWN_STATE cascade suppression (R1-L7) to v0.2
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

TEMP_FILE_MODE = 0o600
OUTPUT_FILE_MODE = 0o644

MAX_POLICY_BYTES = 1 * 1024 * 1024      # 1 MiB
MAX_EVENTS_BYTES = 16 * 1024 * 1024     # 16 MiB
MAX_LINE_BYTES = 256 * 1024           # 256 KiB

POLICY_ROOT_ALLOWED_KEYS = {
    "policy_version",
    "initial_state",
    "initial_revision",
    "states",
    "transitions",
    "immutable_payload_fields",
    "require_initial_state",
}

TRANSITION_ALLOWED_KEYS = {
    "operation",
    "from",
    "to",
    "requires_approval",
    "requires_idempotency",
}


class InputValidationError(Exception):
    """Raised when policy, trace syntax, schema, or I/O constraints fail (Exit 2)."""


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise InputValidationError(f"Duplicate JSON key detected: {k!r}")
        obj[k] = v
    return obj


def _reject_constant(val: str) -> Any:
    raise InputValidationError(f"Non-standard JSON constant not permitted: {val!r}")


def _loads_strict(raw: str, context: str) -> Any:
    try:
        return json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except InputValidationError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise InputValidationError(f"Malformed or unsafe JSON in {context}: {exc}") from exc


def _canonical_hash(payload: Any, context: str = "payload") -> str:
    try:
        canonical = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    except (ValueError, TypeError, UnicodeEncodeError, RecursionError) as exc:
        raise InputValidationError(f"Non-canonicalizable JSON data in {context}: {exc}") from exc


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_bounded_file(path: Path, max_bytes: int, label: str) -> bytes:
    try:
        st = path.stat()
    except OSError as exc:
        raise InputValidationError(f"{label} file not accessible: {path} ({exc})") from exc

    if not path.is_file():
        raise InputValidationError(f"{label} path is not a regular file: {path}")
    if st.st_size == 0:
        raise InputValidationError(f"{label} file is empty: {path}")
    if st.st_size > max_bytes:
        raise InputValidationError(f"{label} exceeds {max_bytes} bytes ({st.st_size} bytes)")

    with path.open("rb") as f:
        data = f.read(max_bytes + 1)
    if len(data) == 0:
        raise InputValidationError(f"{label} file is empty: {path}")
    if len(data) > max_bytes:
        raise InputValidationError(f"{label} exceeds {max_bytes} bytes")
    return data


def _require_str(obj: Dict[str, Any], key: str, ctx: str, allow_empty: bool = False) -> str:
    val = obj.get(key)
    if not isinstance(val, str):
        raise InputValidationError(f"{ctx}: '{key}' must be a string")
    if not allow_empty and not val.strip():
        raise InputValidationError(f"{ctx}: '{key}' must be a non-empty string")
    return val


def _require_int(obj: Dict[str, Any], key: str, ctx: str, minimum: int = 0) -> int:
    val = obj.get(key)
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
        raise InputValidationError(f"{ctx}: '{key}' must be an integer >= {minimum}")
    return val


def _bind_payload(
    ev: Dict[str, Any],
    immutable_fields: Optional[List[str]],
    ctx: str,
) -> Tuple[str, List[str]]:
    """
    H1 & M1 unified payload binding:
    - If 'payload' is present with a non-object JSON type (e.g. list, int, str), raise Exit 2 schema error.
    - If 'payload' is absent or null when immutable_fields are configured, treat all immutable fields
      as missing (emitting MISSING_BOUND_FIELD in the report rather than aborting with Exit 2).
    - Configured immutable fields with JSON null are missing, just like absent fields.
    - Always returns a deterministic canonical SHA-256 hash over {"present": ..., "missing": ...}
      so idempotency keys are ALWAYS tracked and compared even when bound fields are omitted.
    """
    has_payload = "payload" in ev and ev["payload"] is not None
    raw_payload = ev.get("payload")

    if has_payload and not isinstance(raw_payload, dict):
        raise InputValidationError(f"{ctx}: 'payload' must be a JSON object when present")

    if immutable_fields is None:
        return _canonical_hash(raw_payload if has_payload else {}, ctx), []

    if not has_payload:
        missing = sorted(immutable_fields)
        digest = _canonical_hash({"present": {}, "missing": missing}, ctx)
        return digest, list(immutable_fields)

    present = {f: raw_payload[f] for f in immutable_fields if f in raw_payload and raw_payload[f] is not None}
    missing_ordered = [f for f in immutable_fields if f not in present]
    digest = _canonical_hash({"present": present, "missing": sorted(missing_ordered)}, ctx)
    return digest, missing_ordered


def load_policy(policy_path: Path) -> Tuple[Dict[str, Any], str]:
    raw_bytes = _read_bounded_file(policy_path, MAX_POLICY_BYTES, "Policy")
    policy_hash = _sha256_bytes(raw_bytes)

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputValidationError(f"Policy is not valid UTF-8: {exc}") from exc

    doc = _loads_strict(text, "policy")
    if not isinstance(doc, dict):
        raise InputValidationError("Policy root must be a JSON object")

    unknown_root = set(doc.keys()) - POLICY_ROOT_ALLOWED_KEYS
    if unknown_root:
        raise InputValidationError(f"policy: unknown root key(s) not allowed: {sorted(unknown_root)}")

    _require_str(doc, "policy_version", "policy")
    _require_str(doc, "initial_state", "policy")

    initial_revision = 0
    if "initial_revision" in doc:
        initial_revision = _require_int(doc, "initial_revision", "policy", minimum=0)

    states = doc.get("states")
    if not isinstance(states, list) or not states or not all(isinstance(s, str) and s.strip() for s in states):
        raise InputValidationError("policy: 'states' must be a non-empty list of non-empty strings")
    if len(set(states)) != len(states):
        raise InputValidationError("policy: 'states' contains duplicate state names")
    if doc["initial_state"] not in states:
        raise InputValidationError("policy: 'initial_state' must be listed in 'states'")

    transitions = doc.get("transitions")
    if not isinstance(transitions, list) or not transitions:
        raise InputValidationError("policy: 'transitions' must be a non-empty list")

    parsed_transitions: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    op_from_targets: Dict[Tuple[str, str], str] = {}
    allowed_operations: Set[str] = set()
    approval_required_ops: Set[str] = set()

    for idx, tr in enumerate(transitions):
        ctx = f"policy.transitions[{idx}]"
        if not isinstance(tr, dict):
            raise InputValidationError(f"{ctx} must be an object")
        unknown_tr = set(tr.keys()) - TRANSITION_ALLOWED_KEYS
        if unknown_tr:
            raise InputValidationError(f"{ctx}: unknown transition key(s) not allowed: {sorted(unknown_tr)}")

        op = _require_str(tr, "operation", ctx)
        src = _require_str(tr, "from", ctx)
        dst = _require_str(tr, "to", ctx)
        if src not in states or dst not in states:
            raise InputValidationError(f"{ctx}: 'from'/'to' must belong to policy.states")

        req_app = tr.get("requires_approval", False)
        req_idem = tr.get("requires_idempotency", False)
        if not isinstance(req_app, bool) or not isinstance(req_idem, bool):
            raise InputValidationError(f"{ctx}: 'requires_approval' and 'requires_idempotency' must be booleans")

        key = (op, src, dst)
        if key in parsed_transitions:
            raise InputValidationError(f"{ctx}: duplicate transition rule for {key}")

        op_src = (op, src)
        if op_src in op_from_targets and op_from_targets[op_src] != dst:
            raise InputValidationError(
                f"{ctx}: ambiguous transition for ({op!r}, {src!r}) targeting both {op_from_targets[op_src]!r} and {dst!r}"
            )
        op_from_targets[op_src] = dst
        allowed_operations.add(op)
        if req_app:
            approval_required_ops.add(op)

        parsed_transitions[key] = {
            "operation": op,
            "from": src,
            "to": dst,
            "requires_approval": req_app,
            "requires_idempotency": req_idem,
        }

    imm_fields = doc.get("immutable_payload_fields")
    if imm_fields is not None:
        if (
            not isinstance(imm_fields, list)
            or len(imm_fields) == 0
            or not all(isinstance(f, str) and f.strip() for f in imm_fields)
        ):
            raise InputValidationError(
                "policy: 'immutable_payload_fields' must be a non-empty list of non-empty strings when specified"
            )
        if len(set(imm_fields)) != len(imm_fields):
            raise InputValidationError("policy: 'immutable_payload_fields' contains duplicate field names")

    require_initial = doc.get("require_initial_state", True)
    if not isinstance(require_initial, bool):
        raise InputValidationError("policy: 'require_initial_state' must be boolean")

    normalized = {
        "policy_version": doc["policy_version"],
        "initial_state": doc["initial_state"],
        "initial_revision": initial_revision,
        "states": set(states),
        "transitions": parsed_transitions,
        "allowed_operations": allowed_operations,
        "approval_required_operations": approval_required_ops,
        "immutable_payload_fields": imm_fields,
        "require_initial_state": require_initial,
    }
    return normalized, policy_hash


def load_events(events_path: Path) -> Tuple[List[Tuple[int, Dict[str, Any]]], str]:
    raw_bytes = _read_bounded_file(events_path, MAX_EVENTS_BYTES, "Events")
    events_hash = _sha256_bytes(raw_bytes)

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputValidationError(f"Events file is not valid UTF-8: {exc}") from exc

    records: List[Tuple[int, Dict[str, Any]]] = []
    for line_no, raw_line in enumerate(text.split("\n"), start=1):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            raise InputValidationError(f"Line {line_no} exceeds {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        ev = _loads_strict(line, f"events line {line_no}")
        if not isinstance(ev, dict):
            raise InputValidationError(f"Line {line_no}: event must be a JSON object")
        records.append((line_no, ev))

    if not records:
        raise InputValidationError("Events file contains no JSONL event records")
    return records, events_hash


def evaluate_trace(
    policy: Dict[str, Any],
    policy_hash: str,
    records: List[Tuple[int, Dict[str, Any]]],
    events_hash: str,
) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []

    def add_finding(
        code: str,
        line_no: int,
        entity_id: str,
        event_id: str,
        detail: str,
    ) -> None:
        findings.append(
            {
                "code": code,
                "line": line_no,
                "entity_id": entity_id,
                "event_id": event_id,
                "detail": detail,
            }
        )

    seen_event_ids: Dict[str, str] = {}
    entity_state: Dict[str, Dict[str, Any]] = {}
    approvals: Dict[str, Dict[str, Any]] = {}
    idempotency_ledger: Dict[Tuple[str, str], Dict[str, Any]] = {}

    mutating_count = 0
    approval_count = 0
    noop_count = 0
    rejected_count = 0

    for line_no, ev in records:
        ctx = f"line {line_no}"
        kind = _require_str(ev, "kind", ctx)
        entity_id = _require_str(ev, "entity_id", ctx)
        event_id = _require_str(ev, "event_id", ctx)
        seq = _require_int(ev, "seq", ctx, minimum=1)

        if kind not in ("approval", "transition"):
            raise InputValidationError(f"{ctx}: unknown event 'kind' {kind!r}")

        full_event_hash = _canonical_hash(ev, ctx)
        if event_id in seen_event_ids:
            if seen_event_ids[event_id] != full_event_hash:
                add_finding(
                    "EVENT_ID_PAYLOAD_MISMATCH",
                    line_no,
                    entity_id,
                    event_id,
                    "Duplicate event_id observed with different event content",
                )
            else:
                add_finding(
                    "DUPLICATE_EVENT_ID",
                    line_no,
                    entity_id,
                    event_id,
                    "Duplicate event_id replayed in trace",
                )
            continue
        seen_event_ids[event_id] = full_event_hash

        ent = entity_state.get(entity_id)
        if ent is None:
            partial = False
            if seq != 1:
                partial = True
                if policy["require_initial_state"]:
                    add_finding(
                        "MISSING_INITIAL_HISTORY",
                        line_no,
                        entity_id,
                        event_id,
                        f"First observed event for entity has seq={seq} (expected seq=1)",
                    )
            ent = {
                "last_seq": seq,
                "state": policy["initial_state"],
                "revision": policy["initial_revision"],
                "initialized": False,
                "partial_history": partial,
            }
            entity_state[entity_id] = ent
        else:
            if seq <= ent["last_seq"]:
                add_finding(
                    "OUT_OF_ORDER_SEQUENCE",
                    line_no,
                    entity_id,
                    event_id,
                    f"Non-monotonic sequence seq={seq} after last_seq={ent['last_seq']}",
                )
            elif seq != ent["last_seq"] + 1:
                add_finding(
                    "SEQUENCE_GAP",
                    line_no,
                    entity_id,
                    event_id,
                    f"Sequence gap detected: seq={seq} after last_seq={ent['last_seq']}",
                )
            ent["last_seq"] = max(ent["last_seq"], seq)

        if kind == "approval":
            approval_count += 1
            target_op = _require_str(ev, "operation", ctx)
            approved_rev = _require_int(ev, "approved_revision", ctx, minimum=0)

            if target_op not in policy["allowed_operations"]:
                add_finding(
                    "UNKNOWN_APPROVAL_OPERATION",
                    line_no,
                    entity_id,
                    event_id,
                    f"Approval references unknown policy operation {target_op!r}",
                )
            elif target_op not in policy["approval_required_operations"]:
                add_finding(
                    "APPROVAL_FOR_UNAPPROVED_OP",
                    line_no,
                    entity_id,
                    event_id,
                    f"Approval issued for operation {target_op!r} which does not accept approvals",
                )

            if (ent["initialized"] or not ent["partial_history"]) and approved_rev != ent["revision"]:
                add_finding(
                    "APPROVAL_REVISION_OUT_OF_SYNC",
                    line_no,
                    entity_id,
                    event_id,
                    f"Approval bound to revision {approved_rev}, but entity is currently at revision {ent['revision']}",
                )

            payload_hash, missing_fields = _bind_payload(
                ev,
                policy["immutable_payload_fields"],
                ctx=ctx,
            )
            if missing_fields:
                add_finding(
                    "MISSING_BOUND_FIELD",
                    line_no,
                    entity_id,
                    event_id,
                    f"Approval payload missing required immutable field(s): {missing_fields}",
                )

            approvals[event_id] = {
                "entity_id": entity_id,
                "operation": target_op,
                "approved_revision": approved_rev,
                "payload_hash": payload_hash,
                "missing_fields": missing_fields,
                "consumed": False,
            }
            continue

        # kind == "transition"
        op = _require_str(ev, "operation", ctx)
        from_state = _require_str(ev, "from_state", ctx)
        to_state = _require_str(ev, "to_state", ctx)
        rev_before = _require_int(ev, "revision_before", ctx, minimum=0)
        rev_after = _require_int(ev, "revision_after", ctx, minimum=0)
        outcome = _require_str(ev, "outcome", ctx)

        if outcome not in ("COMMITTED", "NOOP_REPLAY", "REJECTED"):
            raise InputValidationError(
                f"{ctx}: 'outcome' must be 'COMMITTED', 'NOOP_REPLAY', or 'REJECTED'"
            )

        if from_state not in policy["states"] or to_state not in policy["states"]:
            add_finding(
                "UNKNOWN_STATE",
                line_no,
                entity_id,
                event_id,
                f"Transition references state outside policy: {from_state} -> {to_state}",
            )
            continue

        if not ent["initialized"]:
            if policy["require_initial_state"] and not ent["partial_history"]:
                if from_state != policy["initial_state"]:
                    add_finding(
                        "INVALID_INITIAL_STATE",
                        line_no,
                        entity_id,
                        event_id,
                        f"Entity started at {from_state!r}, expected policy initial_state {policy['initial_state']!r}",
                    )
                if rev_before != policy["initial_revision"]:
                    add_finding(
                        "INVALID_INITIAL_REVISION",
                        line_no,
                        entity_id,
                        event_id,
                        f"Entity started at revision {rev_before}, expected policy initial_revision {policy['initial_revision']}",
                    )
            ent["state"] = from_state
            ent["revision"] = rev_before
            ent["initialized"] = True

        idem_key = ev.get("idempotency_key")
        if idem_key is not None and (not isinstance(idem_key, str) or not idem_key.strip()):
            raise InputValidationError(f"{ctx}: 'idempotency_key' must be a non-empty string when present")

        rule = policy["transitions"].get((op, from_state, to_state))
        payload_hash, missing_fields = _bind_payload(
            ev,
            policy["immutable_payload_fields"],
            ctx=ctx,
        )

        # R5: rejected operations may be incomplete; still hash for retry comparisons.
        if missing_fields and outcome != "REJECTED":
            add_finding(
                "MISSING_BOUND_FIELD",
                line_no,
                entity_id,
                event_id,
                f"Transition payload missing required immutable field(s): {missing_fields}",
            )

        if outcome == "NOOP_REPLAY":
            noop_count += 1
            if not idem_key:
                add_finding(
                    "NOOP_MISSING_IDEMPOTENCY_KEY",
                    line_no,
                    entity_id,
                    event_id,
                    "NOOP_REPLAY event lacks an idempotency_key",
                )
            else:
                prior = idempotency_ledger.get((entity_id, idem_key))
                if prior is None:
                    add_finding(
                        "ORPHAN_NOOP_REPLAY",
                        line_no,
                        entity_id,
                        event_id,
                        f"NOOP_REPLAY references unknown idempotency_key {idem_key!r}",
                    )
                else:
                    if prior["payload_hash"] != payload_hash or prior["operation"] != op:
                        add_finding(
                            "IDEMPOTENCY_PAYLOAD_CONFLICT",
                            line_no,
                            entity_id,
                            event_id,
                            f"NOOP_REPLAY for key {idem_key!r} has conflicting operation or payload hash",
                        )
                    if from_state != prior["from_state"] or to_state != prior["to_state"]:
                        add_finding(
                            "NOOP_STATE_MISMATCH",
                            line_no,
                            entity_id,
                            event_id,
                            f"NOOP_REPLAY states ({from_state}->{to_state}) differ from original ({prior['from_state']}->{prior['to_state']})",
                        )
                    orig_ref = ev.get("original_event_id")
                    if orig_ref != prior["event_id"]:
                        add_finding(
                            "NOOP_ORIGIN_MISMATCH",
                            line_no,
                            entity_id,
                            event_id,
                            f"NOOP_REPLAY original_event_id {orig_ref!r} does not match committed {prior['event_id']!r}",
                        )
            if rev_after != rev_before or rev_before != ent["revision"]:
                add_finding(
                    "NOOP_MUTATED_REVISION",
                    line_no,
                    entity_id,
                    event_id,
                    f"NOOP_REPLAY changed or desynced revision ({rev_before} -> {rev_after}, expected {ent['revision']})",
                )
            continue

        if outcome == "REJECTED":
            rejected_count += 1
            if rev_after != rev_before:
                add_finding(
                    "REJECTED_MUTATED_REVISION",
                    line_no,
                    entity_id,
                    event_id,
                    f"REJECTED event altered revision ({rev_before} -> {rev_after})",
                )
            if idem_key and (entity_id, idem_key) in idempotency_ledger:
                prior = idempotency_ledger[(entity_id, idem_key)]
                if prior["operation"] == op and prior["payload_hash"] == payload_hash:
                    add_finding(
                        "REJECTED_INSTEAD_OF_NOOP",
                        line_no,
                        entity_id,
                        event_id,
                        f"Duplicate retry for committed key {idem_key!r} with identical payload was REJECTED instead of NOOP_REPLAY",
                    )
            continue

        # outcome == "COMMITTED"
        mutating_count += 1

        if from_state != ent["state"]:
            add_finding(
                "STATE_CONTINUITY_BROKEN",
                line_no,
                entity_id,
                event_id,
                f"Transition from_state {from_state!r} does not match current entity state {ent['state']!r}",
            )

        if rev_before != ent["revision"]:
            add_finding(
                "REVISION_MISMATCH",
                line_no,
                entity_id,
                event_id,
                f"revision_before={rev_before} does not match entity revision={ent['revision']}",
            )
        if rev_after != rev_before + 1:
            add_finding(
                "NON_MONOTONIC_REVISION",
                line_no,
                entity_id,
                event_id,
                f"Committed transition must increment revision by +1 (got {rev_before} -> {rev_after})",
            )

        if rule is None:
            add_finding(
                "ILLEGAL_TRANSITION",
                line_no,
                entity_id,
                event_id,
                f"Transition ({op}: {from_state} -> {to_state}) is not permitted by policy",
            )
        else:
            if rule["requires_idempotency"] and not idem_key:
                add_finding(
                    "MISSING_IDEMPOTENCY_KEY",
                    line_no,
                    entity_id,
                    event_id,
                    f"Operation {op!r} requires idempotency_key per policy",
                )

            # H1: Always register & check idempotency keys using structured canonical hash
            if idem_key:
                prior = idempotency_ledger.get((entity_id, idem_key))
                if prior is not None:
                    if prior["payload_hash"] != payload_hash or prior["operation"] != op:
                        add_finding(
                            "IDEMPOTENCY_PAYLOAD_CONFLICT",
                            line_no,
                            entity_id,
                            event_id,
                            f"Reused idempotency_key {idem_key!r} with conflicting operation/payload",
                        )
                    else:
                        add_finding(
                            "DUPLICATE_COMMITTED_MUTATION",
                            line_no,
                            entity_id,
                            event_id,
                            f"Idempotency key {idem_key!r} committed twice instead of returning NOOP_REPLAY",
                        )
                else:
                    idempotency_ledger[(entity_id, idem_key)] = {
                        "event_id": event_id,
                        "operation": op,
                        "from_state": from_state,
                        "to_state": to_state,
                        "payload_hash": payload_hash,
                    }

            # C1: Read 'approval_event_id' consistently with event schema & tests
            app_id = ev.get("approval_event_id")
            if rule["requires_approval"]:
                if not isinstance(app_id, str) or not app_id.strip():
                    add_finding(
                        "MISSING_APPROVAL_REF",
                        line_no,
                        entity_id,
                        event_id,
                        f"Operation {op!r} requires 'approval_event_id'",
                    )
                else:
                    app = approvals.get(app_id)
                    if app is None:
                        add_finding(
                            "UNKNOWN_APPROVAL_REF",
                            line_no,
                            entity_id,
                            event_id,
                            f"Referenced approval_event_id {app_id!r} not found prior to transition",
                        )
                    else:
                        binding_ok = True
                        if app["entity_id"] != entity_id:
                            binding_ok = False
                            add_finding(
                                "CROSS_ENTITY_APPROVAL",
                                line_no,
                                entity_id,
                                event_id,
                                f"Approval {app_id!r} belongs to entity {app['entity_id']!r}, not {entity_id!r}",
                            )
                        if app["operation"] != op:
                            binding_ok = False
                            add_finding(
                                "APPROVAL_OPERATION_MISMATCH",
                                line_no,
                                entity_id,
                                event_id,
                                f"Approval {app_id!r} authorized {app['operation']!r}, not {op!r}",
                            )
                        if app["approved_revision"] != ent["revision"]:
                            binding_ok = False
                            add_finding(
                                "STALE_APPROVAL_REVISION",
                                line_no,
                                entity_id,
                                event_id,
                                f"Approval {app_id!r} bound to revision {app['approved_revision']}, claimed revision_before is {rev_before}; tracked entity revision is {ent['revision']}",
                            )
                        if app["payload_hash"] != payload_hash:
                            binding_ok = False
                            add_finding(
                                "APPROVAL_PAYLOAD_MISMATCH",
                                line_no,
                                entity_id,
                                event_id,
                                f"Approval {app_id!r} canonical payload hash differs from transition payload",
                            )
                        if app["consumed"]:
                            add_finding(
                                "APPROVAL_REPLAY",
                                line_no,
                                entity_id,
                                event_id,
                                f"Approval {app_id!r} was already consumed by an earlier transition",
                            )
                        elif binding_ok:
                            app["consumed"] = True
            elif app_id is not None:
                add_finding(
                    "UNEXPECTED_APPROVAL_REF",
                    line_no,
                    entity_id,
                    event_id,
                    f"Operation {op!r} does not require approval, but approval_event_id {app_id!r} was supplied",
                )

        ent["state"] = to_state
        ent["revision"] = rev_after

    partial_entities = sorted(eid for eid, st in entity_state.items() if st["partial_history"])
    unconsumed_approvals = sorted(aid for aid, ap in approvals.items() if not ap["consumed"])
    verdict = "PASS" if not findings else "FAIL"
    return {
        "tool": "StateFence",
        "version": "0.1.3-recovery.4",
        "policy_version": policy["policy_version"],
        "policy_sha256": policy_hash,
        "events_sha256": events_hash,
        "summary": {
            "total_records": len(records),
            "entities_evaluated": len(entity_state),
            "partial_history_entities": partial_entities,
            "committed_transitions": mutating_count,
            "approval_events": approval_count,
            "unconsumed_approvals": unconsumed_approvals,
            "noop_replays": noop_count,
            "rejected_events": rejected_count,
            "violation_count": len(findings),
            "verdict": verdict,
        },
        "findings": findings,
        "limitations": [
            "Evaluates supplied JSONL trace against declared JSON policy only.",
            "Does not prove log authenticity, completeness, or runtime concurrency safety.",
            "Owner-approved deferral to v0.2: int/float JSON equivalence (100 vs 100.0) and UNKNOWN_STATE cascade suppression.",
            "Configured immutable fields require non-null values; absent and null are equivalent missing values. Rejected transitions may omit them.",
            "Policy authors must enumerate every approval-relevant field in immutable_payload_fields when configured; unlisted fields are not bound. No per-transition binding option. Without a configured list the payload object is hashed as a whole.",
            "Partial histories may contain unconsumed approvals whose revisions cannot yet be checked; event IDs are global.",
            "Use trusted, stable input/output directories; symlink inputs are followed and hashes describe bytes read, not authenticated provenance.",
        ],
    }


def _fsync_dir(directory: Path) -> None:
    if not hasattr(os, "O_DIRECTORY"):
        return
    try:
        dfd = os.open(str(directory), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _set_output_mode(fd: int) -> None:
    if hasattr(os, "fchmod") and os.name != "nt":
        os.fchmod(fd, OUTPUT_FILE_MODE)


def _write_exclusive_direct(out_path: Path, rendered: str) -> None:
    """Direct, non-atomic fallback; a crash can leave a partial file."""
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(out_path), flags, TEMP_FILE_MODE)
    except FileExistsError as exc:
        raise InputValidationError(
            f"Refusing to overwrite existing output file {out_path} (use --force to allow)"
        ) from exc
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(rendered)
        f.flush()
        os.fsync(f.fileno())
        _set_output_mode(f.fileno())
        os.fsync(f.fileno())
    _fsync_dir(out_path.parent)


def _refuse_input_alias(out_path: Path, input_paths: Tuple[Path, ...]) -> None:
    """Reject aliases of input files in a trusted, stable directory."""
    resolved_output = out_path.resolve(strict=False)
    for input_path in input_paths:
        if resolved_output == input_path.resolve(strict=True):
            raise InputValidationError("Output must not alias a policy or events input")
        try:
            if os.path.samefile(out_path, input_path):
                raise InputValidationError("Output must not alias a policy or events input")
        except FileNotFoundError:
            # An absent output is permitted; a vanished input is not.
            input_path.stat()


def _write_output_atomic(out_path: Path, rendered: str, force: bool,
                         input_paths: Tuple[Path, ...]) -> None:
    _refuse_input_alias(out_path, input_paths)
    parent = out_path.parent
    if not parent.is_dir():
        raise InputValidationError(f"Output directory does not exist: {parent}")
    if out_path.exists() and not force:
        raise InputValidationError(
            f"Refusing to overwrite existing output file {out_path} (use --force to allow)"
        )

    # L3: Open temp file exclusively with O_NOFOLLOW and unpredictable suffix to prevent symlink clobber
    tmp_path = parent / f".{out_path.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    tmp_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        tmp_flags |= os.O_NOFOLLOW

    created = False
    try:
        tfd = os.open(str(tmp_path), tmp_flags, TEMP_FILE_MODE)
        created = True
        with os.fdopen(tfd, "w", encoding="utf-8", newline="\n") as f:
            f.write(rendered)
            f.flush()
            os.fsync(f.fileno())
            _set_output_mode(f.fileno())
            os.fsync(f.fileno())

        _refuse_input_alias(out_path, input_paths)
        if force:
            os.replace(tmp_path, out_path)
            _fsync_dir(parent)
        else:
            try:
                os.link(tmp_path, out_path)
            except FileExistsError as exc:
                raise InputValidationError(
                    f"Refusing to overwrite existing output file {out_path} (use --force to allow)"
                ) from exc
            except AttributeError:
                # Some Python builds (e.g. Android/Termux) do not expose os.link.
                pass
            except OSError as exc:
                # Fall back only for unsupported/denied hard links; do not hide I/O failures.
                if exc.errno not in (errno.EPERM, errno.EACCES, errno.ENOSYS, errno.EXDEV,
                                     getattr(errno, "ENOTSUP", -1), getattr(errno, "EOPNOTSUPP", -1)):
                    raise
            else:
                _fsync_dir(parent)
                return
            tmp_path.unlink(missing_ok=True)
            _refuse_input_alias(out_path, input_paths)
            sys.stderr.write("WARNING: Non-atomic output fallback; a crash may leave a partial report.\n")
            _write_exclusive_direct(out_path, rendered)
    finally:
        if created:
            tmp_path.unlink(missing_ok=True)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="statefence",
        description="StateFence v0.1.3-recovery.4 — Offline state-transition, revision-fencing & idempotency validator",
        exit_on_error=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Exit 0: clean; 1: findings; 2: invalid input/I/O. Without hard links, non-atomic output fallback can leave a partial file after a crash.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    chk = sub.add_parser(
        "check",
        help="Validate a JSONL event trace against a JSON state policy",
        exit_on_error=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Without hard links, non-atomic output fallback can leave a partial file after a crash.",
    )
    chk.add_argument("--policy", required=True, type=Path, help="Path to JSON policy file")
    chk.add_argument("--events", required=True, type=Path, help="Path to JSONL event trace file")
    chk.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output file path (refuses overwrite unless --force; non-atomic fallback without hard links)",
    )
    chk.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting an existing report, never a policy or events input",
    )

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # L1: '--help' raises SystemExit(0), which must return exit code 0 cleanly
        return 0 if exc.code == 0 else 2
    except argparse.ArgumentError as exc:
        sys.stderr.write(f"CLI ARGUMENT ERROR: {exc}\n")
        return 2

    if args.command == "check":
        try:
            policy, policy_hash = load_policy(args.policy)
            records, events_hash = load_events(args.events)
            report = evaluate_trace(policy, policy_hash, records, events_hash)
            rendered = json.dumps(report, indent=2, sort_keys=False) + "\n"

            if args.out is not None:
                _write_output_atomic(args.out, rendered, force=args.force, input_paths=(args.policy, args.events))
            else:
                sys.stdout.write(rendered)

            return 0 if report["summary"]["verdict"] == "PASS" else 1
        except InputValidationError as exc:
            sys.stderr.write(f"ERROR: {exc}\n")
            return 2
        except OSError as exc:
            sys.stderr.write(f"I/O ERROR: {exc}\n")
            return 2
        except Exception as exc:
            sys.stderr.write(f"INTERNAL ERROR: {exc}\n")
            return 2

    return 2


if __name__ == "__main__":
    sys.exit(main())
