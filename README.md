# StateFence

**Version: 0.1.3-recovery.4 (R9 compatibility candidate based on independently reviewed R8). Not the original locked R5 artifact.**

Offline, standard-library Python checker for JSONL event histories against JSON transition policies. Detects recorded ordering, revision, approval and idempotency violations. It is an observer, not an enforcement mechanism. A PASS means no implemented finding fired on the supplied history and policy; it does not establish authenticity, completeness, actual concurrency safety, policy adequacy or prevention of external changes. Terminal behavior is defined by permitted transitions, not a separate terminal-state guarantee.

## Run locally

Use Python 3.13 (tested 3.13.5 on Linux). Python 3.9 grammar parsed only. R7 was independently tested on Linux/Python 3.12.3; R8 was independently reviewed on Linux/Python 3.12.3, with 23/23 core tests passed, 5/5 experimental hybrid tests passed, and 12/12 injected mutations detected. A separate documented Python 3.13.5 run produced identical counts but has not been independently reproduced. Published R8 passed Linux GitHub CI on Python 3.12.3 and 3.13.5; Android/Termux Python 3.13.13 reported 19/23 and a missing os.link API. R9 addresses that output compatibility defect; native Termux verification is pending. No third-party dependencies needed.

```
python statefence.py check --policy examples/policy.json --events examples/clean.jsonl
python statefence.py check --policy examples/policy.json --events examples/stale.jsonl
python -m unittest -v test_statefence.py
```

Exit codes: 0 no findings; 1 policy/trace findings; 2 invalid input or I/O/internal failure. Reports to stdout unless `--out` is provided. Output refuses overwrite unless `--force`; policy and events input aliases (including symbolic and hard links) are refused even with force. Use separate, trusted, stable input and output directories. This is not protection against concurrent hostile path replacement. POSIX output mode is 0644 per historical R5 requirement; reports may expose identifiers or details, so prefer stdout or a private directory with synthetic or approved data. The no-hard-link fallback emits a stderr warning, is non-atomic and may leave partial output after a crash.

Owner-approved R8 contract: configured immutable fields must be non-null. A top-level configured field with null is equivalent to missing; approval and non-REJECTED transition events emit MISSING_BOUND_FIELD. REJECTED events retain existing incomplete-input semantics and retry checks. False, zero, empty strings/arrays/objects are not null; this is presence validation, not application-specific value/type validation. Genuinely nullable fields cannot be configured as immutable in this version; if approval-relevant, use an explicit non-null representation or a different policy design. Policy authors must list every approval-relevant field in immutable_payload_fields when configured; unlisted fields are not bound. No configured list means the whole payload object is hashed (no required-field check). Per-transition binding is not supported. Owner-approved deferrals to v0.2: integer/float representation equivalence (100 and 100.0 hash differently) and UNKNOWN_STATE cascading findings (invalid events do not advance trusted state). Partial histories may have unconsumed approvals of unknown revision. Event IDs use a global namespace. Inputs follow symlinks; reported hashes describe bytes read, not authenticated provenance. Distributed under the MIT License; see LICENSE. No commercial assurance. Runtime verification is limited to the environments described above.
