# Audit Orchestrator

P7 adds `freedom_check.orchestrator.AuditOrchestrator`.

## Execution flow

1. Validate the supported profile (`desktop`) and depth (`balanced`).
2. Create a unique audit ID and constrained `CollectorContext`.
3. Run each configured collector independently.
4. Convert collector exceptions into ERROR evidence for that collector's fixed source IDs; other collectors continue.
5. Reject mismatched, unapproved, duplicate, non-serializable, and oversized evidence.
6. Pass the combined evidence to the Rule Engine.
7. Build an `AuditResult` and return it with evidence and per-collector results.
8. Persist only when the caller explicitly supplies `save=True` and a storage instance was injected.

## API

```python
from freedom_check.orchestrator import AuditOrchestrator

orchestrator = AuditOrchestrator()
result = orchestrator.run()  # in-memory only; does not write SQLite
print(result.audit.status.value)
print(len(result.evidence))
```

Explicit persistence requires a caller-provided `SQLiteStorage` and `save=True`. The orchestrator does not create a storage directory or database by default.

## Limits and behavior

- Supported profile: `desktop`; supported depth: `balanced`.
- Maximum configured audit duration: 120 seconds. The deadline is checked between collectors and before evaluation; it does not forcibly interrupt a collector that is already running.
- Maximum 500 Evidence items; maximum 64 KiB serialized data per Evidence.
- One audit per orchestrator instance at a time; concurrent calls fail fast.
- No automatic sudo, host changes, outbound network, or auto-remediation.
- All 37 catalog rules have fixed evaluator functions. Evaluators remain conservative: missing, partial, unavailable, malformed, or insufficient evidence produces UNKNOWN. FW-002 remains UNKNOWN until a trusted security-advisory classification source is available; ordinary package upgrades are not treated as security updates.
- Collector errors and rule-engine errors are reported with sanitized warnings; internal exception text is suppressed.

## Testing boundary

Tests use synthetic collectors, temporary SQLite directories, and mock data. No default collector was run against the user's live desktop during P7.
