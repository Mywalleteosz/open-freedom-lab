# Core Contracts

The contracts are dependency-free Python dataclasses in `freedom_check.contracts`.

## Models

- `Evidence`: sanitized observation from an explicitly allowed source.
- `Finding`: rule evaluation result; references evidence by identifier.
- `CollectorContext`: constrained audit context, allowed sources, limits, and capabilities.
- `CollectorResult`: collector execution status, evidence payload, warnings, and duration. It does not decide PASS or FAIL.
- `Rule`: declarative rule metadata; evaluation logic is separate.
- `AuditResult`: aggregate status and findings for one audit.

## Enumerations

Finding statuses: `pass`, `fail`, `unknown`, `not_applicable`.

Severity: `critical`, `high`, `medium`, `low`, `info`.

Confidence: `high`, `medium`, `low`.

Collector statuses: `ok`, `partial`, `unavailable`, `not_applicable`, `timeout`, `limit_exceeded`, `error`.

Audit statuses: `pass`, `fail`, `partial`, `error`.

## Invariants

- Required identifiers and descriptive fields cannot be empty.
- Timestamps must be ISO-8601 strings.
- Durations and configured limits cannot be negative.
- Finding and audit statuses are separate from collector execution statuses.
- Collector results do not contain a PASS/FAIL decision.
- Findings reference evidence by ID, not by embedding raw command output.
- Evidence data must already be sanitized by its producer. These dataclasses do not detect or redact secrets.

## Boundaries

These models perform structural validation only. They do not execute commands, access the filesystem, evaluate rules, open network connections, or write to storage.
