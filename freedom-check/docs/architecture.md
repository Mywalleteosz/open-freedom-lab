# Architecture

Processing pipeline:

CLI → Audit Orchestrator → Collectors → Secure Runner → Evidence → Rule Engine → Findings → Storage / Reports

Collectors gather constrained evidence and do not decide whether a rule passes. The Rule Engine evaluates evidence and produces validated findings. The CLI coordinates user requests and presents results.

## Core contracts

Typed dataclasses define Evidence, Finding, CollectorContext, CollectorResult, Rule, and AuditResult. See contracts.md for validation rules and invariants.

## Execution, evaluation and persistence

- The Secure Runner accepts only registered command IDs; executable paths and fixed arguments are defined in trusted code. See secure-runner.md.
- Four read-only collector groups (`SystemCollector`, `SecurityCollector`, `NetworkCollector`, `PrivacyCollector`) return sanitized Evidence from fixed local sources. Package-update metadata remains unavailable; collectors never decide PASS/FAIL. See collectors.md.
- The Audit Orchestrator runs collectors independently, validates and combines evidence, invokes the Rule Engine, and persists only when explicitly requested. See orchestrator.md.
- The CLI exposes version, system metadata, rule catalog, explicit audit, history, and report commands. History/report access SQLite read-only; audit persistence requires an explicit flag. See cli.md.
- All 37 catalog rules have fixed evidence-bound evaluator functions. Evaluators consume sanitized Evidence only; insufficient, missing, partial, or malformed evidence remains UNKNOWN. See rule-evaluators.md.
- The Rule Engine uses a fixed 37-rule catalog and pure evaluator interfaces: 13 Security, 12 Network, and 12 Privacy rules. Inventory-only PASS results must not be interpreted as a complete security verdict. See rule-engine.md.
- SQLite storage persists completed audits locally using transactions, schema migrations, and strict file permissions. See storage.md.
- Evidence producers must sanitize data before persistence; raw command output is not stored.
- Rule evaluators have no filesystem, subprocess, network, storage or privilege access.

## Boundaries

- Collectors receive a constrained context and allowlisted sources.
- No automatic sudo, network collection, auto-fix, or host configuration changes.
- Local SQLite data is not encrypted; filesystem permissions and data minimization are the MVP safeguards.
