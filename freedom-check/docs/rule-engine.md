# Rule Engine and Evaluators

## Scope

The Rule Engine is a pure evaluation layer. It consumes validated rule definitions, sanitized Evidence and a small context mapping. It has no filesystem, subprocess, network, storage or privilege APIs.

## Catalog and registration

The fixed catalog contains 37 IDs:

- Security: FW-001 through FW-013 (13 rules).
- Network: NW-001 through NW-012 (12 rules).
- Privacy: PR-001 through PR-012 (12 rules).

Every ID has a fixed evaluator registered in `freedom_check/rule_evaluators.py`. The evaluator map is code-owned; callers cannot supply executable predicates.

## Evaluator coverage

All 37 rules have fixed evaluator functions registered in `freedom_check/rule_evaluators.py`. The complete rule-by-rule predicate scope and operational limitations are maintained in `rule-evaluators.md`.

Predicates range from direct policy checks (for example, selected file permissions and kernel sysctl baselines) to inventory-integrity checks. An inventory-only PASS means that the bounded inventory was collected and validated; it does not establish that every listed interface, listener, service, route, or mount is secure.

FW-002 identifies the package-manager family but returns UNKNOWN until a trusted security-advisory classification source is available; ordinary package upgrades are not treated as security updates. Any rule may return UNKNOWN when its required evidence is missing, partial, unavailable, malformed, truncated, or insufficient. There are no generic UNKNOWN-only placeholder evaluators.

## Conservative policy

- Missing evidence never becomes PASS.
- A recognized command permission failure is represented as unavailable evidence; it is not interpreted as a disabled control.
- A policy ambiguity is UNKNOWN, not a guessed FAIL.
- FW-008 does not treat group-readable shadow files as a definite failure because group ownership is not collected; it returns UNKNOWN in that case.
- FW-009 checks SSH unit-state inventory and main configuration file metadata only. The alternative-unit inventory is limited to `sshd.service`, `ssh.service`, and `dropbear.service`; it does not inspect arbitrary unit names, running process command lines, SSH directives, includes, host keys, or effective settings. Missing primary service alone is insufficient for NOT_APPLICABLE when alternative-unit inventory is unavailable.
- FW-007 checks only the main sudoers file metadata; included sudoers configuration is not inspected.
- PR-002 treats group/other read or write permission (`0o066`) as a finding. Execute-only traversal (`0o011`) passes with an explicit caveat: a user who already knows a child name may traverse to it if that child permits access. The rule does not inspect child permissions or home contents.
- No evaluator reads new sources or performs side effects.

## Evaluation contract

A rule-specific evaluator receives (Rule, evidence sequence, read-only context mapping) and returns an Evaluation containing FindingStatus, summary, confidence and optional reason.

- Missing required evidence -> UNKNOWN.
- Partial, unavailable, timeout, limited or failed collection -> UNKNOWN.
- Malformed or insufficient fields -> UNKNOWN.
- Unsupported platform -> NOT_APPLICABLE.
- Evaluator exception or malformed return -> UNKNOWN; internal exception details are suppressed.
- Only a validated evaluator may return PASS or FAIL.

## Aggregation

- Any FAIL -> audit FAIL.
- Otherwise any UNKNOWN -> audit PARTIAL.
- All PASS and/or NOT_APPLICABLE -> audit PASS.
- Empty findings -> audit ERROR.
- Duplicate rule results are rejected.

Severity is independent of confidence. UNKNOWN is not automatically FAIL.
