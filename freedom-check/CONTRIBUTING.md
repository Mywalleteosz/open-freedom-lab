# Contributing

## Current status

Freedom Check 0.1.0rc1 is a pre-release candidate. Interfaces and security constraints may evolve before a stable release.

## Contribution rules

1. Preserve the read-only operating model.
2. Do not add automatic privilege escalation, remediation, or network activity.
3. Do not add secret collection or raw log/history content collection.
4. Keep Python 3.9 compatibility.
5. Add tests for new rules, collectors, parsing behavior, and security boundaries.
6. Document uncertainty and platform-specific limitations.
7. Never commit local audit data, databases, reports, credentials, or environment files.
8. Keep the runtime dependency set limited to the Python standard library unless a change is explicitly reviewed.

## Changes

Keep changes focused and explain the security impact, test coverage, and any new data sources. Do not claim a rule is implemented until its evaluator and positive/negative/unknown test cases exist.
