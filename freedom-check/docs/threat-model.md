# Threat Model

## Assets

- System configuration and metadata observed during an audit.
- Local audit history and exported reports.
- Integrity of the host system and Freedom Check itself.

## Trust boundaries

- CLI input to internal orchestration.
- Collector to Secure Runner.
- Evidence to Rule Engine.
- Application to local storage.
- Application to operating-system command sources.

## Primary threats

- Command injection and PATH hijacking.
- Symlink and path traversal attacks.
- TOCTOU races around executable validation.
- Unbounded process output, execution time, or child processes.
- Secret leakage through evidence, reports, or diagnostics.
- Corrupt or maliciously modified local audit data.

## Mitigations

Use fixed executable paths and argument lists, no shell execution, strict limits, symlink rejection, minimal environment, bounded reads, data minimization, schema validation, and security regression tests.

The MVP cannot guarantee protection against a compromised kernel, root-level attacker, or all TOCTOU conditions.
