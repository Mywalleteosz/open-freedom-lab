# Security Policy

## Supported versions

Freedom Check is currently published as the pre-release version `0.1.0rc1`. Security fixes are developed against the current `main` branch. This project does not yet make a stable-release support commitment.

## Reporting a vulnerability

Please do not disclose vulnerabilities, exploit details, credentials, private keys, seed phrases, personal data, or sensitive system output in public issues, pull requests, or discussions.

If GitHub's **Report a vulnerability** option is available on this repository's Security tab, use it to submit a private vulnerability report. Include only the information needed to reproduce and assess the issue, and redact secrets and personal data.

If that private reporting option is not available, do not post technical details publicly. Open a minimal public issue titled **Private security contact request** stating only that you need a private channel to report a security concern. Do not include the vulnerability description, affected systems, proof of concept, or attachments. The maintainers can then provide a private contact route.

Please allow maintainers reasonable time to investigate and coordinate a fix before any public disclosure. There is currently no published response-time or coordinated-disclosure SLA.

## Scope and security expectations

This policy covers security issues in this repository, including Freedom Check and its documentation, tests, and release artifacts.

Freedom Check is intended to perform local, read-only inspection. Reports involving privilege boundaries, unintended system changes, command execution, unsafe file access, secret exposure, or unexpected network activity are especially relevant.

- Treat inaccessible, incomplete, or unverified evidence as unknown.
- Do not include live secrets or sensitive host data in reports.
- Do not test against systems you do not own or have explicit permission to assess.
- Do not assume that a passing test suite establishes the security of a live host.
