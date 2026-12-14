# Security Policy

## Scope

Freedom Check is intended to perform local, read-only inspection. It must not automatically elevate privileges, modify system configuration, or make outbound network requests.

## Reporting a vulnerability

Do not publish exploit details or sensitive system data in a public issue. Until a dedicated private reporting channel is configured, coordinate disclosure with the project maintainers before publishing technical details.

## Security expectations

- Never include passwords, tokens, private keys, seed phrases, or secret environment-variable values in reports.
- Treat inaccessible or incomplete evidence as unknown.
- Do not run untrusted commands or follow symlinks outside explicitly permitted sources.
- Do not use the tool as a substitute for incident response or a professional security assessment.
