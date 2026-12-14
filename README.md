# Open Freedom Lab

Open Freedom Lab is a collection of local-first tools focused on digital autonomy, security, privacy, and practical knowledge.

The repository is organized as an umbrella project: each tool lives in its own directory and keeps its own source, tests, documentation, and release lifecycle.

## Projects

### Freedom Check — first implemented project

[Freedom Check](freedom-check/README.md) is a Python CLI for read-only security, network, and privacy auditing on Linux desktops.

- Local-first operation; no application-initiated outbound network access by default.
- Read-only inspection; no automatic remediation, privilege escalation, or `sudo`.
- Security, Network, and Privacy rule catalog.
- Conservative evidence handling: missing or insufficient evidence is reported as `UNKNOWN`.
- Optional local SQLite audit history.

**Current candidate:** `0.1.0rc1` — development candidate, not a stable release.

**Latest local verification (2026-12-14):**
- Full working-tree test suite: 438 passed.
- Clean publication-source test run: 433 passed, 5 skipped because the optional P50.26 staged Helper release artifact is intentionally excluded with historical build/dist artifacts.
- Python 3.9.20 compilation check: passed.
- Wheel and source distribution builds: passed.
- Fresh isolated wheel installation and CLI smoke checks: passed.
- Installed package dependency check: passed.
- Rule catalog and evaluator registry: 37 / 37, with no missing or orphan evaluators.

These results describe the tested source and build environment; they are not a security certification or proof that a host is secure. See [the current release-candidate review](freedom-check/docs/release-candidate-current.md) for scope and limitations.

## Planned directions

The broader Open Freedom Lab direction may include Open Knowledge and Open Network. They are not represented here as implemented products; no placeholder code or duplicate project is created for them.

## Repository layout

```text
open-freedom-lab/
├── README.md
├── LICENSE
├── NOTICE
└── freedom-check/
    ├── freedom_check/
    ├── helper/
    ├── tests/
    ├── docs/
    └── pyproject.toml
```

## Development environment

Freedom Check targets Linux desktops, including Simply Linux 10.4 / ALT Linux p10, and Python 3.9 or newer. Runtime dependencies are limited to the Python standard library. Build tooling is separate from runtime dependencies.

See:
- [Freedom Check usage and project status](freedom-check/README.md)
- [Installation and packaging](freedom-check/docs/installation.md)
- [Testing strategy and CI workflow](freedom-check/docs/testing.md)
- [Security policy](freedom-check/SECURITY.md)
- [Contribution guide](freedom-check/CONTRIBUTING.md)
- [Threat model](freedom-check/docs/threat-model.md)
- [Known limitations](freedom-check/docs/limitations.md)

## License

The repository is distributed under the Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
