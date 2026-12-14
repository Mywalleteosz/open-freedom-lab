# Freedom Check

Freedom Check is a local-first, read-only CLI audit tool for Linux desktops. Its implemented catalog covers **Security**, **Network**, and **Privacy** checks across **37 rules**.

## Project status

**Current development candidate: 0.1.0rc1.** The current source tree includes a 37-rule catalog, fixed evidence-bound evaluators, Security/Network/Privacy collectors, a CLI, SQLite storage, and package metadata. The P9 and P29 archives in `dist/` are historical snapshots and do not represent the current source tree. Use the repository source and the current validation record rather than treating those old archives as current releases.

**Latest local verification (2026-12-14):** the full working-tree suite passed 438 tests on Python 3.9.20. In a clean publication-source copy, 433 passed and 5 were skipped because the optional P50.26 staged Helper release artifact is intentionally excluded with historical build/dist artifacts. Python compilation, wheel/sdist builds, fresh wheel installation, CLI smoke checks, and `pip check` passed. The installed CLI listed all 37 rules. See [docs/testing.md](docs/testing.md) and [docs/release-candidate-current.md](docs/release-candidate-current.md).

**This is not a complete operational security scanner.** All 37 rules have evaluator functions, but results are bounded by collected evidence and conservative policy. FW-002 supports ALT Linux 10/p10 when the optional public ALTRepo cache has been explicitly refreshed; normal audits remain offline and read-only. Other branches, stale/missing caches, and unsupported package epochs remain UNKNOWN. Removable-media detection is heuristic; telemetry checks fixed configuration-path metadata; log-retention collection reads only the main journald configuration and stores setting names, not values. Network checks are primarily inventory/metadata checks and do not establish that interfaces, routes, listeners, or connections are safe. Some PASS results mean inventory collection only, not a complete security verdict. A passing test suite does not mean the host is secure.

## Design principles

- Read-only inspection; no automatic remediation.
- No automatic privilege escalation and no automatic `sudo`.
- No outbound network access by the application by default.
- Local data storage; audit data is excluded from Git.
- Minimize collected data; do not collect secret values or file contents outside explicitly approved sources.
- Missing or inaccessible evidence is reported as `UNKNOWN`, not silently treated as a pass or failure.

## Target environment

- Simple Linux 10.4 (ALT p10), x86_64
- Python 3.9+
- SQLite from Python standard library
- CLI interface

## CLI usage

From the project directory:

```bash
python3 -m freedom_check.cli version
python3 -m freedom_check.cli system
python3 -m freedom_check.cli rules list
python3 -m freedom_check.cli rules show FW-005
python3 -m freedom_check.cli history
python3 -m freedom_check.cli report --latest
```

The `audit` command explicitly inspects the current host. It is not run automatically. Add `--save` only when you explicitly want the audit persisted in local SQLite. See [docs/cli.md](docs/cli.md). Rule coverage and conservative UNKNOWN behavior are documented in [docs/rule-evaluators.md](docs/rule-evaluators.md).

## Runtime and packaging dependencies

No third-party Python runtime dependencies are declared. Packaging uses the PEP 517 backend `setuptools.build_meta` and requires `setuptools>=77` for SPDX license metadata support. Build tools are not runtime dependencies. See [docs/installation.md](docs/installation.md) and [docs/release-candidate-current.md](docs/release-candidate-current.md).

## Data handling

Runtime audit data is stored outside the package: `$XDG_DATA_HOME/freedom-check/` when `XDG_DATA_HOME` is an absolute path, otherwise `~/.local/share/freedom-check/`. The application directory uses mode `0700`; SQLite files use mode `0600`. Read-only history/report commands do not create a missing database.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Release candidate review

The current verification record and artifact hashes are in [docs/release-candidate-current.md](docs/release-candidate-current.md). [docs/release-candidate.md](docs/release-candidate.md) is retained as a historical P9 review.

## Limitations

Freedom Check is not a penetration-testing framework, malware detector, or proof that a system is uncompromised. See [docs/limitations.md](docs/limitations.md).
