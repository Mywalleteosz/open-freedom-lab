# CLI

The CLI entry point is declared in `pyproject.toml` as `freedom-check = freedom_check.cli:main`.

During development, use:

```bash
python3 -m freedom_check.cli version
python3 -m freedom_check.cli system
python3 -m freedom_check.cli rules list
python3 -m freedom_check.cli rules show FW-005
```

After an approved package installation, the same commands are available as `freedom-check`.

## Commands

- `version`: print the application version.
- `system`: print basic OS/Python metadata; it does not run collectors.
- `rules list`: list all 37 registered rules.
- `rules show ID`: display metadata for one rule.
- `audit`: explicitly run the configured local collectors and Rule Engine. This inspects the current host; do not run it until the operator explicitly intends to perform an audit.
- `audit --rule FW-005`: evaluate only selected rule IDs.
- `audit --save`: explicitly initialize/use local SQLite and persist the completed audit. Without this flag, no audit record is saved.
- `audit --enable-privileged-helper`: explicitly include the separately installed privileged Helper and grant it the `privileged_helper` capability. This can invoke the fixed `/usr/bin/pkexec` launcher and request Polkit administrator authentication. Do not use it unless you intend to authorize privileged read-only collection.
- `history --limit 20`: list saved audit metadata.
- `report --latest`: display the latest saved audit.
- `report --latest --format json`: emit the report as JSON.
- `report --audit-id ID`: display a specific saved audit.

History and report use SQLite read-only mode and never initialize a missing database. If no database exists, the command reports a storage error without creating one.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | PASS / successful read-only command |
| 1 | Audit FAIL |
| 2 | Invalid CLI arguments or unknown rule |
| 3 | Audit execution error |
| 4 | Audit PARTIAL |
| 5 | Storage or report retrieval error |

## Safety notes

- No CLI command installs packages, creates services, changes system configuration, or invokes sudo.
- Only an explicit `audit --enable-privileged-helper` opt-in can reach the production Helper transport and fixed `/usr/bin/pkexec` launcher. The default audit never constructs the production Helper and never invokes pkexec.
- The privileged Helper must already be installed at `/usr/local/libexec/freedom-check-helper`, with a separately reviewed Polkit policy. The CLI flag does not install either component.
- The `audit` command is an explicit host-inspection operation; merely importing the CLI does not start an audit.
- Persistence requires `--save`.
- History/report queries are SQLite read-only.
- JSON report output is written to stdout; there is no arbitrary output-path option in this stage.
- All 37 rules have evaluator functions. A rule may still return UNKNOWN when its evidence is missing, partial, unavailable, malformed, or insufficient. FW-002 remains UNKNOWN until a trusted security-advisory classification source is available; package-manager identification alone does not establish pending security updates. Several predicates are inventory or metadata checks, not complete security verdicts.

## Privileged Helper availability

The production CLI wiring is present, but the Helper and product-specific Polkit policy are currently absent on the development host. Therefore the opt-in path is not operational on that host and will fail closed during fixed-path preflight. No live Polkit authorization test has been performed. Installation, artifact provenance verification, policy review, and a real privileged invocation remain separate approval gates.
