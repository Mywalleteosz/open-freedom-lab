# P50.33 — Polkit 0.120 fixture compatibility checks

Status: unprivileged, read-only compatibility checks on Simple Linux 10.4 / ALT Linux with Polkit 0.120-alt3. The system policy directories and running daemon were not modified.

## Checks performed

- Parsed `docs/org.openfreedomlab.freedom-check.policy.example.xml` with `xmllint --nonet --noout`: PASS (well-formed XML; no network access).
- Parsed the fixture with Python 3.9 `xml.etree.ElementTree` and checked the expected shape: exactly one `policyconfig/action`, action ID `org.openfreedomlab.freedom-check.helper`, exact `org.freedesktop.policykit.exec.path` value `/usr/local/libexec/freedom-check-helper`, `auth_admin` for any/inactive/active, and no `allow_gui` annotation: PASS.
- Confirmed the installed Polkit package provides `/usr/libexec/polkit-1/polkitd`, `pkaction`, `pkcheck`, and `pkexec`; `polkitd --help` exposes only `--replace` and `--no-debug`, not an alternate policy directory or private-bus option.
- Queried `pkaction` for `org.openfreedomlab.freedom-check.helper`: no such action is registered. This is expected because the fixture is intentionally not installed.
- Ran the focused Helper installation specification/validator unittest modules: 18/18 PASS.
- Ran the complete project unittest suite: 411/411 PASS (Python 3.9.20).

## Validation boundary

`xmllint --nonet --noout` verifies XML well-formedness, not the PolicyKit DTD or daemon acceptance. `xmllint --nonet --valid` could not validate because the PolicyKit DTD is not installed locally and network loading was explicitly disabled. No DTD was downloaded.

The installed `polkitd` has no documented option in its local help for an alternate policy directory or private test bus. Therefore no isolated daemon was started: starting another daemon risks interacting with the live system bus or system policy state. No temporary action was installed in `/usr/share/polkit-1/actions` and no reload/restart was attempted.

Consequently, the fixture's XML syntax and project-level structural contract are verified, but actual PolicyKit 0.120 daemon loading, duplicate-action precedence, and runtime authorization behavior remain unverified. These require a disposable VM/container with its own system bus and Polkit daemon, or an independently sourced compatible DTD plus a supported isolated daemon setup.

## Non-actions

- No system policy or rule was created, copied, or changed.
- No Polkit service or system bus restart/reload.
- No `pkexec`, authentication prompt, root, or sudo operation.
- No Helper installation, artifact change, package operation, network access, Git commit, publication, or deployment.
