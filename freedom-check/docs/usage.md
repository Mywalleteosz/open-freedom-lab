# Usage

The CLI is implemented in `freedom_check.cli` and exposes the following commands:

- `python3 -m freedom_check.cli version`
- `python3 -m freedom_check.cli system`
- `python3 -m freedom_check.cli rules list`
- `python3 -m freedom_check.cli rules show FW-005`
- `python3 -m freedom_check.cli audit --profile desktop --depth balanced`
- `python3 -m freedom_check.cli history`
- `python3 -m freedom_check.cli report --latest`

The `audit` command explicitly inspects the current host. It is not run automatically. Add `--save` only when you explicitly want the result persisted in local SQLite. See `cli.md` for options and exit codes.


## Optional privileged collection

The opt-in form is `python3 -m freedom_check.cli audit --enable-privileged-helper`. It may invoke `/usr/bin/pkexec` and request Polkit administrator authentication. Use it only after the separately reviewed Helper artifact and matching Polkit policy have been installed. The flag does not install them. On the current development host those components are absent, so this path is not yet operational and has not been exercised against live Polkit. Ordinary audits do not instantiate or invoke the Helper.
