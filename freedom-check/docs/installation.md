# Installation and execution

## Candidate status

Freedom Check `0.1.0rc1` is a development candidate, not a stable release. On 2026-12-14, the project wheel and source distribution were built using the PEP 517 build backend. The wheel was installed into a fresh temporary virtual environment on Simply Linux 10.4 / ALT Linux p10 with Python 3.9.20. The installed console script passed version, system, help, and rule-list smoke checks; `pip check` reported no broken requirements.

No system-wide package installation was performed. The temporary build and test environments were outside the project directory.

## Runtime requirements

- Linux; target platform: Simply Linux 10.4 (ALT p10), x86_64.
- Python 3.9 or newer.
- Python standard library only at runtime, including `sqlite3`.
- No automatic privilege escalation, daemon, service, or network listener.

## Run from source

From the `freedom-check` directory:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m freedom_check.cli version
PYTHONDONTWRITEBYTECODE=1 python3 -m freedom_check.cli system
PYTHONDONTWRITEBYTECODE=1 python3 -m freedom_check.cli rules list
```

The `audit` command performs real local collection and must be run only when the operator explicitly intends to inspect that host. Add `--save` only to persist the result.

## Build a wheel and source distribution

Build tooling is not required at runtime. In an isolated build environment, install a compatible `setuptools>=77`, `wheel`, and `build`, then run:

```bash
python -m build
```

The package declares `Apache-2.0` as its SPDX license identifier and uses `setuptools.build_meta`. The source-distribution manifest includes project documentation, tests, and the standalone Helper source. The wheel installs the Python CLI package; the standalone Helper is distributed as source material and is not installed or activated by the wheel.

## Safety boundary

Do not install the Helper, add Polkit policy, run `pkexec`, or perform privileged operations as part of ordinary CLI installation. The Helper installation specification is a separate, unprivileged review workflow. See [helper-installation-plan.md](helper-installation-plan.md) and [limitations.md](limitations.md).
