# Current Release Candidate Review — 0.1.0rc1

## Candidate identity

- Project: Freedom Check (within the Open Freedom Lab umbrella repository)
- Version: 0.1.0rc1
- Review point: 2026-12-14 clean-source verification
- License: Apache License 2.0 (`Apache-2.0`)
- Target: Linux desktop; validation host is Simply Linux 10.4 / ALT Linux p10, x86_64
- Python: 3.9.20
- Runtime dependencies: Python standard library only
- Build backend: `setuptools.build_meta`
- Status: validated development candidate; not a stable release. The source repository is public; no package or GitHub Release has been published.

## Source and test validation

- 37 catalog rules: Security 13, Network 12, Privacy 12.
- All 37 rule IDs have registered evaluator functions; no missing or orphan evaluator registrations.
- Clean temporary source copy contains zero `*.pre-*` backup files and excludes previous `build/` and `dist/` artifacts.
- Full existing working-tree test suite: **438 passed**.
- Clean publication-source test run: **433 passed, 5 skipped**. The five skips are P50.26 staged Helper release-artifact checks; the optional staged binary is intentionally excluded with historical build/dist outputs. Helper source and tests are included in the sdist.
- Python 3.9.20 compilation check: passed.
- Fresh wheel and sdist builds from the clean source copy: passed.
- The sdist contains project documentation, helper source, and tests as declared in `MANIFEST.in`.
- Fresh temporary virtual environment installation from the newly built wheel: passed.
- Installed CLI smoke checks: `freedom-check version`, `freedom-check system`, and `freedom-check rules list` passed; 37 rules were listed.
- Installed package dependency check: `pip check` reported no broken requirements.

## Package contents

Artifacts were built in `/tmp/freedom-check-prepub-dist/`. They are temporary verification outputs and are not copied into the repository. SHA-256 values were captured during the local build verification and can be regenerated with `sha256sum` against the resulting artifacts.

The wheel contains the installable Python CLI package and license metadata. The source distribution additionally includes documentation, tests, and the Helper source tree. The Helper is not installed as a privileged system service by the wheel.

## Security boundaries and limitations

The application is designed for local, read-only inspection, fixed command IDs and arguments, bounded subprocess execution/output, no automatic sudo, no automatic remediation, sanitized evidence, conservative UNKNOWN handling, optional local persistence, and no application-initiated network access in the normal audit path.

FW-013 now checks fixed SMB-related systemd service/socket inventories, an allowlist of daemon process names, and TCP 139/445 plus UDP 137/138 listener metadata. Any detected SMB signal remains UNKNOWN for review; PASS is limited to these inventories and does not inspect Samba configuration/shares, unknown daemon names, non-standard ports, or remote exposure. FW-002 remains UNKNOWN in live audits because a verified package-security-advisory evidence source is not yet integrated. Other rules also have the documented inventory and heuristic limitations in [rule evaluator coverage](rule-evaluators.md) and [known limitations](limitations.md).

No live desktop audit was run as part of this packaging verification. Tests use fixtures/mocks and do not establish host security. This is not a penetration test or independent security certification.

## Historical artifacts

Existing P9/P29 archives under the project-local `dist/` directory are historical snapshots. They were left untouched on disk and excluded from the clean source copy and umbrella Git ignore rules. The new verification artifacts above were built separately in `/tmp`.

## Release decision

The current evidence supports a **locally validated development candidate**. Source publication status as of 2026-12-14:
- The umbrella Git repository is initialized on `main`.
- The public GitHub repository is available at `https://github.com/Mywalleteosz/open-freedom-lab`.
- The initial source commit, `6b23e7ad24a54b7ae838d55f496e4750463c9f8b`, is published on `main`.
- The local `main` branch tracks `origin/main`; the baseline working tree was clean after publication.
- Git author identity is configured locally for this repository only.

The documentation and CI update was merged into `main` through pull request #1 on 2026-12-14. The merge commit is `eb3d56f9fb7111dbb7ffdfd8fb38c0e21da89401`. The GitHub Actions workflow is active on the default branch and its post-merge push run completed successfully for Python 3.9 and 3.14. No version tag or GitHub Release has been created. The Python package has not been published to a package index.

The following remain outside this verification:
- deployment or package publication;
- privileged Helper installation or polkit changes;
- a live host audit or stable-release claim.

## FW-002 follow-up — ALT Linux p10

The optional ALTRepo integration is now implemented for ALT Linux 10/p10. Populate the local advisory cache explicitly with freedom-check advisories refresh --branch p10. Until a fresh cache is present, live FW-002 results remain UNKNOWN. Normal audits remain offline; other branches and distributions remain outside the verified advisory mapping.
