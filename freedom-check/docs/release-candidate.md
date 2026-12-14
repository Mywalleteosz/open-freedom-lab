# Historical Release Candidate Review — 0.1.0rc1 (P9)

## Candidate identity

> Historical snapshot note: this document describes the P9 0.1.0rc1 archive. Subsequent P10 evaluator development changed the working source tree; the archive remains an immutable P9 snapshot and is not a package of the current working tree.

- Project: Freedom Check
- Version: 0.1.0rc1 (PEP 440 pre-release identifier)
- License: Apache License 2.0
- Target: Simple Linux 10.4 (ALT p10), x86_64, Python 3.9+
- Artifact type: manually assembled source snapshot archive
- Candidate status: prepared for review; not a stable release and not installation-validated

## Validation performed

- Full unittest suite: 100 tests passed.
- CLI smoke checks: version, system metadata, one rule detail, and 36-rule listing.
- Python version on target desktop: 3.9.20.
- Python standard-library runtime dependency declaration: empty.
- Static source scan: no matches for `shell=True`, `os.system`, common subprocess convenience wrappers, `requests`, `urllib.request`, or direct socket calls. The Secure Runner intentionally uses `subprocess.Popen` with a fixed command registry and no shell.
- Secret/artifact inventory scan: no `.env`, PEM/key, SQLite, or DB files found in the project tree at review time.
- Data directory: mode 0700; only `.gitkeep` present.
- No `__pycache__` directories generated during validation.
- CLI database reader: read-only SQLite mode; symlink components rejected; URI-special path test passed.
- CLI persistence error path: handled with a storage exit code and without a traceback.
- Apache 2.0 license and NOTICE files are present.

## Security review summary

The current design has useful defense-in-depth boundaries: static command IDs, fixed executable paths and arguments, no shell, bounded subprocess output/time, minimal environment, closed stdin, no automatic sudo, fixed local file sources, symlink checks, sanitized Evidence, private SQLite permissions, and opt-in persistence.

This is a source-level and test-level review, not a penetration test or independent security certification. TOCTOU exposure remains around some filesystem path checks. The Secure Runner depends on Linux `/proc/self/fd`; process-group termination is best-effort. SQLite data is not encrypted.

## Release blockers / limitations

1. **Historical P9 blocker:** rule-specific evaluators had not yet been implemented in the RC1 snapshot. This was addressed in later P10–P16 development; the current working tree has evaluator functions for all 36 rules.
2. **Current known gap:** package-update evidence for FW-002 remains unavailable. Other collectors and evaluator limitations are documented in `collectors.md` and `rule-evaluators.md`.
3. Setuptools was absent from the target Python environment at the time of the P9 review. The declared PEP 517 backend (`setuptools.build_meta`) could not be exercised. Packaging validation remains outstanding; no wheel, standard sdist, pip install, or console-script installation has been verified.
4. The project directory is not a Git repository. No Git tag or commit identity exists for this snapshot.
5. No live desktop audit was run as part of release preparation.

## Artifact integrity

The source archive and SHA-256 manifest are generated in `dist/`. Verify with:

```bash
cd dist
sha256sum -c freedom-check-0.1.0rc1-source.tar.gz.sha256
```

## Release decision

**Historical P9 decision: RC1 source snapshot only.** This document does not certify the current working tree as a release. Before a new candidate, synchronize documentation, confirm project copyright attribution, validate packaging with the declared build backend, and complete a separately authorized release review. A live desktop audit is a separate optional activity and is not a prerequisite for claiming that unit tests passed.
