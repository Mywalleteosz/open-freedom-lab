# Testing Strategy and Current Results

## Executed test suite

The current test suite is run with pytest:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider
```

On 2026-12-14, the full existing working-tree suite completed with **438 passed** on Python 3.9.20. The test run used an isolated temporary virtual environment; pytest was not installed into the system Python or project runtime.

A second run against the clean publication-source copy completed with **433 passed, 5 skipped**. The five skips are the P50.26 staged Helper release-artifact checks; that optional staged binary is intentionally excluded from the source copy along with historical build/dist outputs. The Helper source and its tests remain in the sdist.

This result applies to the source tree at the time of verification. See [release-candidate-current.md](release-candidate-current.md) for the verification scope.

## Continuous integration

The repository workflow is defined in `.github/workflows/tests.yml`. It runs the same pytest suite on Python 3.9 and 3.14, with read-only repository permissions and a 15-minute job timeout.

The workflow is active on the repository's default branch. It runs on pushes to `main`, `chore/**`, and `ci/**`, pull requests targeting `main`, and manual dispatch. Pull requests targeting `main` receive the Python 3.9 and 3.14 matrix checks; the workflow uses read-only repository permissions and a 15-minute job timeout.

## Coverage

- Unit tests for contracts, the 37-rule catalog, evidence semantics, rule predicates, and aggregation.
- Collector tests using controlled fixtures and mocked command results, including the Privacy collectors.
- Orchestration tests for all 37 rule IDs, source-to-rule mapping, PASS/FAIL/UNKNOWN propagation, missing and partial evidence, collector failure isolation, malformed mappings, oversized/non-serializable evidence, and opt-in persistence.
- SQLite tests for schema, transactions, permissions, and symlink rejection.
- CLI tests for command behavior, exit codes, read-only database access, and path validation.
- Secure Runner contract tests for command allowlisting, executable path validation, and execution limits.
- Helper protocol, transport, production-launcher, installation-validator, and staged-artifact tests using unprivileged fixtures.

## Catalog integration scenarios

The synthetic catalog collector emits one Evidence record for each unique required source in the default 37-rule catalog. Integration tests pass these records through the real orchestrator and RuleEngine and verify:

- All 37 findings are produced and mapped to their expected rule IDs.
- A valid OS metadata record can yield PASS.
- A synthetic multiple-UID-0 record yields FAIL and makes the aggregate audit FAIL.
- Rules without sufficient synthetic fields remain UNKNOWN.
- Missing and PARTIAL Privacy sources remain UNKNOWN rather than PASS.
- No evidence at all produces an ERROR audit with no fabricated findings.
- Non-serializable evidence is rejected and replaced with empty error evidence before evaluation.
- Persistence remains disabled unless explicitly requested.

Test inputs are synthetic unless a test explicitly creates a temporary local fixture. The suite does not perform a full live desktop audit and does not establish host security.

## Known gaps

The suite is not a full adversarial security assessment. It does not cover every Linux distribution, every process lifecycle race, every collector failure mode, or exhaustive boundary conditions for every evaluator. Passing tests do not prove the absence of vulnerabilities or compromise.
