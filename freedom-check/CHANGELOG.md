# Changelog

## Verification update — 2026-12-14

- Current source catalog verified at 37 rules: 13 Security, 12 Network, and 12 Privacy; all 37 have registered evaluator functions with no missing or orphan registrations.
- Full existing working-tree pytest suite: 438 passed on Python 3.9.20 using an isolated temporary virtual environment.
- Clean publication-source copy: 433 passed, 5 skipped; the skips are P50.26 staged Helper release-artifact checks because the optional staged binary is excluded with historical build/dist outputs.
- Python compilation passed. Wheel and source distribution builds passed; the wheel installed into a fresh temporary virtual environment, CLI version/system/help/rule-list smoke checks passed, and `pip check` reported no broken requirements.
- Added an explicit source-distribution manifest so project documentation, tests, and the standalone Helper source are included in the sdist.
- Updated umbrella and product documentation, current rule counts, packaging notes, and root-level publication exclusions.
- These checks do not constitute a live host audit, security certification, stable release, Git commit, or GitHub publication.

## 0.1.0rc1

- Prepared a local source snapshot release candidate; no wheel, pip install, Git tag, or publication was performed.
- Hardened CLI report database path validation against symlink components and URI-special path characters.
- Corrected CLI handling and exit codes for storage security errors.
- Updated installation, testing, contribution, and release-candidate documentation to reflect verified capabilities and limitations.
- Final RC test run: 100 unittest cases passed on Python 3.9.20; no live host audit was run.

## Unreleased

- FW-002: added an explicit HTTPS-verified ALTRepo p10 advisory-cache refresh and offline RPM EVR comparison. The audit path remains offline; stale/missing cache data and unsupported epochs fail closed.

- P50.22: corrected the Helper transport documentation to reflect that the bounded production launcher exists but remains explicitly injected and not wired into the CLI. Added regression tests confirming the ordinary CLI rejects privileged opt-in flags and does not invoke the production launcher. No Helper installation, Polkit configuration, pkexec, sudo, or system changes.

- P50.16: hardened final launcher cleanup so selector/stream close failures cannot mask the primary outcome; a `poll()` exception now triggers best-effort process-group cleanup. Added regression tests and documented residual OS-level cleanup limits. Fixture tests only; no pkexec, Polkit, sudo, installation, or system changes.

- P50.14: implemented an explicitly injected bounded Helper launcher with fixed argv, minimal environment, concurrent nonblocking pipe handling, stdout/stderr limits, monotonic timeout, process-group TERM/KILL cleanup, stable overflow/I/O errors, and no speculative Polkit denial classification. Added unprivileged subprocess fixture tests. Launcher is not auto-wired; no pkexec, Polkit, sudo, install, or privileged operation was used.

- P50.13: documented the Production Launcher design, bounded concurrent pipe I/O, process-group timeout cleanup, conservative Polkit denial classification, and fixture acceptance matrix. Design only; no launcher implementation, process execution, installation, or system changes.

- P50.12 security review tightened Helper transport preflight: parent directories now require owner search permission, metadata-reader exceptions are normalized, and launcher results reject stderr beyond 64 KiB. Documented residual TOCTOU/injected-launcher trust boundaries and production acceptance criteria. Fixture tests only; no privileged execution or system changes.

- P50.11 added a fail-closed Helper transport boundary with fixed pkexec/Helper paths, root-owned non-writable path-chain metadata checks, bounded request/response sizes, bounded timeout configuration, request-bound response validation, and stable authorization/timeout/launch error codes. Launcher remains injected; no subprocess, pkexec, Polkit, installation, or live privileged operation was added. Fixture tests only.

- P50.10 added a pure protocol-to-application adapter and an opt-in `HelperAdapterCollector` that returns existing `Evidence`/`CollectorResult` contracts. It requires explicit capability and source allowlists, binds request/audit IDs, validates complete operation source sets, and injects transport rather than launching a privileged process. Fixture tests only; no pkexec, Polkit, IPC, or system changes.

- P50.9 propagates incomplete SSH unit inventories and missing socket-process metadata as `partial` Evidence; protocol validation rejects `available`/`ok` claims that contradict those completeness markers. Added regression tests and documented the Linux UID 0 limitation of `RLIMIT_NPROC`.

- P50.5 added an isolated, standalone Helper prototype for protocol v1.1 with four fixed operations, bounded subprocess execution, strict request parsing, root-owned self-integrity checks, sanitized Evidence, and fixture-injected tests. It does not import the application package.
- P50.5 tests validate all four operation responses through the application protocol validator. No privileged commands, root execution, pkexec/Polkit activation, installation, or live system reads were performed.

- Added fixed, pure evaluators for all 36 catalog IDs; 22 have conservative evidence-bound predicates and 14 remain explicitly UNKNOWN-only pending evidence/policy implementation.
- Added tests for positive, negative, incomplete, malformed, and ambiguous evidence cases across implemented Security, Network, and Privacy predicates.
- Hardened evaluator path-label checks and treated group-readable shadow metadata as UNKNOWN when group ownership is unavailable.
- Documented rule coverage, policy boundaries, and remaining UNKNOWN-only checks.
- Final P10 test run: 128/128 unittest cases passed on Python 3.9.20. No live desktop audit was run.
- P11 added fixed systemd service inventories, nftables metadata-only collection, bounded SUID/SGID inventory, and allowlisted kernel protection sysctls. New collection paths are covered by mocked/fixture tests; no live system audit was run.
- Final P11 validation: 137/137 unittest cases passed on Python 3.9.20; AST parsing passed for 18 Python files; all four new executable paths passed Secure Runner path validation. No live audit, package installation, or project database creation was performed.
- P12 added conservative evaluators for FW-002, FW-003, FW-004, FW-005, FW-010, and FW-012, including PASS/FAIL/UNKNOWN fixture coverage and explicit source limitations. Package update evidence remains unavailable, so FW-002 stays UNKNOWN in live runs.
- Corrected the fixed SUID/SGID find output delimiter to emit newline-separated records for the bounded parser.
- Final P12 validation: 155/155 unittest cases passed on Python 3.9.20; AST parsing passed for 18 Python files; all four new command executables passed Secure Runner validation. The project data directory remained empty except for .gitkeep; no live audit was run.
- P13 added fixed network command definitions and bounded parsers for interfaces, routes, UDP listeners, established-connection metadata, listener process names, IPv6 configuration, proxy-variable names, VPN-interface heuristics, and local service ports. IP addresses, MAC addresses, connection endpoints, proxy values, and process IDs are discarded where not required.
- P13 hardening: IPv4/IPv6 interface addresses are reduced to interface, family, and prefix-length metadata; literal addresses are not retained. IP JSON inventories over 512 records are rejected instead of silently truncated. NW-002 now evaluates the sanitized interface inventory only.
- Final P13 validation: 173/173 unittest cases passed on Python 3.9.20; AST parsing passed for 18 Python files; `/sbin/ip` and `/usr/sbin/ss` passed Secure Runner executable-path validation. No host network command, full audit, package installation, or database creation was performed.
- Test correction note: the final P13 suite uses mocked runner results and parser fixtures; it does not invoke host network commands.
- P14 added evidence-bound evaluators for NW-001, NW-003, and NW-006…NW-012. Predicates validate sanitized inventory shape and consistency; they deliberately avoid treating listeners or connections as vulnerabilities.
- P14 documents proxy and VPN limitations and empty-inventory semantics. Literal interface IP addresses and connection endpoints remain excluded; route gateway/preferred-source values are discarded, while route destination metadata is retained.
- Final P14 validation: 193/193 unittest cases passed on Python 3.9.20. No live network command, full host audit, package installation, or database creation was performed.
- P15 added strict, evidence-bound Privacy evaluators for PR-006, PR-007, PR-010, PR-011, and PR-012, with explicit metadata-only contracts and malformed/incomplete evidence tests.
- P15 does not implement the five underlying collectors. Those sources remain unsupported and the rules remain UNKNOWN in live audits until collection is separately designed and implemented.
- No log contents, telemetry configuration contents, remote host/share identifiers, removable device identifiers, or retention setting values were read or added to the evidence model.
- P16 implemented the five previously missing Privacy collectors using fixed paths and a fixed `findmnt` command: journald/rsyslog metadata, allowlisted telemetry-path metadata, sanitized removable/remote mount inventories, and journald retention setting names.
- Mountpoint strings are discarded before Evidence creation. Removable-media detection is explicitly heuristic; remote filesystem types are allowlisted. Log retention inspects only `/etc/systemd/journald.conf`; drop-in files are not included.
- Tests use mocked filesystem metadata, fixture mount output, and mocked command results. No live host audit or mount inventory command was run.


- Added Python CLI commands for version, system metadata, rule listing/details, explicit audit, history, and report display.
- Added read-only SQLite history/report queries; missing databases are not created by these commands.
- Added explicit `--save` opt-in for CLI audit persistence and documented exit codes.
- Registered the `freedom-check` console-script entry point without installing the package.
- Added CLI tests using temporary databases and stubbed audits; no live host audit was run.

- Added AuditOrchestrator to coordinate collectors, aggregate sanitized Evidence, and evaluate the 36-rule catalog.
- Added per-collector failure isolation, evidence source/size/serialization validation, single-run locking, and a bounded audit deadline check.
- Made SQLite persistence explicitly opt-in through save=True and an injected storage instance.
- Added synthetic orchestration tests, including persistence and failure-isolation cases.
- Documented orchestration flow, API, limits, and current rule-evaluator limitations.

- Added System, Security, Network, and Privacy collector groups with fixed source allowlists.
- Added bounded no-follow file readers, metadata-only privacy collection, and environment-name-only collection.
- Added Secure Runner integration for the existing fixed command IDs; unsupported sources remain unavailable.
- Added collector boundary tests and documentation; no live host audit was run.

- Added the 36-rule Security, Network and Privacy catalog and deterministic Rule Engine interfaces.
- Added safe UNKNOWN handling for missing, partial, unavailable and unimplemented evidence predicates.
- Added audit aggregation and catalog/evaluation tests.
- Added local SQLite storage with schema versioning, transactional audit persistence, and history/detail reads.
- Added private data-directory/database permission checks, symlink rejection, foreign keys, CHECK constraints, and bounded JSON serialization.
- Added storage round-trip, integrity, and path-security tests.
- Documented schema, recovery behavior, and residual filesystem risks.
- Added a constrained Linux Secure Runner with a static command registry.
- Added no-follow executable opening, ownership and permission validation, minimal environment, process-group termination, and bounded streaming output.
- Added runner boundary tests without executing child processes.
- Documented Linux assumptions, result handling, and residual risks.

## 0.1.0

- Initial P1 project skeleton.
- Added project metadata, documentation, Apache-2.0 license, and local-data Git exclusions.

## P17 — Integration validation

- Added a synthetic catalog collector covering every unique required source in the 36-rule catalog.
- Added end-to-end tests through AuditOrchestrator, Evidence validation, RuleEngine evaluation, Finding generation, and AuditResult aggregation.
- Verified PASS, FAIL, and UNKNOWN propagation, including aggregate FAIL precedence.
- Verified missing and PARTIAL sources remain UNKNOWN; zero evidence produces ERROR without fabricated findings.
- Verified non-serializable evidence is rejected and replaced before rule evaluation.
- Updated testing documentation to distinguish synthetic integration coverage from a live host audit.
- No host collectors or system commands were run; no SQLite database was created; persistence remained disabled.
- Final P17 validation: 225/225 unittest cases passed on Python 3.9.20; AST parsing passed for 18 Python files; 36 rules and 36 evaluators registered with zero generic placeholders. The project data directory remained mode 700 with only `.gitkeep`; no SQLite database or Python cache was created.

## P19 — Documentation alignment

- Updated usage, architecture, CLI, orchestrator, Rule Engine, and evaluator documentation to reflect the implemented CLI, all 36 evaluator functions, and P16 Privacy collectors.
- Clarified that FW-002 package-update evidence remains unavailable and that inventory-only PASS results are not complete security verdicts.
- Marked the RC1 review as a historical P9 snapshot and separated its historical blockers from current working-tree limitations.
- Updated README scope wording to describe the implemented 36-rule catalog.
- Confirmed no stale implementation claims remain in README or docs; full test suite passed 225/225 and AST parsing passed for 18 Python files.
- Apache License 2.0 text was not altered: the bracketed copyright line is part of the official license appendix example. Project-specific copyright attribution remains pending owner confirmation.
- No package build/install, system audit, SQLite creation, Git operation, release archive generation, or publication was performed.

## P20 — Packaging readiness review (read-only)

- Reviewed `pyproject.toml`, package layout, version consistency, and the declared `freedom-check = freedom_check.cli:main` entry point.
- Verified the source CLI version command and help path; the entry-point target `main` exists.
- Verified the historical P9 source archive SHA-256 manifest.
- Confirmed Python 3.9.20 is present, but `pip`, `setuptools`, `wheel`, and `build` are absent. PEP 517 metadata parsing, wheel/sdist generation, installation, and generated console-script execution therefore remain unverified.
- Updated README and installation documentation to state the actual packaging-tool limitation.
- No packages installed, no build attempted, no archive generated, no live host audit, no Git operation, and no publication.


## P25 — Packaging metadata and build verification

- Updated the PEP 621 license declaration to the SPDX string `Apache-2.0` and raised the isolated build requirement to `setuptools>=77`, which supports this metadata form.
- Updated installation documentation to distinguish successful artifact builds from the still-unverified package installation and console-script launcher.
- Built source distribution and wheel from a temporary copy using Python 3.9.20; inspected wheel metadata, package files, entry-point metadata, and bundled license files.
- The build emitted no deprecated-license-format warning after the metadata update.
- Full unittest suite: 225/225 passed. Catalog remains 36 rules.
- No package was installed, no system Python or system packages were changed, no live host audit was run, and no Git operation or publication was performed.

## P28 — User data directory and installed-package storage

- Moved the default SQLite location out of the installed package to the per-user XDG data directory (`$XDG_DATA_HOME/freedom-check`) or `~/.local/share/freedom-check`.
- Create missing storage path components without following symlinks; enforce mode 0700 on the application data directory and 0600 on the database.
- Make read-only history/report operations handle a missing database without creating directories or files.
- Added regression tests for `lib64 -> lib` virtual environments, missing data paths, and symlinked path components.

## P29 — Current release candidate audit

- Reconciled README and release documentation with the P28 working tree and verified packaging state; retained the original P9 archive as an immutable historical snapshot.
- Added a separate current-tree release review so historical P9 findings are not presented as current blockers.
- Rebuilt and inspected the wheel and sdist; installed the wheel offline in a fresh temporary virtual environment and verified the CLI and all 230 tests against the installed package.
- Final source suite: 230/230 passed; all 36 rules and 36 evaluators registered; Python 3.9 AST checks passed for 9 package modules.
- Artifact hashes and exact P29 validation scope are recorded in `docs/release-candidate-current.md`.


## P32 — PR-002 home-directory permission policy

- Changed PR-002 to flag group/other read or write permissions, not execute-only traversal.
- Execute-only traversal now passes with an explicit limitation note about known child paths and child permissions.
- Added boundary tests for private, execute-only, readable, writable, and invalid permission modes.
- Updated evaluator and rule-engine documentation.

## P33 — `ss` output compatibility

- Accept single-protocol UDP listener output with or without the optional Netid column; infer address family without retaining literal addresses.
- Validate both local and peer endpoints for established connections while retaining only protocol and family metadata.
- Keep socket inventory successful when process ownership metadata is unavailable; surface a separate warning so NW-008 remains UNKNOWN.
- Add IPv4/IPv6 regression fixtures and privacy-preserving parser tests.


## P35 — Security evidence source hardening

- Added metadata-only package-manager identification for ALT APT/RPM. Security-advisory counts remain explicitly unsupported; ordinary upgrades are never misclassified as security updates, and no package lists are refreshed or packages changed.
- Classified narrowly recognized command permission failures into sanitized unavailable evidence without retaining stderr; nftables access denial remains UNKNOWN rather than implying that the firewall is disabled.
- Added a fixed `systemctl show` source for `sshd.service` and metadata-only main configuration inspection. FW-009 distinguishes an absent service/config pair (NOT_APPLICABLE) from a loaded service with missing configuration (UNKNOWN).
- Added regression tests for package-manager identification, permission error mapping, SSH service/config states, and fixed command arguments.


## P37 — Established connection parser compatibility

- Accept `ss -H -tun state established` output when the kernel/iproute2 omits the State column, while continuing to accept output that includes State.
- Validate receive/send queue fields and both endpoints before accepting a connection record.
- Retain only protocol and address-family metadata; literal IP addresses and ports are not included in evidence.
- Added IPv4/IPv6 regression tests for both output shapes and malformed queue values.


## P42 — Firewall evidence separation

- Added a separate fixed systemd metadata source for `nftables.service`; service state is not used as a proxy for active kernel firewall rules.
- Marked successfully parsed nftables rulesets explicitly as `present` or `empty`; an empty ruleset remains UNKNOWN rather than being interpreted as a firewall verdict.
- Preserved permission-denied handling as unavailable evidence and added regression coverage for empty/non-empty rulesets, fixed service-state collection, and command registry arguments.
- Updated collector and evaluator documentation; no privileged command, firewall mutation, package operation, or network access was added.


## P43 — SSH service applicability evidence

- Added a fixed, bounded systemd unit-file inventory restricted to `sshd.service`, `ssh.service`, and `dropbear.service`.
- FW-009 now returns NOT_APPLICABLE only when the primary SSH unit and allowlisted alternatives are absent, inventory is complete, and the main config is absent. Alternative units or incomplete inventory remain UNKNOWN.
- Preserved metadata-only handling: no SSH config contents, host keys, process command lines, or effective daemon settings are read.
- Added regression tests for allowlisted inventory, invalid states, alternative SSH unit detection, and unavailable inventory.


### P50.18 — explicit Helper orchestration integration

- Declared the Helper adapter's exact source ID union for orchestrator allowlisting.
- Added `enable_privileged_helper=False` to `AuditOrchestrator.run`; the capability is granted only to the `privileged-helper` collector when the caller explicitly passes `True`.
- Kept default audits unprivileged. The flag grants a collector capability only; it does not launch `pkexec`, request Polkit authentication, or execute the Helper.
- Added adapter/orchestrator integration tests for default denial, explicit opt-in, source allowlisting, and argument validation.


### P50.20 — trusted Helper collector identity boundary

- Privileged Helper capability is now granted only to the exact `HelperAdapterCollector` type with its reserved collector ID.
- Orchestrator construction rejects fake collectors using the reserved ID, subclasses overriding the trusted adapter, and mutated adapter identities.
- Other collectors remain on the standard `read_only` and `local_only` capabilities.
- No Helper installation, Polkit configuration, `pkexec`, sudo, or host privilege changes.

### P50.24 — Secure Helper installation specification (design only)

- Added `docs/helper-installation-plan.md` covering artifact provenance, independently trusted SHA-256 verification, root-owned atomic installation, narrow Polkit authorization, rollback, uninstall, and acceptance criteria.
- Added a non-installed Polkit policy example bound to the fixed Helper path; target ALT Linux policy semantics and duplicate-action behavior remain explicitly unverified.
- Added five unprivileged specification tests for XML validity, fixed path, administrator authentication, independent digest provenance, and opt-in separation.
- No installer, Helper installation, Polkit configuration, privileged command, or system change.

### P50.25 — Unprivileged Helper installation dry-run validator

- Added `freedom_check/helper_installation_validator.py` with a JSON CLI and deterministic `READY` / `BLOCKED` result codes.
- Validates strict manifest fields, artifact name/type/mode, no-follow file opening, byte length, SHA-256 against an independently supplied trusted digest, and the Polkit XML fixture.
- Checks fixed target directory ownership/type/permissions and requires Helper/policy destinations to be absent; performs no writes.
- Added ten fixture tests covering valid preflight, digest/provenance failures, malformed manifest, wrong name, unsafe mode, symlink, malformed XML, and no-mutation behavior.
- Explicit limitation: digest/signature trust is external; this tool does not verify signatures or establish Polkit runtime semantics.
- No Helper installation, Polkit configuration, privileged command, package install, or system change.


### P50.27 — unprivileged release artifact verification

- Added tests that load and exercise the exact staged Helper artifact, not only the source-tree module.
- Verified manifest byte length/SHA-256, byte-for-byte source identity, all four allowlisted operations, and response validation against the application protocol.
- Verified malformed JSON, duplicate keys, unknown operations, extra request fields, and oversized requests are rejected before any collector runner executes.
- Verified direct execution as the ordinary user exits 77 before reading stdin or emitting evidence.
- No root execution, `pkexec`, Polkit, installation, package operation, network access, or system modification.

### P50.28 — static security audit of Helper 1.0.0

- Audited the staged release artifact, fixed command registry, subprocess controls, filesystem access, and network/write primitives.
- Confirmed source/artifact/manifest digest identity and four-operation allowlist; no network APIs, shell execution, or filesystem mutation primitives were found.
- Recorded HLP-001 (self-integrity check must require root ownership and executable mode), HLP-002 (explicit JSON depth limit missing), and HLP-003 (sysctl parent-path validation defense in depth).
- Result: conditional pass; do not install before HLP-001 correction and retesting.
- Audit was read-only; no privileged execution, installation, network access, or system changes.


### P50.29 — Helper 1.0.1 hardening

- Required root ownership, regular-file type, executable mode, and safe permissions in the Helper self-integrity check.
- Added an explicit JSON nesting-depth limit of 8 before parsing.
- Added fixed sysctl path allowlisting and root-owned, non-writable parent-directory checks before read-only access.
- Added regression tests for owner/mode rejection, JSON depth and string handling, and sysctl path/parent validation.
- Built a separate Helper 1.0.1 artifact and manifest; retained the 1.0.0 release unchanged.
- No root execution, installation, Polkit change, package operation, network access, or system modification.

### P50.30 — ALT Linux Polkit compatibility assessment and release authentication procedure

- Recorded the Simple Linux 10.4 host findings for Polkit 0.120-alt3, including the existing generic `org.freedesktop.policykit.exec` action and its `auth_admin` defaults.
- Documented that protected Polkit rule directories could not be inspected as the unprivileged user and that duplicate-action, annotation, cancellation, and denial semantics remain unverified.
- Kept the Helper and policy uninstalled; the example XML remains a review fixture and must not be copied into the system policy directory.
- Added a detached OpenPGP signature workflow requiring an independently controlled signing key, out-of-band fingerprint confirmation, strict manifest verification, and artifact digest/size checks.
- Current Helper 1.0.1 digest remains locally generated and unauthenticated; no key was generated/imported and no signature was created.
- Full project test suite: 408/408 passed.
- No root execution, `sudo`, `pkexec`, package operation, system policy change, network access, commit, or publication.

### P50.31 — Polkit action semantics investigation

- Reviewed the installed Polkit 0.120 `pkexec(1)` manual and live `pkaction` metadata on ALT Linux.
- Confirmed program-specific `pkexec` actions use a unique action ID with `org.freedesktop.policykit.exec.path`; the generic `org.freedesktop.policykit.exec` action is the default fallback.
- Found a critical fixture issue: the literal nonempty annotation value `allow_gui=false` must not be treated as disabling GUI forwarding. The safe headless design is to omit the annotation.
- Documented the required future unique action ID, fixed executable path, administrator-auth defaults, and fail-closed exit-code handling.
- Duplicate-ID collision/precedence and protected local rules remain unverified; no live policy experiment was performed.
- Existing fixture and validator were deliberately left unchanged pending a separately approved remediation stage.
- No root access, `pkexec` execution, policy changes, service restart, package operation, key operation, commit, or publication.


### P50.32 — Polkit action fixture and validator correction

- Replaced the generic org.freedesktop.policykit.exec action with the unique product action org.openfreedomlab.freedom-check.helper.
- Removed the org.freedesktop.policykit.exec.allow_gui annotation entirely; the validator now rejects its presence for every value, including the string false.
- Validator requires exactly one expected action, the fixed Helper path, unique annotation keys, and administrator authentication defaults for any/inactive/active subjects.
- Added regression tests for generic action rejection, GUI annotation rejection, and duplicate annotation rejection.
- Updated installation and Polkit semantics documentation. This remains a non-installed review fixture; no system policy, service, Helper installation, or privileged operation was changed.

### P50.33 — Polkit 0.120 fixture compatibility checks

- Verified the corrected policy fixture is well-formed XML and satisfies the expected action ID, fixed executable path, three administrator-authentication defaults, and absence of GUI-forwarding annotation.
- Focused installation/validator tests: 18/18 passed; full project unittest suite: 411/411 passed.
- Confirmed the custom action is not registered because the review fixture remains uninstalled. The local Polkit 0.120 daemon exposes no documented alternate policy-directory/private-bus option; the PolicyKit DTD is not installed locally.
- Recorded that daemon-level XML loading, duplicate-action precedence, and runtime authorization remain unverified and require a disposable isolated Polkit environment.
- No system policy, service, system bus, Helper artifact, package, Git, or deployment state was changed.

### P50.34 — isolated test environment capability inventory

- Inventoried VirtualBox, KVM, Podman, Docker Desktop, QEMU, D-Bus, bubblewrap, namespaces, and host resources without installing packages or creating VMs/containers.
- Confirmed VirtualBox 7.1.16 and KVM device access; no VirtualBox VMs are registered. A private D-Bus session and bubblewrap user/PID/network namespace smoke test succeeded.
- Podman is installed but rootless runtime execution was not attempted. Docker CLI is currently broken because its `com.docker.cli` target is unavailable; QEMU system binaries are absent.
- Recommended VirtualBox for a separately approved disposable Polkit test VM. No VM/container, package, Docker, Polkit, system-bus, Git, or deployment state was changed.
