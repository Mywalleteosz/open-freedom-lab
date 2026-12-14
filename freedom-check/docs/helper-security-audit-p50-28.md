# P50.28 — Helper 1.0.0 Static Security Audit

**Scope:** staged artifact build/helper-release-1.0.0/freedom-check-helper; read-only static inspection and unprivileged fixture tests.

**Environment:** Simple Linux 10.4 / ALT, Python 3.9.20, execution identity UID 500 (webdev). No root execution, pkexec, Polkit, network access, installation, or host configuration changes.

## Executive result

**CONDITIONAL PASS — do not install until finding HLP-001 is corrected and retested.** The staged artifact is byte-for-byte identical to its source and has the expected manifest digest. The implementation uses a fixed operation allowlist and fixed command registry. Static inspection found no network API imports or network connection calls, no shell execution, and no filesystem mutation calls. The only direct file opens in the Helper are read-only; its only direct write is the bounded protocol response to stdout.

## Verified controls

- Exact release artifact SHA-256 equals source and manifest: 30b2502e23178bf148cd274a8d2a911544d1b3d98c14ecf873e12ecade1be821.
- Four operations only: firewall state, SSH inventory, kernel security metadata, and listening socket/process metadata.
- Child commands and arguments are fixed: nft -j list ruleset; fixed systemctl show queries; fixed systemctl list-unit-files inventory; ss -H -lntup. No caller-supplied command, argument, or path is accepted.
- Executable paths are restricted to trusted directories; executable files and parent directories are checked for root ownership and unsafe group/other write permissions. The opened executable descriptor is rechecked before execution.
- Child processes use shell=False, fixed environment, / working directory, closed stdin, separate process group, bounded output, timeout, and resource limits.
- Input and output sizes are bounded; duplicate JSON keys, non-canonical UUIDs, unknown operations, extra fields, malformed input, and oversized requests are rejected.
- Network modules/APIs are absent. No package installation, service control, firewall mutation, file deletion, rename, chmod, chown, mount, or configuration write is present.
- os.write is used only for the response on file descriptor 1. os.open calls use read-only flags.
- Host metadata check: fixed executable directories and command files inspected are root-owned and not group/other writable. /etc/ssh is absent on this host, so SSH configuration metadata is not available here.

## Findings

### HLP-001 — Helper self-integrity check does not require root ownership

**Severity:** High before privileged deployment.

verify_self_integrity() checks that the Helper file is regular and not group/other writable, but it does not require st_uid == 0 and does not explicitly require an executable mode. An owner other than root could therefore modify a file that is not group/other writable while the self-check still accepts it. The planned installer and transport independently require root ownership, which reduces exposure in the intended path, but the Helper's own trust-boundary check should enforce the same invariant.

**Required correction:** require the final Helper file to be owned by UID 0, regular, executable, and not group/other writable. Keep parent directory checks. Add unit tests proving a non-root-owned file and a non-executable file are rejected. Rebuild the artifact, regenerate its manifest, and rerun the unprivileged release checks.

### HLP-002 — No explicit JSON nesting-depth limit

**Severity:** Low.

The request is capped at 16 KiB and Python's JSON parser rejects excessive recursion, so this does not provide an unbounded memory or execution path. However, the documented protocol design specifies a maximum JSON depth of 8 while the standalone Helper parser does not explicitly enforce it. Add a bounded depth check before accepting requests to make implementation and protocol contract consistent.

### HLP-003 — Kernel sysctl parent paths are not individually checked

**Severity:** Low / defense in depth.

Sysctl files are opened read-only with O_NOFOLLOW on the final component. Parent components are not walked with lstat as they are for the Helper and command executables. The current /proc/sys parents inspected are root-owned directories and the files are under procfs, but explicit parent validation would make the fixed-path trust model consistent.

## Not findings / explicit limitations

- The privileged runtime was not exercised. No conclusion is made about real root execution, Polkit behavior, or actual command availability under the Helper's root environment.
- The release digest is not a publisher signature. Independent release provenance still must be authenticated outside this validator.
- RLIMIT_NPROC is not a reliable process-count boundary for UID 0; it remains defense in depth only.
- The Helper is not a full sandbox and does not protect against a compromised kernel or malicious root-owned system utilities.
- Missing /etc/ssh is a host configuration fact, not a Helper failure.

## Test evidence

- P50.27 release artifact tests: 5/5 PASS.
- Full project suite at start of P50.28: 398/398 PASS.
- Artifact source/digest identity: PASS.
- No installation, privileged execution, network operation, or system mutation performed.

## Recommendation

Do not install Helper 1.0.0 yet. Complete HLP-001 and align the request-depth handling with the protocol contract, then rebuild and rerun the release artifact suite. HLP-003 can be addressed as additional hardening before installation.


## P50.29 remediation closure

The three findings from this audit were addressed in the separate Helper 1.0.1 release:

- **HLP-001 — CLOSED:** self-integrity now requires a root-owned regular file, an executable bit, and no group/other write permissions.
- **HLP-002 — CLOSED:** request JSON nesting is explicitly limited to 8 levels before JSON decoding. Regression coverage includes escaped quotes and bracket characters inside strings.
- **HLP-003 — CLOSED:** sysctl reads are restricted to the fixed allowlist; each parent path component must be a root-owned directory without group/other write permissions. The final file is still opened read-only with O_NOFOLLOW.

P50.29 verification: 10 focused hardening tests passed; the complete suite passed **408/408**; Python compile check passed; all seven fixed sysctl parent paths passed the live metadata check. The 1.0.1 staged artifact matches the source byte-for-byte and its manifest SHA-256.

**Final disposition:** remediation verified in the unprivileged test environment. This does not authorize installation. Release provenance still requires an independently authenticated digest/signature, and target ALT Polkit authorization semantics remain unverified.
