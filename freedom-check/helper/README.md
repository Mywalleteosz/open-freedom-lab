# Standalone Privileged Helper (prototype)

This directory contains the isolated Helper prototype for Freedom Check protocol
v1.1. It deliberately does not import the `freedom_check` application package.

## Scope

The Helper accepts exactly four operation IDs:

- `system.firewall_state`
- `system.ssh_inventory`
- `system.kernel_security`
- `system.socket_process_metadata`

Only fixed absolute executables, arguments, and fixed sysctl/config metadata paths
are compiled into the Helper. There is no caller-supplied command, argument, path,
shell, network access, persistent storage, or automatic remediation.

The output is sanitized Evidence. It excludes raw command output, SSH configuration
contents, IP literals, process IDs, command lines, and executable paths. Missing
or inaccessible sources remain unavailable/partial evidence; they are not converted
into PASS or FAIL decisions.

## Execution safety

- The entry point refuses to run unless effective UID is root.
- It additionally verifies that its own file and every parent directory are
  root-owned, owner-searchable, and not group/other-writable. The same parent
  directory checks apply to fixed child executables and sysctl paths. Running
  this project copy as root is
  intentionally rejected.
- Fixed child executables are checked for trusted path, root ownership, safe
  parent directories, regular-file type, executable bit, and opened-FD integrity.
- The executable uses Python isolated mode and, before importing non-built-in modules,
  replaces `sys.path` with fixed system standard-library locations. This also protects
  explicit `python3 helper.py` invocation from script-directory module shadowing.
- Child processes use a minimal environment, closed stdin, no shell, a new process
  group, a 5-second timeout, bounded stdout/stderr, and CPU/address-space/file-size/
  descriptor/process-count/core-dump resource limits. Note: `RLIMIT_NPROC` is not a
  reliable process-count boundary for privileged UID 0 on Linux; it is defense-in-depth,
  not a sandbox guarantee.
- SSH unit-inventory truncation and socket rows without process metadata are marked
  `partial`, not `available`; protocol validation rejects contradictory completeness
  statuses.
- The one-shot request reader has a 10-second input deadline and a strict size cap.
- Request/response sizes are bounded. Duplicate JSON keys and unknown request
  fields/operations are rejected.
- The Helper has no installation or Polkit activation logic.

## Fixture tests

From the project root:

```sh
python3 -m unittest tests.test_helper_runtime -v
```

Tests inject fixture runners and synthetic sysctl values. They do not execute
privileged commands, invoke pkexec/Polkit, or read live system settings.

## Current limitation

This is an uninstalled prototype. The source file and directory in the project
remain owned by the normal user and are not trusted for privileged execution.
A later installation stage must place a reviewed copy at a root-owned path such
as `/usr/local/libexec/freedom-check-helper`, verify ownership/modes, define a
narrow Polkit action, and test the authorization path separately. Do not run this
project copy with sudo or pkexec.

## Application adapter (P50.10)

`freedom_check.helper_adapter` converts a validated protocol response into the
application's existing `Evidence` and `CollectorResult` contracts. The optional
`HelperAdapterCollector` requires both an explicit `privileged_helper` capability
and all operation source IDs in `CollectorContext.allowed_sources`. Its transport
is dependency-injected; there is deliberately no default process launcher, sudo,
pkexec, Polkit, or IPC implementation. Request IDs and audit IDs are bound and
validated, every operation must return its complete expected source set, and
Helper statuses map conservatively to application collector statuses.

## Bounded transport boundary (P50.11)

`freedom_check.helper_transport.HelperTransport` defines the fail-closed
transport contract. It accepts only a bounded v1.1 request, validates the fixed
installed paths `/usr/bin/pkexec` and `/usr/local/libexec/freedom-check-helper`,
and checks each parent with `lstat`-style metadata: root ownership, no symlinks,
no group/other write bits, and a root-owned regular owner-executable file.
It uses a fixed argument vector and enforces a 1–30 second timeout setting and
the protocol's 256 KiB response cap. It validates the response against the exact
request before returning it. Authorization denial, timeout, nonzero exit,
invalid output, and untrusted file metadata become stable error codes; stderr
and launcher exception details are discarded.

**Important:** this stage implements the transport boundary and its injected
launcher contract only. There is no production launcher, subprocess call,
Polkit action, or actual `pkexec` execution. A future launcher must use a
non-shell argument vector, pass request bytes on stdin, enforce the timeout and
stdout cap while reading (not after unbounded buffering), close stdin after the
request, discard stderr, and classify authorization cancellation separately
from Helper exit failures. The installed Helper remains absent. Root ownership
and safe modes are the current trust check; this stage does not pin a content
hash or provide cryptographic attestation of the installed Helper.

Fixture tests use synthetic metadata and an in-process fake Helper. They do not
inspect live installed paths or request elevation.

## P50.12 security review notes

The read-only review identified and corrected two fail-closed validation gaps:

- Every parent directory must now also have the owner search/execute bit; root
  ownership and absence of group/other write bits alone are insufficient.
- Exceptions raised by the injected metadata reader are normalized to
  `HELPER_METADATA_UNAVAILABLE` without exposing filesystem exception text.
- The injected launcher result contract now rejects stderr larger than 64 KiB.

### Residual risks and production acceptance criteria

1. **TOCTOU:** metadata preflight and execution are separate operations. The
   current design relies on every path component being root-owned and not
   writable by group/other, so an unprivileged caller cannot replace the
   executable between check and launch. It does not defend against a malicious
   root actor or a compromised privileged package manager. If that threat is in
   scope, production launch must use a stronger inode-pinned execution design.
2. **Injected trust boundary:** `HelperTransport` does not implement a real
   metadata reader or launcher. A production metadata reader must use `lstat`
   semantics for each path component (never follow symlinks), and a production
   launcher must use a fixed non-shell argv, close stdin after the bounded
   request, enforce timeout, drain stdout/stderr concurrently with hard limits,
   terminate the process group on timeout, and discard stderr. The transport's
   post-return byte checks cannot prevent an incorrectly implemented launcher
   from buffering excessive output before returning.
3. **No cryptographic pin:** root ownership and modes establish a filesystem
   trust boundary, not a content hash or signed provenance guarantee. A future
   installation/release process should verify the reviewed Helper artifact
   before installation and record its version/hash for auditability.
4. **Authorization classification:** `auth_denied` is supplied by the future
   launcher. It must classify user cancellation/Polkit denial from documented
   exit/status information and must not infer authorization denial from every
   nonzero exit.
5. **No live privileged validation:** all P50.12 tests use synthetic metadata
   and fixture launchers. The Helper and Polkit action remain uninstalled.

## P50.14 launcher implementation boundary

`freedom_check.helper_launcher.ProductionHelperLauncher` implements the
bounded subprocess transport behind an explicitly injected process factory.
Importing it does not start a process. It uses only the fixed pkexec/Helper
argv, a minimal environment, `shell=False`, closed inherited descriptors, a
new process session, concurrent nonblocking pipe I/O, a single monotonic
wall-clock deadline, stdout/stderr caps, and process-group termination,
including descendants that outlive the direct child. Fixture coverage exercises
exact stream limits, overflow, timeout, SIGTERM-to-SIGKILL escalation,
descendant cleanup, and selector setup failure.

The launcher returns stderr as an empty byte string and never classifies a
nonzero exit as a Polkit denial. Authorization cancellation remains
unclassified until the ALT Linux pkexec status contract is independently
verified. Output overflow and pipe I/O failures use stable error codes and
fail closed. Fixture tests execute only unprivileged Python child processes;
they do not invoke pkexec, Polkit, sudo, or the installed Helper.

This is not an installation or enablement step. The Helper and Polkit action
remain absent from system paths, and the application does not construct this
launcher automatically.


## P50.16 final-cleanup hardening

The launcher's final cleanup now treats `poll()` failure conservatively: it
assumes the child may still be running and attempts process-group termination.
Selector and stream close failures are suppressed independently so they cannot
mask the primary launcher result or exception. Regression tests cover poll,
selector-close, and stream-close failures. Cleanup remains best-effort if the
operating system refuses process signaling; this is not a kernel-level process
supervision guarantee.


### Orchestrator opt-in boundary (P50.18)

The adapter declares its complete fixed `source_ids` set so the orchestrator can construct the allowed-source list. Privileged collection remains disabled by default. A caller must explicitly invoke `AuditOrchestrator.run(enable_privileged_helper=True)`. The orchestrator scopes the `privileged_helper` capability to the collector whose ID is `privileged-helper`; other collectors receive only the normal `read_only` and `local_only` capabilities. This is only a capability gate: it does not itself launch `pkexec`, invoke Polkit, install the Helper, or perform elevation. The production transport still requires explicit construction and injection by the application.
