# Freedom Check Production Launcher — Design P50.13

Status: P50.14 implemented as an injectable launcher and fixture-tested. It is not installed or automatically wired into the application.

## 1. Purpose and trust boundary

The Production Launcher is the only component permitted to start the fixed
privileged command. It implements the injected callable contract consumed by
`HelperTransport`. It must not accept an executable path, command arguments,
environment overrides, working directory, or timeout from a request or user
input. Its only variable payload is the already validated Helper JSON request.

Fixed command:

- executable: `/usr/bin/pkexec`
- argv: `('/usr/bin/pkexec', '/usr/local/libexec/freedom-check-helper')`
- cwd: `/`
- stdin: one request, at most 16 KiB, then EOF
- stdout: protocol response, at most 256 KiB
- stderr: drained concurrently, at most 64 KiB, never returned to the caller
- wall-clock deadline: caller-supplied only from the transport's bounded 1–30 s
  configuration; default 10 s

No shell, shell string, PATH lookup, `preexec_fn`, `pass_fds`, user-provided
command, or inherited stdin is permitted.

## 2. Process creation

Use `subprocess.Popen` with an argv sequence and `shell=False`, `close_fds=True`,
`start_new_session=True`, binary unbuffered pipes, and a minimal fixed
environment. The environment should contain only a known safe locale and a
fixed PATH if the platform's pkexec requires it; the absolute executable path
means PATH must not be used to locate pkexec. Do not forward application
secrets, tokens, proxy variables, Python variables, or the caller's complete
environment. Do not set `preexec_fn`.

The launcher must be Linux-specific and fail closed if process-group handling,
nonblocking pipe handling, or the required process APIs are unavailable.

## 3. I/O state machine

Use `selectors` (or an equivalently audited poll implementation) and
nonblocking file descriptors. Handle stdin, stdout, and stderr concurrently:

1. Register stdin for write and stdout/stderr for read.
2. Write the bounded request incrementally; handle short writes and
   `BlockingIOError`.
3. Close stdin immediately after the final request byte. EOF is part of the
   one-shot protocol; do not leave the pipe open while waiting for output.
4. Drain stdout and stderr concurrently to avoid pipe deadlocks.
5. Track stdout and stderr byte counts independently. On observing byte
   `limit + 1`, stop accepting output and enter the termination path.
6. Treat premature EOF, a child that exits before the request is fully sent,
   selector errors, and malformed process state as launch failure.
7. Enforce one monotonic deadline across request writing, output draining, and
   child reaping. Do not restart the timeout for each read/write event.

The launcher must never accumulate more than the configured output cap plus
one detection byte per stream. Stderr content is discarded; it is not logged,
returned, or included in an exception.

## 4. Timeout, overflow, and cleanup

The child is started in a new session. On timeout, output overflow, or I/O
failure:

1. Send SIGTERM to the child's process group.
2. Wait a fixed short grace interval (design target: 500 ms), continuing to
   drain/discard available pipe data without exceeding caps.
3. If the group remains, send SIGKILL to the process group.
4. Reap the direct child and close every pipe and selector in `finally`.
5. Return a stable result (`timed_out=True` for deadline expiry); use a
   separate internal overflow/I/O classification that maps to a safe stable
   transport error. Never return partial stdout as a valid response.

Cleanup must also run if selector setup or a write/read operation raises.
Do not use `communicate()` without bounded streaming: it may buffer unbounded
output before the caller can inspect its size.

## 5. Result contract and error classification

The current `HelperTransport` contract expects exactly:

- `returncode`: integer, not bool
- `stdout`: bytes
- `stderr`: bytes (always `b""` from production launcher)
- `timed_out`: bool
- `auth_denied`: bool

The production launcher should internally distinguish at least:

- spawn failure
- timeout
- stdout overflow
- stderr overflow
- request pipe failure / incomplete write
- selector or pipe I/O failure
- child nonzero exit
- confirmed authorization cancellation/denial

Only the first, timeout, and confirmed authorization denial have direct stable
transport mappings today. Add explicit stable codes for output overflow and
pipe I/O failure before implementation; do not collapse them into a valid
response or expose OS exception text.

**Authorization classification is deliberately conservative.** Do not infer
Polkit cancellation from localized stderr text, generic nonzero exit, or a
Helper exit code. Mark `auth_denied=True` only after confirming a stable,
version-appropriate pkexec status contract on the target distribution. If no
unambiguous signal exists, return `auth_denied=False` and let the transport
report `HELPER_EXIT_NONZERO`. This avoids mislabeling Helper errors as user
cancellation.

## 6. Interaction with HelperTransport

`HelperTransport` remains responsible for:

- validating the request before launch;
- fixed executable metadata preflight;
- validating the exact launcher result shape and bounds;
- validating the response against the same request IDs and operation;
- returning only validated response bytes.

The launcher must not validate or reinterpret the Helper's evidence schema.
It must not elevate the parent ChatGPT application or run the whole project as
root. Only the fixed Helper process is launched through pkexec.

The current metadata preflight is not an inode-pinned execution guarantee.
Production deployment must preserve root-owned, non-group/other-writable path
components. A hostile root actor or compromised privileged package manager is
outside this trust model. If stronger local-adversary resistance is required,
use an inode-pinned/open-file execution design supported by the platform and
review it separately.

## 7. Fixture test plan

The launcher implementation must be tested without invoking real pkexec,
Polkit, sudo, or the installed Helper. Use an injected process factory or a
small fake child-process harness; no test should request elevation.

| Case | Fixture behavior | Required assertion |
|---|---|---|
| Fixed argv | Capture Popen args | Exact two-element argv; `shell=False`; fixed cwd; new session |
| Minimal environment | Inspect env | Allowlisted keys only; no inherited secrets/proxy variables |
| Short stdin writes | Accept partial writes | Entire request delivered exactly once, then stdin closed |
| Concurrent output | Fill stdout and stderr together | No deadlock; both streams drained |
| Exact stdout limit | Emit exactly 256 KiB | No overflow; response handed to transport |
| stdout overflow | Emit 256 KiB + 1 | Process group terminated; no partial response returned |
| Exact stderr limit | Emit exactly 64 KiB | No overflow; content discarded and result stderr empty |
| stderr overflow | Emit 64 KiB + 1 | Process group terminated; content never exposed |
| Deadline during write | Child does not read stdin | Timeout, process group terminated and reaped |
| Deadline during read | Child keeps pipe open | Timeout, process group terminated and reaped |
| Child exits early | Close stdin/read pipe early | Stable launch failure; no accepted response |
| Descendant survives | Child spawns a fixture descendant | Group termination kills descendant too |
| SIGTERM ignored | Fixture ignores SIGTERM | SIGKILL after grace; child reaped |
| Spawn exception | Process factory raises | Stable launch failure; no exception detail leaked |
| Selector/I/O exception | Inject failure | Cleanup closes descriptors and reaps child |
| Nonzero exit | Child exits nonzero | Nonzero result; never authorization denial by default |
| Auth cancellation | Explicit documented fixture status | `auth_denied=True` only for confirmed status |
| Invalid request size | More than 16 KiB | Rejected before process creation |
| Cleanup on every path | Track descriptors/process | No open pipe/selector or unreaped child remains |

Tests must use a monotonic fake clock where deterministic deadline testing is
needed. A small number of real subprocess fixture tests may be used only for
local pipe/process-group mechanics; they must run an unprivileged test child,
not pkexec, and must have their own short hard timeout.

## 8. Acceptance gates before implementation or installation

- Implement launcher as a separate module with an injectable process factory;
  production factory must be the only code that calls `Popen`.
- Add stable error codes for stdout/stderr overflow and pipe I/O failure and
  preserve them through `HelperAdapterCollector`'s allowlist.
- Pass every fixture in section 7 and the complete project test suite.
- Review fd inheritance, process-group cleanup, bounded memory, deadline
  accounting, and exception redaction independently.
- Verify pkexec cancellation/exit semantics against the installed ALT Linux
  version using documentation or a controlled non-production test; never infer
  from translated stderr.
- Keep Helper installation, Polkit policy creation, and real privileged
  invocation out of this stage. They require separate explicit approval.

## 9. Current stage boundary

P50.13 defined the design; P50.14 implemented `ProductionHelperLauncher` in
`freedom_check/helper_launcher.py`. It uses an injectable process factory and
has been tested only with unprivileged Python fixture children. Fixture
coverage includes fixed argv/environment, request delivery and EOF,
concurrent output, exact stream limits, overflow termination, timeout,
SIGTERM-ignore escalation to SIGKILL, descendant process-group termination,
selector setup failure cleanup, early empty child exit, nonzero exit, and
spawn failure. A blocked-stdin deadline is not independently exercised
because the 16 KiB request limit fits within the normal pipe capacity.
Polkit cancellation remains unclassified pending verification of ALT Linux
pkexec semantics. The launcher is not automatically wired into the
application. No test called pkexec, Polkit, sudo, or the installed Helper. No
system installation, Polkit action, system configuration change, or
privileged audit was performed.


## P50.16 final-cleanup hardening

Final cleanup is isolated in `_cleanup_after_call`. Failures while closing the
selector or individual streams are contained. If `Popen.poll()` raises during
finalization, cleanup assumes the process may still be alive and attempts the
existing process-group TERM/KILL routine. Cleanup exceptions do not replace a
primary launcher result or failure. This remains best-effort: OS-level signal
permission failures and process-group identity races cannot be eliminated by
Python cleanup code alone.
