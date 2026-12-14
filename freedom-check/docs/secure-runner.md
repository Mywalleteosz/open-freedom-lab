# Secure Runner

The Secure Runner is implemented in `freedom_check.secure_runner`.

## Execution boundary

- Callers provide a registered command ID only.
- Executable paths and argument tuples are compiled into the default registry.
- Unknown command IDs are rejected before process creation.
- No shell, shell string, arbitrary executable path, arbitrary argument list, `sudo`, or network client is exposed.
- The executable is opened through directory file descriptors with `O_NOFOLLOW`; every directory component and the executable inode are checked.
- Executables must be regular files owned by root, executable, and not group/world writable.
- The opened executable file descriptor is passed to the child and used through `/proc/self/fd/N`, reducing path replacement races between validation and execution.
- Child processes start in a new process session; timeout/output-limit handling signals the process group.
- stdin is closed; cwd is `/`; environment is a small fixed allowlist.

## Limits

- Maximum command timeout: 5 seconds.
- Maximum stdout: 64 KiB per command.
- Maximum stderr: 64 KiB per command.
- Output is read incrementally with selectors; the runner stops the process group as soon as a stream exceeds its limit.
- No automatic retries.

## Result handling

`CommandResult` reports a status, return code, duration, error code, and bounded stdout/stderr bytes for the calling collector to parse. The runner does not write output to disk or logs. Collectors must sanitize and minimize output before creating Evidence; raw output must never be persisted in audit history or reports.

Statuses: `ok`, `timeout`, `limit_exceeded`, `unavailable`, `error`.

## Platform assumptions and residual risks

The executable-FD launch strategy requires Linux `/proc/self/fd`. Trusted executable directories are fixed to `/bin`, `/sbin`, `/usr/bin`, and `/usr/sbin`. The current default registry uses exact executable paths observed on the target Simple Linux system.

This design reduces executable replacement races but is not a complete sandbox. A compromised root account or kernel can bypass these controls. Process-group signaling is best-effort; a process in an uninterruptible kernel wait may not exit immediately. The MVP does not claim kernel-level containment.
