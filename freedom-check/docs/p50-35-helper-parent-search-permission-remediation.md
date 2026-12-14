# P50.35 — Helper parent-directory search permission remediation

Status: source and regression-test change prepared for review. No privileged
execution, installation, package operation, Polkit action, or system setting
was performed.

## Finding

The Helper README and prior hardening notes require every parent directory of
the Helper, fixed child executables, and approved sysctl paths to be root-owned,
not group/other-writable, and owner-searchable. The implementation checked the
first two properties but did not consistently enforce the owner search/execute
bit (`S_IXUSR`). As a result, a directory with mode `0644` could pass the
Helper's metadata predicate even though its owner cannot traverse it.

## Remediation

The parent-directory checks in `verify_self_integrity`, `verify_executable`,
and `verify_sysctl_path` now also require `S_IXUSR`. Existing checks for
root ownership, directory type, and absence of group/other write permissions
remain unchanged. File-level executable checks are unchanged.

Regression tests cover the missing owner-search bit independently for all
three path classes. Tests use mocked `lstat` metadata and do not access or alter
system policy, installed executables, sysctl values, or protected directories.

## Validation boundary

This change strengthens a filesystem metadata precondition only. It does not
resolve TOCTOU risks against privileged actors, authenticate the Helper build,
prove Polkit policy loading, or validate a real privileged execution path.
The Helper remains uninstalled and must not be run with `sudo` or `pkexec`.
