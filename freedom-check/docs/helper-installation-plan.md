# Privileged Helper Installation Plan — P50.24

Status: design only. This document does not authorize or perform installation.

## Scope and invariants

The optional Helper remains separate from the user-writable project tree. Normal Freedom Check audits must not invoke it. Installation is a separate, explicitly approved administrative operation. The only executable target is `/usr/local/libexec/freedom-check-helper`; the only supported launcher is `/usr/bin/pkexec` with the fixed executable path and no caller-supplied arguments.

The Helper exposes only the four protocol v1.1 operations: `system.firewall_state`, `system.ssh_inventory`, `system.kernel_security`, and `system.socket_process_metadata`. It performs bounded read-only collection. It must not accept arbitrary commands, paths, environment values, network requests, or write operations.

## Artifact preparation and provenance

1. Build from a clean, reviewed source snapshot in an isolated, unprivileged build environment. Do not build as root and do not execute the project checkout through `sudo` or `pkexec`.
2. Produce a single immutable Helper artifact containing the reviewed entry point and any explicitly approved static resources. Do not bundle the application package or user-writable modules.
3. Record artifact name, byte length, version, source revision or source archive identity, build-tool versions, build timestamp, and SHA-256 in a release manifest.
4. Publish the manifest through a separately trusted channel. A checksum shipped only beside the artifact is not an authenticity guarantee. Prefer a signed manifest or signed release provenance; verify the signature against a previously trusted public key before trusting the digest.
5. Recompute SHA-256 on the received artifact and compare it byte-for-byte with the independently authenticated manifest. Reject mismatches, missing provenance, unexpected files, unexpected version, or an artifact with an unapproved layout.

SHA-256 detects accidental or malicious byte changes only when the expected digest is trusted independently. It does not by itself identify the publisher or prove that the source/build process was trustworthy.

## Pre-install checks

- Confirm the target OS and supported Python runtime against the release's compatibility matrix.
- Confirm `/usr/local`, `/usr/local/lib`, and `/usr/local/libexec` are real directories, root-owned, not symlinks, and not group/other writable.
- Confirm the destination does not resolve through a symlink. Reject an unexpected existing file; do not silently overwrite it.
- Verify the authenticated manifest signature, artifact digest, size, version, and file inventory before any privileged write.
- Confirm the installed entry point uses the isolated system interpreter (`/usr/bin/python3 -I`), performs its root/integrity checks, and contains no shell invocation or caller-controlled execution path.
- Verify the target Polkit/pkexec version and policy semantics on the exact ALT Linux release. Do not infer authorization-denial or cancellation semantics from another distribution.
- Require an explicit operator confirmation immediately before installation. No automatic installation from an audit command.

## Installation transaction (future implementation; not executed)

1. Stage the verified artifact in a root-owned temporary file on the same filesystem as `/usr/local/libexec`; use exclusive creation and no-follow semantics.
2. Recheck the staged file's digest after copying.
3. Set owner `root:root` and mode `0755`; ensure parent directories remain root-owned and not group/other writable.
4. Atomically rename the staged file to `/usr/local/libexec/freedom-check-helper` only if the destination is absent. Never follow a destination symlink.
5. Re-open the installed file without following symlinks and verify regular-file type, ownership, mode, size, digest, and expected version.
6. Install a narrowly scoped Polkit policy only after the target platform's policy merge/override behavior and pkexec annotations have been tested. The policy must bind authorization to this exact executable path, omit the org.freedesktop.policykit.exec.allow_gui annotation entirely, and require normal administrator authentication. Do not grant `yes`, `auth_self`, or blanket group authorization.
7. Validate the policy with the platform's supported Polkit tooling and inspect the resulting action metadata. Do not start a privileged Helper as part of installation.

The file and policy operations must be treated as one recoverable transaction. If any verification fails, remove only the newly staged/newly installed artifacts created by that transaction and restore the previous known state. Never delete or overwrite an unrelated pre-existing file.

## Authorization policy requirements

The example XML in `org.openfreedomlab.freedom-check.policy.example.xml` is a review fixture, not an installable policy. On ALT Linux, verify whether the `pkexec` action definition is supplied by the installed Polkit package and how path-specific annotations are merged. Do not install a duplicate action definition or assume the example can be copied directly into `/usr/share/polkit-1/actions`. The final policy must be reviewed against the installed Polkit version and the actual `pkexec` implementation.

Every invocation must display a clear authentication prompt. The Helper must remain opt-in and the user must be able to cancel. A cancelled or denied authorization must fail closed and must never fall back to `sudo`, a daemon, or unprivileged collection presented as privileged evidence.

## Rollback and uninstall

- Before upgrade, preserve the previous verified artifact and manifest in a root-only rollback location, with version and digest recorded.
- Upgrade only after explicit approval; stage, verify, and atomically replace. Retain the prior artifact until post-install verification succeeds.
- On failure, atomically restore the previous artifact and previous policy state. If no previous version existed, remove only the new artifact and policy fragment created by this transaction.
- Uninstall must first confirm the installed file's exact path, type, root ownership, mode, and digest against the installation manifest. If any differ, stop and require manual review; do not remove an unknown replacement.
- Remove only the exact policy fragment installed by this product and only if its digest matches the recorded manifest. Do not modify the distribution's base Polkit policy.
- Verify both paths are absent after uninstall and confirm ordinary CLI audits still work without invoking the Helper.

## Acceptance checklist (not yet run against a privileged installation)

- [ ] Artifact provenance signature verifies against a pre-trusted key.
- [ ] SHA-256 and byte length match the authenticated manifest.
- [ ] Staging rejects symlinks, path substitution, unexpected files, and existing destinations.
- [ ] Installed Helper is root-owned, mode `0755`, and located only at the fixed path.
- [ ] Polkit policy is narrow, reviewed for the target ALT Linux version, and requires administrator authentication.
- [ ] Cancel/deny, timeout, malformed request, malformed response, and nonzero exit all fail closed.
- [ ] Rollback restores the exact previous artifact and policy state.
- [ ] Uninstall refuses to delete files whose digest or ownership differs from the manifest.
- [ ] Normal CLI audit does not instantiate or launch the privileged Helper.
- [ ] Full unprivileged test suite passes.

## Current state

P50.24 adds only design documentation and a non-installed policy example. No installer, privileged write, Polkit rule, Helper binary, or live privileged execution is included in this stage.

## P50.25 — unprivileged dry-run validator

The `freedom_check.helper_installation_validator` module performs preflight validation only. It never creates, changes, copies, deletes, or installs files and never invokes `sudo`, `pkexec`, Polkit, or a privileged process.

CLI form:

```bash
python3 -m freedom_check.helper_installation_validator \\
  --artifact /path/to/freedom-check-helper \\
  --manifest /path/to/release-manifest.json \\
  --trusted-sha256 <64-character-digest-from-independent-trusted-channel> \\
  --policy docs/org.openfreedomlab.freedom-check.policy.example.xml
```

The JSON manifest has exactly these fields: `artifact`, `size`, `sha256`, `version`, `source`, and `build`. The artifact must be a regular, executable, non-group/other-writable file named `freedom-check-helper`. It is opened with no-follow semantics and hashed incrementally. The manifest digest must match both the independently supplied trusted digest and the artifact bytes. The validator does not verify a signature; the caller must authenticate the manifest/digest independently before supplying it.

The policy XML is parsed and checked for the unique action ID org.openfreedomlab.freedom-check.helper, the fixed Helper path, absence of any org.freedesktop.policykit.exec.allow_gui annotation, and administrator authentication in all three defaults. Duplicate annotation keys are rejected. Target preflight checks inspect the fixed system directory chain for root ownership, directory type, no symlinks, and no group/other write access; they also require both destination paths to be absent. No destination is created.

Exit status is `0` for `READY` and `2` for `BLOCKED`; a JSON result is printed to stdout. `READY` means only that these local preflight checks passed. It is not a signature verification, a Polkit semantic validation, an installation authorization, or a guarantee against TOCTOU changes after the check.


## P50.27 — release artifact runtime verification (unprivileged)

The staged `build/helper-release-1.0.0/freedom-check-helper` artifact is tested directly, rather than testing only the source-tree module. The release test suite verifies manifest size and SHA-256 against the artifact, byte-for-byte source identity, all four fixed operations with synthetic fixtures, application protocol response validation, rejection of malformed/duplicate-key/unknown-operation/extra-field/oversized requests before any collector runner is called, and the isolated interpreter entry point.

A direct invocation as the ordinary `webdev` user must exit with code 77 before reading stdin or emitting evidence. This is an unprivileged fail-closed check; it does not exercise root execution, `pkexec`, Polkit, installation, or actual privileged host collection. The test imports the staged file for deterministic fixture tests and invokes the entry point only in the unprivileged rejection case.


### P50.29 release hardening (Helper 1.0.1)

- The Helper self-integrity check requires the final artifact to be a root-owned regular executable and rejects group/other writable modes.
- JSON request parsing enforces an explicit maximum nesting depth of 8 before decoding.
- Kernel sysctl reads are restricted to the fixed allowlist and every parent component is checked as a root-owned directory without group/other write access; final file opens remain read-only with O_NOFOLLOW.
- These checks are defense in depth. The release remains uninstalled until separate provenance authentication and target Polkit semantics are verified.

- P50.29 staged artifact: Helper 1.0.1, SHA-256 df655f9493bac362f36d5a9f2017e208801475eea745a30bfaea10d20c7505fd, 16,661 bytes. This digest is locally generated and is not an authenticated publisher signature.


## P50.32 — product-specific Polkit action fixture correction

The review fixture now declares the unique action ID
org.openfreedomlab.freedom-check.helper, matching the product namespace and
the policy filename org.openfreedomlab.freedom-check.policy. It retains the
fixed org.freedesktop.policykit.exec.path annotation and administrator
authentication defaults for all subject classes.

The org.freedesktop.policykit.exec.allow_gui annotation is omitted entirely.
The validator rejects its presence regardless of its text value and rejects
duplicate annotation keys. It also rejects the generic fallback action ID.
This is a project-only fixture/validator correction: no policy was installed,
no Polkit service was reloaded, and no privileged command was run. Target
duplicate-ID/precedence behavior and protected local rules remain unverified.
