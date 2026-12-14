# P50.31 — Polkit 0.120 Action and pkexec Semantics

Status: read-only analysis of the installed ALT Linux Polkit package and its local manual pages. No system policy, package, service, Helper artifact, or existing project fixture was changed in this stage.

## 1. Confirmed from the installed `pkexec(1)` manual

The local `pkexec(1)` manual shipped with Polkit 0.120 states:

- `pkexec` uses the generic action `org.freedesktop.policykit.exec` by default.
- A program-specific action is selected using an action annotation named `org.freedesktop.policykit.exec.path`, whose value is the full executable path.
- `org.freedesktop.policykit.exec.argv1` can further restrict the selected action to a specific first argument.
- `org.freedesktop.policykit.exec.allow_gui` controls whether `DISPLAY` and `XAUTHORITY` are retained. The manual says these variables are retained when this annotation is set to a **nonempty value**; enabling GUI forwarding is discouraged except for legacy GUI programs.
- The command-line arguments passed to the program are not validated by `pkexec`; the target program must enforce its own strict input contract.
- The manual documents exit code `127` when authorization is not obtained or an error occurs, and `126` when the user dismisses the authentication dialog.
- Without a registered graphical authentication agent, `pkexec` may use its own textual agent unless `--disable-internal-agent` is supplied.

These are the installed package's documented semantics. Exit-code behavior has not been exercised through a real authentication prompt in this project stage.

## 2. Confirmed on the target host

Read-only inspection of `/usr/share/polkit-1/actions/*.policy` found ten installed actions with `org.freedesktop.policykit.exec.path` annotations. Their action IDs are distinct namespaced identifiers, not `org.freedesktop.policykit.exec`.

Examples:

- `org.xfce.thunar` maps to `/usr/bin/thunar` and has `allow_gui=true`.
- `org.gnome.gparted` maps to `/usr/bin/gparted` and has `allow_gui=true`.
- `org.gtk.vfs.file-operations-helper` maps to `/usr/libexec/gvfs/gvfsd-admin` and has no `allow_gui` annotation.
- `org.freedesktop.systemd1.reply-password` maps to `/lib/systemd/systemd-reply-password` and has no `allow_gui` annotation.

`pkaction --verbose --action-id org.xfce.thunar` exposes the action's path and GUI annotations in the live action metadata. This confirms that the installed Polkit authority exposes these custom action definitions and annotations through `pkaction`.

The target's base `org.freedesktop.policykit.exec` remains a generic action with `auth_admin` implicit defaults. It is not the appropriate ID for a product-specific Helper policy.

## 3. Critical defects found in the current project policy fixture

The existing review fixture `docs/org.openfreedomlab.freedom-check.policy.example.xml` currently:

1. Declares `org.freedesktop.policykit.exec` rather than a unique product action ID.
2. Sets `org.freedesktop.policykit.exec.allow_gui` to the literal text `false`.

Both choices must be corrected before the fixture can be considered for installation.

### Why `allow_gui=false` is not a safe way to disable GUI forwarding

The installed `pkexec(1)` manual describes GUI variables as retained when the annotation is set to a **nonempty value**. The XML text `false` is nonempty. Therefore it must not be assumed to disable GUI forwarding; it may instead enable retention of `DISPLAY` and `XAUTHORITY`.

The safe default for this headless CLI Helper is to **omit the `org.freedesktop.policykit.exec.allow_gui` annotation entirely**. Do not encode boolean false as a string annotation.

### Required future fixture shape (design recommendation; not installed)

Use a unique namespaced action ID, for example:

`org.openfreedomlab.freedom-check.helper`

Keep the fixed path annotation:

`org.freedesktop.policykit.exec.path` = `/usr/local/libexec/freedom-check-helper`

Omit `org.freedesktop.policykit.exec.allow_gui` entirely. Retain explicit `auth_admin` defaults for any, inactive, and active subjects. Use a product-specific description and authentication message.

A future installer validator must enforce the unique action ID, exact path, administrator authentication defaults, and absence of the GUI-forwarding annotation. The existing validator currently expects the generic action ID and the literal `allow_gui=false`; it is not safe to use as an installation gate until a separately approved remediation updates the validator, fixture, tests, and docs together.

## 4. Duplicate-action and policy precedence status

The target host exposes ten program-specific action IDs and the generic base action. This is strong evidence for using a distinct namespaced action for Freedom Check.

However, this stage did not inject duplicate IDs into the system policy directories, restart/reload Polkit, or run a second Polkit daemon against a separate system bus. Exact duplicate-ID collision behavior, file precedence, and merge behavior therefore remain **unverified**. No duplicate action was introduced to test this.

The protected rule directories remain unreadable to the ordinary `webdev` account, so effective local authorization rules have not been inventoried. `pkaction` output is evidence of registered action metadata, not a complete dump of applicable authorization rules.

## 5. Security implications for the Helper launcher

- Keep `/usr/bin/pkexec` as the only launcher and the executable path fixed to `/usr/local/libexec/freedom-check-helper`.
- Do not pass caller-controlled command arguments. The current Helper's one-shot JSON protocol remains on stdin with strict operation allowlisting.
- Keep the Helper non-GUI: omit `allow_gui` annotation; do not set it to the string `false`.
- Do not grant blanket group or implicit authorization. Keep explicit administrator authentication defaults.
- Treat exit 126 as user cancellation and exit 127 as authorization/error according to the local manual, while still failing closed for every nonzero exit. Runtime behavior still needs a controlled test before production.
- Never fall back to `sudo`, a daemon, or unprivileged evidence represented as privileged evidence.

## 6. Required follow-up before any installation

1. Separately approve a fixture/validator remediation: unique action ID, no GUI annotation, matching tests, and updated installation documentation.
2. Independently review the corrected fixture and validator output.
3. Determine duplicate-ID and precedence behavior from ALT source/package documentation or a disposable isolated Polkit/system-bus environment. Do not experiment in the live system policy directories.
4. Inspect protected local rules only under a separately approved administrative read-only procedure, if their contents are required for the deployment decision.
5. Test cancel/deny and successful authorization in a controlled session only after the corrected policy and authenticated release have been separately approved.
6. Keep installation as a distinct explicit approval.

## 7. Scope and non-actions

This stage did not modify the existing policy fixture or installation validator. It did not:

- create, edit, or install a Polkit action or rule;
- restart/reload Polkit or alter the system bus;
- invoke `pkexec` for Helper execution or trigger authentication;
- use root, `sudo`, or elevated reads;
- generate/import/sign with cryptographic keys;
- change the Helper artifact or release manifest;
- commit, publish, or deploy the project.


## P50.32 — remediation status

The project review fixture and unprivileged preflight validator were corrected
in P50.32. The fixture now uses
org.openfreedomlab.freedom-check.helper, retains the exact executable-path
annotation and administrator-authentication defaults, and omits the GUI
forwarding annotation. The validator requires exactly this one action, rejects
duplicate annotation keys, and rejects any allow_gui annotation (including
the string false). Regression tests cover the generic action, GUI annotation,
and duplicate path annotation cases.

This closes the project-fixture and validator defects only. It does not resolve
live-system duplicate-ID/precedence questions, protected local Polkit rules,
release provenance, or runtime authorization/cancellation behavior. No system
policy was installed or changed.
