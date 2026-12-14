# P50.30 — ALT Linux Polkit Compatibility and Release Authentication

Status: read-only host assessment completed; release-authentication procedure prepared. No system files, keys, signatures, packages, or Helper installation were created or changed by this stage.

## 1. Host observations (Simple Linux 10.4 / ALT p10)

Observed on the `webdev` host:

- OS: Simply Linux 10.4, `ID=altlinux`.
- Polkit package: `polkit-0.120-alt3.x86_64`.
- `pkexec`, `pkaction`, and `pkcheck` are present under `/usr/bin` and are owned by the `polkit` package.
- `pkaction` and `pkexec` report version `0.120`.
- `polkit.service` reports `active` and `static`.
- The installed base policy registers `org.freedesktop.policykit.exec`.
- `pkaction --verbose --action-id org.freedesktop.policykit.exec` reports `auth_admin` for implicit any, inactive, and active authorization.
- The installed base action description is generic (“Run a program as another user”). The inspected base policy file contains the action definition but no `org.freedesktop.policykit.exec.path` or `org.freedesktop.policykit.exec.allow_gui` annotation.
- The project fixture also declares `org.freedesktop.policykit.exec`. It is therefore not safe to install that fixture as an independent action file without proving the exact duplicate-action and annotation-merge behavior of this ALT package.
- `pkaction` confirms the action and default authorization metadata, but does not by itself prove executable-path annotation behavior, policy-file precedence, GUI-forwarding behavior, or cancellation/denial semantics.

### Read-only access limitations

The directories `/etc/polkit-1/rules.d` and `/usr/share/polkit-1/rules.d` are mode `0700` and owned by `polkitd:root`; the unprivileged `webdev` account cannot enumerate their contents. Their effective rule state is therefore **not verified**. No attempt was made to use root, `sudo`, or `pkexec` to inspect them.

The following remain unverified and are release blockers for privileged installation:

1. ALT-specific duplicate action handling and policy merge/precedence.
2. Whether the proposed executable-path and GUI-forwarding annotations are honored exactly as expected by this `pkexec` build.
3. Effective local Polkit rules in protected rule directories.
4. Authentication cancellation, denial, and non-interactive behavior for this target desktop/session.
5. A real `pkexec` invocation of the Helper (intentionally not attempted).

**P50.30 decision:** compatibility is only partially established. Keep the Helper uninstalled. Do not copy the example XML into `/usr/share/polkit-1/actions`. The fixture is not an approved installation policy.

## 2. Release authentication — detached OpenPGP signature

The current Helper 1.0.1 manifest and digest were generated locally. They are useful for integrity checks but are not publisher authentication. Signing the existing manifest on the same host, without independent review and a trusted signing key, would not fix that limitation.

### Trust model

- The release signer controls an OpenPGP private key kept offline or in a separately controlled signing environment.
- The verifier obtains the signer's public key through a channel independent of the artifact and manifest.
- The verifier checks the full primary-key fingerprint against a fingerprint confirmed out-of-band (for example, a separately published project security contact or an independently authenticated channel).
- The signature covers the exact manifest bytes. The signed manifest contains the artifact filename, byte length, version, source identity, build metadata, and SHA-256.
- The artifact is accepted only if the signature is valid under the pinned trusted key and its actual byte length and SHA-256 match the signed manifest.

A signature proves that the holder of the corresponding private key signed the manifest. It does not, by itself, prove that the source was benign, the build was reproducible, or the signer reviewed the source correctly.

### Signer procedure (separate trusted signing environment)

1. Obtain the release artifact and manifest from the release candidate under review.
2. Independently review the source snapshot, artifact layout, version, build metadata, and test evidence. Do not sign a manifest merely because its local checksum matches.
3. Recompute the artifact byte length and SHA-256; compare them with the manifest. Reject discrepancies.
4. Confirm the exact manifest fields and reject unexpected or missing fields.
5. Sign the manifest bytes using the release-signing key. Example command (replace the placeholder with the full approved key fingerprint):

   ```sh
   gpg --armor --detach-sign \\
     --local-user FULL_APPROVED_FINGERPRINT \\
     --output release-manifest.json.asc \\
     release-manifest.json
   ```

6. Publish the artifact, unchanged manifest, detached signature, and public key. Publish the full key fingerprint through an independent trusted channel.
7. Protect the private key; do not copy it to the build host or target desktop. Define key rotation and revocation procedures before production release.

### Verifier procedure (target host, before any privileged operation)

1. Obtain the public key independently. Confirm its full primary-key fingerprint out-of-band before trusting it.
2. Create a dedicated verifier keyring containing only the approved release public key. Do not trust arbitrary keys from a shared/default user keyring. Example, after fingerprint confirmation:

   ```sh
   gpg --no-default-keyring \\
     --keyring ./freedom-check-release-trust.gpg \\
     --import ./freedom-check-release-public-key.asc
   ```

3. Verify the detached signature against the exact manifest file:

   ```sh
   gpgv --keyring ./freedom-check-release-trust.gpg \\
     ./release-manifest.json.asc \\
     ./release-manifest.json
   ```

4. Require successful signature verification and independently confirm the signing-key fingerprint is the pinned fingerprint. Reject expired, revoked, unknown, or unexpected signing keys according to the project's release policy.
5. Parse the signed manifest with a strict schema. Reject duplicate JSON keys, unknown/missing fields, unexpected artifact names, versions, source identities, or build platforms.
6. Recompute the artifact byte length and SHA-256 and compare them with the signed manifest. Do not reformat or rewrite the manifest before signature verification.
7. Only after all checks pass may the existing unprivileged installation preflight validator be run. A successful preflight is not installation authorization.
8. Record the verified manifest, signature, fingerprint, artifact digest, verifier version, and verification result in the release evidence. Do not store private keys on the target host.

### Acceptance criteria for authenticated release provenance

- [ ] Signer key is controlled independently of the build/target host.
- [ ] Full primary-key fingerprint is confirmed through an independent trusted channel.
- [ ] Release signer independently reviews the source and build/test evidence.
- [ ] Detached signature validates over the exact manifest bytes.
- [ ] Signing-key fingerprint matches the pinned trusted fingerprint.
- [ ] Manifest schema and release identity are valid and expected.
- [ ] Actual artifact size and SHA-256 match the signed manifest.
- [ ] Key expiry, revocation, rotation, and compromise response are documented.

## 3. Current Helper 1.0.1 identity (not authenticated)

- Artifact: `build/helper-release-1.0.1/freedom-check-helper`
- Manifest: `build/helper-release-1.0.1/release-manifest.json`
- Version: `1.0.1`
- Size: `16661` bytes
- Locally generated SHA-256: `df655f9493bac362f36d5a9f2017e208801475eea745a30bfaea10d20c7505fd`
- Authentication status: **not signed / not independently authenticated**.

Do not self-sign this manifest on the same host and present that as independent provenance. A future authenticated release must be reviewed and signed by the separately controlled release signer.

## 4. Scope and non-actions

This stage performed only unprivileged reads and added this project document. It did not:

- install or execute the Helper as root;
- invoke `sudo`, `pkexec`, or `pkcheck` for authorization;
- inspect protected Polkit rule directories using elevated privileges;
- install or modify Polkit policy/rules;
- generate, import, or export any cryptographic key;
- sign the current manifest;
- install packages or change system configuration;
- modify the Helper artifact or its manifest;
- commit, publish, deploy, or upload anything.
