"""Unprivileged dry-run checks for a future Helper installation.

This module never writes files, changes permissions, invokes Polkit/pkexec,
or installs the Helper. A READY result is a preflight only, not authorization.
"""
import argparse
import hashlib
import json
import os
import stat
import sys
import xml.etree.ElementTree as ET

HELPER_NAME = "freedom-check-helper"
HELPER_DESTINATION = "/usr/local/libexec/freedom-check-helper"
POLICY_DESTINATION = "/usr/share/polkit-1/actions/org.openfreedomlab.freedom-check.policy"
MANIFEST_FIELDS = frozenset(("artifact", "size", "sha256", "version", "source", "build"))
HEX = frozenset("0123456789abcdef")


class InstallationValidationError(ValueError):
    pass


def _blocked(code, detail):
    return {"status": "BLOCKED", "code": code, "detail": detail}


def _validate_manifest(manifest, trusted_sha256, artifact_size, artifact_digest):
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_FIELDS:
        raise InstallationValidationError("MANIFEST_SCHEMA_INVALID")
    if manifest.get("artifact") != HELPER_NAME:
        raise InstallationValidationError("MANIFEST_ARTIFACT_INVALID")
    if not isinstance(manifest.get("size"), int) or isinstance(manifest.get("size"), bool) or manifest["size"] <= 0:
        raise InstallationValidationError("MANIFEST_SIZE_INVALID")
    if manifest["size"] != artifact_size:
        raise InstallationValidationError("ARTIFACT_SIZE_MISMATCH")
    digest = manifest.get("sha256")
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in HEX for c in digest):
        raise InstallationValidationError("MANIFEST_DIGEST_INVALID")
    if not isinstance(trusted_sha256, str) or len(trusted_sha256) != 64 or any(c not in HEX for c in trusted_sha256):
        raise InstallationValidationError("TRUSTED_DIGEST_MISSING_OR_INVALID")
    if digest != trusted_sha256:
        raise InstallationValidationError("MANIFEST_NOT_AUTHENTICATED")
    if artifact_digest != digest:
        raise InstallationValidationError("ARTIFACT_DIGEST_MISMATCH")
    if not isinstance(manifest.get("version"), str) or not manifest["version"].strip():
        raise InstallationValidationError("MANIFEST_VERSION_INVALID")
    if not isinstance(manifest.get("source"), str) or not manifest["source"].strip():
        raise InstallationValidationError("MANIFEST_SOURCE_INVALID")
    if not isinstance(manifest.get("build"), dict) or not manifest["build"]:
        raise InstallationValidationError("MANIFEST_BUILD_INVALID")


def _validate_policy(policy_path):
    try:
        root = ET.parse(policy_path).getroot()
    except (OSError, ET.ParseError, ValueError):
        raise InstallationValidationError("POLICY_XML_INVALID")
    if root.tag != "policyconfig":
        raise InstallationValidationError("POLICY_ROOT_INVALID")
    actions = root.findall("action")
    expected_action_id = "org.openfreedomlab.freedom-check.helper"
    if len(actions) != 1 or actions[0].get("id") != expected_action_id:
        raise InstallationValidationError("POLICY_ACTION_INVALID")
    action = actions[0]
    annotation_nodes = action.findall("annotate")
    annotation_keys = [node.get("key") for node in annotation_nodes]
    if len(annotation_keys) != len(set(annotation_keys)):
        raise InstallationValidationError("POLICY_ANNOTATION_DUPLICATE")
    annotations = {node.get("key"): node.text for node in annotation_nodes}
    if annotations.get("org.freedesktop.policykit.exec.path") != HELPER_DESTINATION:
        raise InstallationValidationError("POLICY_PATH_NOT_PINNED")
    if "org.freedesktop.policykit.exec.allow_gui" in annotations:
        raise InstallationValidationError("POLICY_GUI_ANNOTATION_FORBIDDEN")
    defaults = action.find("defaults")
    if defaults is None or any(defaults.findtext(key) != "auth_admin"
                               for key in ("allow_any", "allow_inactive", "allow_active")):
        raise InstallationValidationError("POLICY_AUTH_NOT_ADMIN")


def _validate_target_paths():
    for directory in ("/usr", "/usr/local", "/usr/local/lib", "/usr/local/libexec",
                      "/usr/share", "/usr/share/polkit-1", "/usr/share/polkit-1/actions"):
        try:
            info = os.lstat(directory)
        except OSError:
            raise InstallationValidationError("TARGET_DIRECTORY_UNAVAILABLE")
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise InstallationValidationError("TARGET_DIRECTORY_UNSAFE")
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise InstallationValidationError("TARGET_DIRECTORY_NOT_TRUSTED")
    try:
        os.lstat(HELPER_DESTINATION)
    except FileNotFoundError:
        pass
    except OSError:
        raise InstallationValidationError("TARGET_DESTINATION_UNAVAILABLE")
    else:
        raise InstallationValidationError("TARGET_DESTINATION_ALREADY_EXISTS")
    try:
        os.lstat(POLICY_DESTINATION)
    except FileNotFoundError:
        pass
    except OSError:
        raise InstallationValidationError("POLICY_DESTINATION_UNAVAILABLE")
    else:
        raise InstallationValidationError("POLICY_DESTINATION_ALREADY_EXISTS")


def _hash_artifact(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise InstallationValidationError("ARTIFACT_OPEN_FAILED")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise InstallationValidationError("ARTIFACT_NOT_REGULAR_FILE")
        if info.st_mode & 0o022 or not info.st_mode & 0o111:
            raise InstallationValidationError("ARTIFACT_MODE_UNSAFE")
        digest = hashlib.sha256()
        size = 0
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            for chunk in iter(lambda: stream.read(65536), b""):
                size += len(chunk)
                digest.update(chunk)
        return size, digest.hexdigest()
    finally:
        if fd >= 0:
            os.close(fd)


def validate_installation(artifact_path, manifest, trusted_sha256, policy_path,
                          check_target=True):
    """Return READY/BLOCKED preflight result without performing any mutation.

    `trusted_sha256` must be supplied from an independently authenticated
    manifest/signature channel. This function does not verify signatures.
    `check_target=False` is intended only for isolated unit tests.
    """
    try:
        if os.path.basename(os.fspath(artifact_path)) != HELPER_NAME:
            raise InstallationValidationError("ARTIFACT_NAME_INVALID")
        size, artifact_digest = _hash_artifact(artifact_path)
        _validate_manifest(manifest, trusted_sha256, size, artifact_digest)
        _validate_policy(policy_path)
        if check_target:
            _validate_target_paths()
    except InstallationValidationError as exc:
        return _blocked(str(exc), "Preflight check failed; no system changes were made.")
    except OSError:
        return _blocked("INPUT_UNAVAILABLE", "An input could not be inspected; no system changes were made.")
    return {"status": "READY", "code": "PREFLIGHT_OK",
            "detail": "Artifact, trusted digest, policy fixture, and selected target checks passed. This is not authorization to install."}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Unprivileged Freedom Check Helper installation preflight")
    parser.add_argument("--artifact", required=True, help="path to the staged Helper artifact named freedom-check-helper")
    parser.add_argument("--manifest", required=True, help="JSON release manifest")
    parser.add_argument("--trusted-sha256", required=True, help="digest obtained from an independently authenticated source")
    parser.add_argument("--policy", required=True, help="path to the reviewed Polkit XML fixture")
    args = parser.parse_args(argv)
    try:
        with open(args.manifest, "r", encoding="utf-8") as stream:
            manifest = json.load(stream)
    except (OSError, ValueError):
        result = _blocked("MANIFEST_UNREADABLE", "Manifest could not be read as JSON; no system changes were made.")
    else:
        result = validate_installation(args.artifact, manifest, args.trusted_sha256, args.policy)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "READY" else 2


if __name__ == "__main__":
    sys.exit(main())
