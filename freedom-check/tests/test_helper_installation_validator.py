import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from freedom_check.helper_installation_validator import (
    HELPER_NAME, validate_installation,
)

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "docs" / "org.openfreedomlab.freedom-check.policy.example.xml"


class HelperInstallationValidatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.artifact = Path(self.temp.name) / HELPER_NAME
        self.content = b"#!/usr/bin/python3 -I\\n# reviewed fixture\\n"
        self.artifact.write_bytes(self.content)
        self.artifact.chmod(0o755)
        self.digest = hashlib.sha256(self.content).hexdigest()
        self.manifest = {
            "artifact": HELPER_NAME,
            "size": len(self.content),
            "sha256": self.digest,
            "version": "1.0.0",
            "source": "test-source-revision",
            "build": {"python": "3.9.20", "builder": "isolated-fixture"},
        }

    def run_check(self, manifest=None, trusted=None, policy=None):
        return validate_installation(
            self.artifact, self.manifest if manifest is None else manifest,
            self.digest if trusted is None else trusted,
            POLICY if policy is None else policy, check_target=False,
        )

    def test_valid_fixture_returns_ready(self):
        self.assertEqual(self.run_check()["status"], "READY")

    def test_artifact_digest_mismatch_is_blocked(self):
        self.artifact.write_bytes(b"X" + self.content[1:])
        result = self.run_check()
        self.assertEqual(result["code"], "ARTIFACT_DIGEST_MISMATCH")

    def test_manifest_digest_must_match_independent_trusted_digest(self):
        manifest = dict(self.manifest)
        manifest["sha256"] = "0" * 64
        self.assertEqual(self.run_check(manifest=manifest)["code"], "MANIFEST_NOT_AUTHENTICATED")

    def test_missing_trusted_digest_is_blocked(self):
        result = self.run_check(trusted="")
        self.assertEqual(result["code"], "TRUSTED_DIGEST_MISSING_OR_INVALID")

    def test_manifest_schema_rejects_extra_fields(self):
        manifest = dict(self.manifest, extra="not-allowed")
        self.assertEqual(self.run_check(manifest=manifest)["code"], "MANIFEST_SCHEMA_INVALID")

    def test_wrong_artifact_name_is_blocked(self):
        other = Path(self.temp.name) / "renamed-helper"
        other.write_bytes(self.content)
        other.chmod(0o755)
        result = validate_installation(other, self.manifest, self.digest, POLICY,
                                       check_target=False)
        self.assertEqual(result["code"], "ARTIFACT_NAME_INVALID")

    def test_non_executable_artifact_is_blocked(self):
        self.artifact.chmod(0o644)
        self.assertEqual(self.run_check()["code"], "ARTIFACT_MODE_UNSAFE")

    def test_symlink_artifact_is_blocked(self):
        link_dir = Path(self.temp.name) / "link-dir"
        link_dir.mkdir()
        link = link_dir / HELPER_NAME
        link.symlink_to(self.artifact)
        result = validate_installation(link, self.manifest, self.digest, POLICY,
                                       check_target=False)
        self.assertEqual(result["code"], "ARTIFACT_OPEN_FAILED")

    def test_invalid_policy_xml_is_blocked(self):
        bad = Path(self.temp.name) / "bad.xml"
        bad.write_text("<policyconfig>", encoding="utf-8")
        self.assertEqual(self.run_check(policy=bad)["code"], "POLICY_XML_INVALID")

    def test_generic_polkit_action_is_rejected(self):
        bad = Path(self.temp.name) / "generic-action.xml"
        xml = POLICY.read_text(encoding="utf-8").replace(
            "org.openfreedomlab.freedom-check.helper",
            "org.freedesktop.policykit.exec",
        )
        bad.write_text(xml, encoding="utf-8")
        self.assertEqual(self.run_check(policy=bad)["code"], "POLICY_ACTION_INVALID")

    def test_any_gui_forwarding_annotation_is_rejected(self):
        bad = Path(self.temp.name) / "gui-annotation.xml"
        xml = POLICY.read_text(encoding="utf-8").replace(
            "</action>",
            '<annotate key="org.freedesktop.policykit.exec.allow_gui">false</annotate></action>',
        )
        bad.write_text(xml, encoding="utf-8")
        self.assertEqual(self.run_check(policy=bad)["code"], "POLICY_GUI_ANNOTATION_FORBIDDEN")

    def test_duplicate_policy_annotation_is_rejected(self):
        bad = Path(self.temp.name) / "duplicate-annotation.xml"
        xml = POLICY.read_text(encoding="utf-8").replace(
            "</action>",
            '<annotate key="org.freedesktop.policykit.exec.path">/tmp/other</annotate></action>',
        )
        bad.write_text(xml, encoding="utf-8")
        self.assertEqual(self.run_check(policy=bad)["code"], "POLICY_ANNOTATION_DUPLICATE")

    def test_no_mutation_occurs_during_dry_run(self):
        before = self.artifact.read_bytes()
        mode = self.artifact.stat().st_mode
        result = self.run_check()
        self.assertEqual(result["status"], "READY")
        self.assertEqual(self.artifact.read_bytes(), before)
        self.assertEqual(self.artifact.stat().st_mode, mode)


if __name__ == "__main__":
    unittest.main()
