import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "docs" / "org.openfreedomlab.freedom-check.policy.example.xml"
PLAN = ROOT / "docs" / "helper-installation-plan.md"


class HelperInstallationSpecificationTests(unittest.TestCase):
    def test_policy_example_is_well_formed_xml(self):
        root = ET.parse(str(POLICY)).getroot()
        self.assertEqual(root.tag, "policyconfig")

    def test_policy_is_bound_to_fixed_helper_path(self):
        root = ET.parse(str(POLICY)).getroot()
        actions = root.findall("action")
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0].get("id"), "org.openfreedomlab.freedom-check.helper")
        annotations = {item.get("key"): item.text for item in actions[0].findall("annotate")}
        self.assertEqual(annotations.get("org.freedesktop.policykit.exec.path"),
                         "/usr/local/libexec/freedom-check-helper")
        self.assertNotIn("org.freedesktop.policykit.exec.allow_gui", annotations)

    def test_policy_requires_admin_authentication_in_all_contexts(self):
        root = ET.parse(str(POLICY)).getroot()
        defaults = root.find("action/defaults")
        self.assertIsNotNone(defaults)
        for name in ("allow_any", "allow_inactive", "allow_active"):
            self.assertEqual(defaults.findtext(name), "auth_admin")

    def test_plan_requires_independently_trusted_digest(self):
        text = PLAN.read_text(encoding="utf-8")
        self.assertIn("independently authenticated manifest", text)
        self.assertIn("SHA-256 detects accidental or malicious byte changes only when the expected digest is trusted independently", text)

    def test_plan_keeps_installation_opt_in_and_normal_cli_separate(self):
        text = PLAN.read_text(encoding="utf-8")
        self.assertIn("Normal Freedom Check audits must not invoke it", text)
        self.assertIn("No automatic installation from an audit command", text)
        self.assertIn("Rollback and uninstall", text)


if __name__ == "__main__":
    unittest.main()
