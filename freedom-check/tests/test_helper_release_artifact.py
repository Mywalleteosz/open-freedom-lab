import hashlib
import importlib.util
import importlib.machinery
import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from freedom_check.helper_protocol import validate_response

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ROOT / "build" / "helper-release-1.0.1"
ARTIFACT = RELEASE / "freedom-check-helper"
MANIFEST = RELEASE / "release-manifest.json"
RID = "7f13c9d0-4c83-4b61-a2c2-123456789abc"
AID = "18304f44-1b70-4101-89e2-6b06115b7da3"
SERVICE = (b"LoadState=loaded\nActiveState=inactive\n"
           b"SubState=dead\nUnitFileState=disabled\n")


def load_artifact():
    loader = importlib.machinery.SourceFileLoader("freedom_check_release_artifact", str(ARTIFACT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def request(module, operation):
    return json.dumps({
        "protocol": module.PROTOCOL,
        "version": module.VERSION,
        "request_id": RID,
        "audit_id": AID,
        "operation": operation,
    })


class HelperReleaseArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARTIFACT.is_file() or not MANIFEST.is_file():
            raise unittest.SkipTest("P50.26 release artifact is not present")
        cls.helper = load_artifact()

    def test_release_manifest_matches_exact_artifact_bytes(self):
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        raw = ARTIFACT.read_bytes()
        self.assertEqual(manifest["artifact"], ARTIFACT.name)
        self.assertEqual(manifest["size"], len(raw))
        self.assertEqual(manifest["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(raw, (ROOT / "helper" / "freedom_check_helper.py").read_bytes())

    def test_all_four_operations_run_from_release_artifact(self):
        helper = self.helper
        fixtures = {
            "system.firewall_state": lambda key: (
                b'{"nftables":[{"table":{"family":"inet","name":"filter"}}]}'
                if key == "nft" else SERVICE
            ),
            "system.ssh_inventory": lambda key: (
                SERVICE if key == "ssh_service" else b"sshd.service disabled\n"
            ),
            "system.kernel_security": lambda _key: b"",
            "system.socket_process_metadata": lambda _key: (
                b'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* '
                b'users:(("sshd",pid=7,fd=3))\n'
            ),
        }
        with mock.patch.object(helper, "ssh_config", return_value=(None, "SOURCE_NOT_FOUND")):
            for operation, runner in fixtures.items():
                with self.subTest(operation=operation):
                    wire = request(helper, operation)
                    expected = helper.parse_request(wire)
                    response = helper.handle_request(
                        wire, runner, lambda _path: b"1\n"
                    )
                    validated = validate_response(response, expected)
                    self.assertEqual(validated["request_id"], RID)
                    self.assertEqual(validated["audit_id"], AID)
                    self.assertTrue(validated["evidence"])

    def test_rejects_malformed_and_unauthorized_request_shapes(self):
        helper = self.helper
        invalid = [
            '{"protocol":"x","protocol":"y"}',
            request(helper, "system.run_command"),
            json.dumps({
                "protocol": helper.PROTOCOL, "version": helper.VERSION,
                "request_id": RID, "audit_id": AID,
                "operation": "system.kernel_security", "path": "/etc/shadow",
            }),
            "{not-json",
            " " * (helper.MAX_REQUEST + 1),
        ]
        for wire in invalid:
            called = []
            with self.subTest(wire=wire[:48]):
                with self.assertRaises(Exception):
                    helper.handle_request(wire, lambda key: called.append(key))
                self.assertEqual(called, [])

    def test_unprivileged_direct_execution_fails_closed(self):
        if os.geteuid() == 0:
            self.skipTest("must run as an unprivileged account")
        result = subprocess.run(
            [str(ARTIFACT)], input=b"", stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=3, check=False,
        )
        self.assertEqual(result.returncode, 77)
        self.assertEqual(result.stdout, b"")

    def test_release_entrypoint_uses_isolated_interpreter(self):
        with ARTIFACT.open("rb") as stream:
            first = stream.readline()
        self.assertEqual(first, b"#!/usr/bin/python3 -I\n")
        source = ARTIFACT.read_text(encoding="utf-8")
        self.assertIn('shell=False', source)
        self.assertIn('start_new_session=True', source)
        self.assertNotIn('os.system(', source)
        self.assertNotIn('shell=True', source)


if __name__ == "__main__":
    unittest.main()
