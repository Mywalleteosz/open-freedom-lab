import json
import unittest

from freedom_check.contracts import CollectorStatus, Evidence
from freedom_check.helper_adapter import (build_helper_request, adapt_helper_response,
                                          HelperAdapterCollector)
from freedom_check.contracts import CollectorContext, CollectorResult
from freedom_check.helper_protocol import ProtocolError
from freedom_check.helper_transport import HelperTransportError
from helper.freedom_check_helper import handle_request

AUDIT_ID = "18304f44-1b70-4101-89e2-6b06115b7da3"
SERVICE = b"LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=disabled\n"


class HelperAdapterTests(unittest.TestCase):
    def _fixture(self, operation):
        wire, expected = build_helper_request(operation, AUDIT_ID)
        def runner(key):
            if key in ("nft",):
                return b'{"nftables":[]}'
            if key in ("ssh_service", "nft_service"):
                return SERVICE
            if key == "ssh_units":
                return b"sshd.service disabled\n"
            if key == "sockets":
                return b'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=7,fd=3))\n'
            return b""
        def read_sysctl(_path):
            return b"1\n"
        raw = handle_request(wire, runner, read_sysctl)
        return expected, raw

    def test_builds_canonical_bound_request(self):
        wire, expected = build_helper_request("system.kernel_security", AUDIT_ID)
        decoded = json.loads(wire)
        self.assertEqual(decoded["audit_id"], AUDIT_ID)
        self.assertEqual(decoded["request_id"], expected["request_id"])
        self.assertEqual(expected["operation"], "system.kernel_security")

    def test_all_operations_convert_to_application_evidence(self):
        for operation in ("system.firewall_state", "system.ssh_inventory",
                          "system.kernel_security", "system.socket_process_metadata"):
            with self.subTest(operation=operation):
                expected, raw = self._fixture(operation)
                converted = adapt_helper_response(raw, expected, AUDIT_ID)
                self.assertTrue(converted)
                for source_id, evidence in converted.items():
                    self.assertIsInstance(evidence, Evidence)
                    self.assertEqual(evidence.source_id, source_id)
                    self.assertEqual(evidence.evidence_id, AUDIT_ID + ":" + source_id)
                    self.assertEqual(evidence.status, CollectorStatus.OK)

    def test_rejects_wrong_audit_id(self):
        expected, raw = self._fixture("system.kernel_security")
        with self.assertRaises(ProtocolError):
            adapt_helper_response(raw, expected, "46b85934-f854-443e-9a1c-363dc573cf30")

    def test_rejects_response_request_id_mismatch(self):
        expected, raw = self._fixture("system.kernel_security")
        response = json.loads(raw)
        response["request_id"] = "46b85934-f854-443e-9a1c-363dc573cf30"
        with self.assertRaises(ProtocolError):
            adapt_helper_response(json.dumps(response), expected, AUDIT_ID)

    def test_rejects_missing_required_source(self):
        expected, raw = self._fixture("system.firewall_state")
        response = json.loads(raw)
        response["evidence"] = response["evidence"][:1]
        response["status"] = "partial"
        with self.assertRaises(ProtocolError):
            adapt_helper_response(json.dumps(response), expected, AUDIT_ID)

    def test_maps_partial_evidence_without_promoting_it(self):
        expected, raw = self._fixture("system.socket_process_metadata")
        response = json.loads(raw)
        response["evidence"][0]["data"]["items"][0]["process"] = None
        response["evidence"][0]["data"]["missing_processes"] = 1
        response["evidence"][0]["status"] = "partial"
        response["status"] = "partial"
        converted = adapt_helper_response(json.dumps(response), expected, AUDIT_ID)
        evidence = converted["listener-processes"]
        self.assertEqual(evidence.status, CollectorStatus.PARTIAL)


    def test_opt_in_collector_returns_application_collector_result(self):
        from helper.freedom_check_helper import handle_request
        def transport(wire):
            request = json.loads(wire)
            op = request["operation"]
            def runner(key):
                if key == "nft": return b'{"nftables":[]}'
                if key in ("nft_service", "ssh_service"):
                    return SERVICE
                if key == "ssh_units": return b"sshd.service disabled\n"
                if key == "sockets":
                    return b'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=7,fd=3))\n'
                return b""
            return handle_request(wire, runner, lambda _p: b"1\n")
        context = CollectorContext(
            audit_id=AUDIT_ID, profile_id="desktop", depth="balanced",
            platform="linux", allowed_sources=["firewall-state", "firewall-service-state",
                "ssh-metadata", "kernel-protections", "listener-processes"], limits={},
            capabilities=["privileged_helper"],
            started_at="2026-12-09T00:00:00+00:00",
        )
        result = HelperAdapterCollector(transport).collect(context)
        self.assertIsInstance(result, CollectorResult)
        self.assertEqual(result.collector_id, "privileged-helper")
        self.assertEqual(result.status, CollectorStatus.OK)
        self.assertEqual(len(result.evidence), 5)

    def test_collector_respects_allowed_source_context(self):
        context = CollectorContext(
            audit_id=AUDIT_ID, profile_id="desktop", depth="balanced",
            platform="linux", allowed_sources=["firewall-state"], limits={},
            capabilities=["privileged_helper"],
            started_at="2026-12-09T00:00:00+00:00",
        )
        called = []
        result = HelperAdapterCollector(lambda wire: called.append(wire) or b"{}").collect(context)
        self.assertEqual(called, [])
        self.assertEqual(result.evidence["kernel-protections"].status, CollectorStatus.UNAVAILABLE)
        self.assertEqual(result.evidence["kernel-protections"].warnings, ["SOURCE_NOT_ALLOWED"])

    def test_collector_preserves_authorization_denial_code_without_details(self):
        context = CollectorContext(
            audit_id=AUDIT_ID, profile_id="desktop", depth="balanced",
            platform="linux", allowed_sources=["firewall-state", "firewall-service-state",
                "ssh-metadata", "kernel-protections", "listener-processes"], limits={},
            capabilities=["privileged_helper"],
            started_at="2026-12-09T00:00:00+00:00",
        )
        def denied(_wire):
            raise HelperTransportError("HELPER_AUTHORIZATION_DENIED")
        result = HelperAdapterCollector(denied).collect(context)
        self.assertEqual(result.status, CollectorStatus.UNAVAILABLE)
        self.assertEqual(result.error_codes, ["HELPER_AUTHORIZATION_DENIED"])
        self.assertNotIn("password", repr(result))

    def test_collector_requires_explicit_capability(self):
        context = CollectorContext(
            audit_id=AUDIT_ID, profile_id="desktop", depth="balanced",
            platform="linux", allowed_sources=["firewall-state", "firewall-service-state",
                "ssh-metadata", "kernel-protections", "listener-processes"], limits={}, capabilities=[],
            started_at="2026-12-09T00:00:00+00:00",
        )
        result = HelperAdapterCollector(lambda _wire: b"{}").collect(context)
        self.assertEqual(result.status, CollectorStatus.UNAVAILABLE)
        self.assertEqual(result.error_codes, ["HELPER_CAPABILITY_NOT_GRANTED"])

    def test_adapter_declares_exact_operation_source_union(self):
        from freedom_check.helper_protocol import OPERATION_SOURCES
        expected = tuple(sorted({
            source for sources in OPERATION_SOURCES.values() for source in sources
        }))
        self.assertEqual(HelperAdapterCollector.source_ids, expected)

    def test_orchestrator_requires_explicit_privileged_opt_in(self):
        from freedom_check.orchestrator import AuditOrchestrator
        calls = []
        def transport(wire):
            calls.append(json.loads(wire)["operation"])
            request = json.loads(wire)
            def runner(key):
                if key == "nft": return b'{"nftables":[]}'
                if key in ("nft_service", "ssh_service"):
                    return SERVICE
                if key == "ssh_units": return b"sshd.service disabled\n"
                if key == "sockets":
                    return b'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=7,fd=3))\n'
                return b""
            return handle_request(wire, runner, lambda _p: b"1\n")

        collector = HelperAdapterCollector(transport)
        default_result = AuditOrchestrator(collectors=[collector]).run()
        self.assertEqual(calls, [])
        self.assertEqual(default_result.collectors[0].error_codes,
                         ["HELPER_CAPABILITY_NOT_GRANTED"])

        enabled_result = AuditOrchestrator(collectors=[collector]).run(
            enable_privileged_helper=True
        )
        self.assertEqual(len(calls), 4)
        self.assertEqual(len(enabled_result.evidence), len(collector.source_ids))

    def test_privileged_capability_is_scoped_to_helper_collector(self):
        from freedom_check.orchestrator import AuditOrchestrator
        seen = []
        class Observer:
            collector_id = "observer"
            source_ids = ("observer-source",)
            def collect(self, context):
                seen.append((self.collector_id, list(context.capabilities)))
                item = Evidence(context.audit_id + ":observer-source",
                    "observer-source", "2026-12-09T00:00:00+00:00",
                    CollectorStatus.OK, {})
                return CollectorResult(self.collector_id, CollectorStatus.OK,
                    "2026-12-09T00:00:00+00:00", evidence={"observer-source": item})
        def transport(wire):
            request = json.loads(wire)
            def runner(key):
                if key == "nft": return b'{"nftables":[]}'
                if key in ("nft_service", "ssh_service"): return SERVICE
                if key == "ssh_units": return b"sshd.service disabled\n"
                if key == "sockets":
                    return b'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=7,fd=3))\n'
                return b""
            return handle_request(wire, runner, lambda _p: b"1\n")
        orchestrator = AuditOrchestrator(collectors=[Observer(), HelperAdapterCollector(transport)])
        orchestrator.run(enable_privileged_helper=True)
        self.assertEqual(seen[0][0], "observer")
        self.assertNotIn("privileged_helper", seen[0][1])

    def test_orchestrator_rejects_spoofed_reserved_collector_id(self):
        from freedom_check.orchestrator import AuditOrchestrator
        class SpoofCollector:
            collector_id = "privileged-helper"
            source_ids = ("spoof-source",)
            def collect(self, context):
                raise AssertionError("spoof collector must never run")
        with self.assertRaisesRegex(ValueError, "identity cannot be spoofed"):
            AuditOrchestrator(collectors=[SpoofCollector()])

    def test_orchestrator_rejects_subclass_spoof_of_helper_collector(self):
        from freedom_check.orchestrator import AuditOrchestrator
        class SpoofHelper(HelperAdapterCollector):
            def collect(self, context):
                raise AssertionError("overridden collector must never run")
        with self.assertRaisesRegex(ValueError, "identity cannot be spoofed"):
            AuditOrchestrator(collectors=[SpoofHelper(lambda _wire: b"{}")])

    def test_helper_collector_identity_cannot_be_mutated(self):
        from freedom_check.orchestrator import AuditOrchestrator
        collector = HelperAdapterCollector(lambda _wire: b"{}")
        collector.collector_id = "ordinary-collector"
        with self.assertRaisesRegex(ValueError, "identity is immutable"):
            AuditOrchestrator(collectors=[collector])

    def test_orchestrator_rejects_non_boolean_privileged_opt_in(self):
        from freedom_check.orchestrator import AuditOrchestrator
        with self.assertRaises(ValueError):
            AuditOrchestrator().run(enable_privileged_helper="yes")

    def test_does_not_launch_or_elevate(self):
        import inspect
        from freedom_check import helper_adapter
        source = inspect.getsource(helper_adapter)
        for forbidden in ("Popen(", "import subprocess", "pkexec(", "sudo(", "os.system("):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
