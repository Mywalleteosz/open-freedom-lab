"""Tests for orchestration using synthetic collectors only."""
import os
import tempfile
import unittest
from datetime import datetime, timezone

from freedom_check.contracts import (
    CollectorResult, CollectorStatus, Evidence,
)
from freedom_check.orchestrator import AuditOrchestrator
from freedom_check.rule_engine import DEFAULT_REGISTRY
from freedom_check.storage import SQLiteStorage


def now():
    return datetime.now(timezone.utc).isoformat()


class StubCollector:
    collector_id = "stub"
    source_ids = ("os-release",)

    def __init__(self, fail=False):
        self.fail = fail
        self.calls = 0

    def collect(self, context):
        self.calls += 1
        if self.fail:
            raise RuntimeError("sensitive internal exception")
        item = Evidence(
            context.audit_id + ":os-release", "os-release", now(),
            CollectorStatus.OK, {"ID": "fixture"},
        )
        return CollectorResult(
            self.collector_id, CollectorStatus.OK, now(),
            evidence={"os-release": item},
        )


class BrokenCollector:
    collector_id = "broken"
    source_ids = ("broken-source",)

    def collect(self, context):
        raise RuntimeError("must not leak")


class SyntheticCatalogCollector:
    collector_id = "synthetic-catalog"
    source_ids = tuple(sorted({
        source for definition in DEFAULT_REGISTRY.list()
        for source in definition.required_sources
    }))

    def __init__(self, omit=(), partial=()):
        self.omit = set(omit)
        self.partial = set(partial)

    def collect(self, context):
        evidence = {}
        for source_id in self.source_ids:
            if source_id in self.omit:
                continue
            data = {}
            if source_id == "os-release":
                data = {"NAME": "Synthetic Linux", "ID": "fixture", "VERSION_ID": "1"}
            elif source_id == "passwd-metadata":
                data = {"account_count": 3, "uid_zero_count": 2}
            status = CollectorStatus.PARTIAL if source_id in self.partial else CollectorStatus.OK
            evidence[source_id] = Evidence(
                context.audit_id + ":" + source_id, source_id, now(), status, data,
            )
        return CollectorResult(
            self.collector_id, CollectorStatus.OK, now(), evidence=evidence,
        )


class OrchestratorIntegrationTests(unittest.TestCase):
    def test_all_37_rules_flow_through_evidence_engine_and_aggregation(self):
        collector = SyntheticCatalogCollector()
        result = AuditOrchestrator(collectors=[collector]).run()
        findings = {item.rule_id: item for item in result.audit.findings}
        self.assertEqual(len(result.evidence), len(collector.source_ids))
        self.assertEqual(len(findings), 37)
        self.assertEqual(findings["FW-001"].status.value, "pass")
        self.assertEqual(findings["FW-006"].status.value, "fail")
        self.assertTrue(all(
            item.status.value == "unknown"
            for rule_id, item in findings.items()
            if rule_id not in ("FW-001", "FW-006")
        ))
        self.assertEqual(result.audit.status.value, "fail")
        self.assertFalse(result.persisted)

    def test_missing_and_partial_sources_never_become_pass(self):
        collector = SyntheticCatalogCollector(
            omit=("log-config",), partial=("telemetry-metadata",),
        )
        result = AuditOrchestrator(collectors=[collector]).run()
        findings = {item.rule_id: item for item in result.audit.findings}
        self.assertEqual(findings["PR-006"].status.value, "unknown")
        self.assertEqual(findings["PR-007"].status.value, "unknown")
        self.assertEqual(result.audit.status.value, "fail")

    def test_all_missing_sources_produce_error_not_false_pass(self):
        collector = SyntheticCatalogCollector(omit=SyntheticCatalogCollector.source_ids)
        result = AuditOrchestrator(collectors=[collector]).run()
        self.assertEqual(result.audit.status.value, "error")
        self.assertEqual(result.audit.findings, [])
        self.assertFalse(result.persisted)


class OrchestratorTests(unittest.TestCase):
    def test_runs_collector_and_evaluates_catalog(self):
        collector = StubCollector()
        result = AuditOrchestrator(collectors=[collector]).run()
        self.assertEqual(collector.calls, 1)
        self.assertEqual(result.audit.status.value, "partial")
        self.assertEqual(len(result.audit.findings), 37)
        self.assertEqual(len(result.evidence), 1)
        self.assertFalse(result.persisted)

    def test_collector_failure_does_not_abort_audit(self):
        good = StubCollector()
        broken = BrokenCollector()
        result = AuditOrchestrator(collectors=[good, broken]).run()
        self.assertEqual(good.calls, 1)
        self.assertEqual(len(result.collectors), 2)
        self.assertEqual(result.collectors[1].status, CollectorStatus.ERROR)
        self.assertEqual(result.audit.status.value, "partial")
        self.assertIn("broken-source", [item.source_id for item in result.evidence])
        self.assertNotIn("sensitive internal exception", repr(result))

    def test_no_storage_write_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            data_dir = os.path.join(directory, "data")
            os.mkdir(data_dir, 0o700)
            storage = SQLiteStorage(data_dir)
            db_path = storage.db_path
            os.unlink(db_path)
            result = AuditOrchestrator(
                collectors=[StubCollector()], storage=storage
            ).run()
            self.assertFalse(result.persisted)
            self.assertFalse(os.path.exists(db_path))

    def test_explicit_save_persists_audit_and_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            data_dir = os.path.join(directory, "data")
            os.mkdir(data_dir, 0o700)
            storage = SQLiteStorage(data_dir)
            result = AuditOrchestrator(
                collectors=[StubCollector()], storage=storage
            ).run(save=True)
            self.assertTrue(result.persisted)
            saved = storage.get_audit(result.audit.audit_id)
            self.assertIsNotNone(saved)
            self.assertEqual(len(saved["evidence"]), 1)
            self.assertEqual(len(saved["findings"]), 37)

    def test_save_without_storage_is_rejected_before_collection(self):
        collector = StubCollector()
        with self.assertRaises(ValueError):
            AuditOrchestrator(collectors=[collector]).run(save=True)
        self.assertEqual(collector.calls, 0)

    def test_unsupported_profile_and_depth_rejected(self):
        collector = StubCollector()
        orchestrator = AuditOrchestrator(collectors=[collector])
        with self.assertRaises(ValueError):
            orchestrator.run(profile_id="server")
        with self.assertRaises(ValueError):
            orchestrator.run(depth="deep")
        self.assertEqual(collector.calls, 0)

    def test_invalid_collector_source_mapping_is_ignored(self):
        class MismatchedCollector:
            collector_id = "mismatch"
            source_ids = ("expected",)

            def collect(self, context):
                item = Evidence("wrong-id", "wrong-source", now(), CollectorStatus.OK)
                return CollectorResult(
                    "mismatch", CollectorStatus.OK, now(),
                    evidence={"expected": item},
                )
        result = AuditOrchestrator(collectors=[MismatchedCollector()]).run()
        self.assertEqual(result.evidence, [])
        self.assertEqual(result.audit.status.value, "error")
        self.assertTrue(any("mismatched or unapproved evidence" in w for w in result.audit.warnings))

    def test_duplicate_collector_sources_rejected(self):
        class DuplicateCollector:
            collector_id = "duplicate"
            source_ids = ("same",)
            def collect(self, context):
                raise AssertionError("must not execute")
        one = DuplicateCollector()
        two = DuplicateCollector()
        two.collector_id = "duplicate-two"
        with self.assertRaises(ValueError):
            AuditOrchestrator(collectors=[one, two]).run()

    def test_oversized_evidence_is_replaced_with_limit_error(self):
        class LargeCollector:
            collector_id = "large"
            source_ids = ("os-release",)
            def collect(self, context):
                item = Evidence(
                    context.audit_id + ":os-release", "os-release", now(),
                    CollectorStatus.OK, {"payload": "x" * (70 * 1024)},
                )
                return CollectorResult(
                    "large", CollectorStatus.OK, now(),
                    evidence={"os-release": item},
                )
        result = AuditOrchestrator(collectors=[LargeCollector()]).run()
        self.assertEqual(result.evidence[0].status, CollectorStatus.LIMIT_EXCEEDED)
        self.assertEqual(result.evidence[0].data, {})

    def test_unapproved_source_is_rejected(self):
        class ExtraSourceCollector:
            collector_id = "extra"
            source_ids = ("os-release",)
            def collect(self, context):
                item = Evidence("bad", "not-allowed", now(), CollectorStatus.OK)
                return CollectorResult(
                    "extra", CollectorStatus.OK, now(),
                    evidence={"not-allowed": item},
                )
        result = AuditOrchestrator(collectors=[ExtraSourceCollector()]).run()
        self.assertEqual(result.evidence, [])
        self.assertEqual(result.audit.status.value, "error")
        self.assertTrue(any("unapproved evidence" in w for w in result.audit.warnings))

    def test_non_serializable_evidence_is_rejected_before_rule_engine(self):
        class NonSerializableCollector:
            collector_id = "non-serializable"
            source_ids = ("os-release",)
            def collect(self, context):
                item = Evidence(
                    context.audit_id + ":os-release", "os-release", now(),
                    CollectorStatus.OK, {"payload": object()},
                )
                return CollectorResult(
                    self.collector_id, CollectorStatus.OK, now(),
                    evidence={"os-release": item},
                )
        result = AuditOrchestrator(collectors=[NonSerializableCollector()]).run()
        self.assertEqual(result.evidence[0].status, CollectorStatus.ERROR)
        self.assertEqual(result.evidence[0].data, {})
        self.assertEqual(result.audit.status.value, "partial")
        self.assertTrue(any("Non-serializable evidence rejected" in item
                            for item in result.audit.warnings))

    def test_rule_selection_collects_only_required_source(self):
        class SourceCollector:
            def __init__(self, collector_id, source_id):
                self.collector_id = collector_id
                self.source_ids = (source_id,)
                self.calls = 0

            def collect(self, context):
                self.calls += 1
                source_id = self.source_ids[0]
                item = Evidence(
                    context.audit_id + ":" + source_id,
                    source_id, now(), CollectorStatus.OK, {},
                )
                return CollectorResult(
                    self.collector_id, CollectorStatus.OK, now(),
                    evidence={source_id: item},
                )

        samba = SourceCollector("samba", "samba-metadata")
        unrelated = SourceCollector("unrelated", "os-release")

        result = AuditOrchestrator(
            collectors=[unrelated, samba]
        ).run(rule_ids=["FW-013"])

        self.assertEqual(samba.calls, 1)
        self.assertEqual(unrelated.calls, 0)
        self.assertEqual(
            [item.source_id for item in result.evidence],
            ["samba-metadata"],
        )
        self.assertEqual(
            [item.rule_id for item in result.audit.findings],
            ["FW-013"],
        )

    def test_fw005_selection_collects_both_firewall_sources_only(self):
        class FirewallCollector:
            collector_id = "firewall"
            source_ids = ("firewall-state", "firewall-service-state")

            def __init__(self):
                self.calls = 0
                self.requested = None

            def collect(self, context):
                self.calls += 1
                self.requested = list(context.requested_sources)
                ruleset = {
                    "backend": "nftables", "ruleset_state": "present",
                    "tables": [{"family": "inet", "name": "filter"}],
                    "chains": [{"family": "inet", "table": "filter", "name": "input",
                                "type": "filter", "hook": "input", "policy": "drop"}],
                    "table_count": 1, "chain_count": 1,
                }
                service = {
                    "unit": "nftables.service",
                    "service": {"load_state": "loaded", "active_state": "active",
                                "sub_state": "running", "unit_file_state": "enabled"},
                }
                evidence = {}
                for source_id, data in (
                    ("firewall-state", ruleset),
                    ("firewall-service-state", service),
                ):
                    evidence[source_id] = Evidence(
                        context.audit_id + ":" + source_id, source_id, now(),
                        CollectorStatus.OK, data,
                    )
                return CollectorResult(self.collector_id, CollectorStatus.OK, now(),
                                       evidence=evidence)

        class UnrelatedCollector:
            collector_id = "unrelated"
            source_ids = ("os-release",)

            def __init__(self):
                self.calls = 0

            def collect(self, context):
                self.calls += 1
                raise AssertionError("unrelated collector must not run")

        firewall = FirewallCollector()
        unrelated = UnrelatedCollector()
        result = AuditOrchestrator(collectors=[unrelated, firewall]).run(
            rule_ids=["FW-005"]
        )
        self.assertEqual(firewall.calls, 1)
        self.assertEqual(unrelated.calls, 0)
        self.assertEqual(set(firewall.requested), {
            "firewall-state", "firewall-service-state",
        })
        self.assertEqual({item.source_id for item in result.evidence}, {
            "firewall-state", "firewall-service-state",
        })
        self.assertEqual([item.rule_id for item in result.audit.findings], ["FW-005"])
        self.assertEqual(result.audit.findings[0].status.value, "pass")

    def test_enabled_helper_precedence_and_unavailable_fallback(self):
        from freedom_check.helper_adapter import HelperAdapterCollector

        class OrdinaryFirewallCollector:
            collector_id = "ordinary-firewall"
            source_ids = ("firewall-state",)

            def collect(self, context):
                item = Evidence(
                    context.audit_id + ":firewall-state", "firewall-state", now(),
                    CollectorStatus.PARTIAL, {"origin": "ordinary"},
                )
                return CollectorResult(
                    self.collector_id, CollectorStatus.PARTIAL, now(),
                    evidence={"firewall-state": item},
                )

        helper = HelperAdapterCollector(lambda _wire: b"")

        def helper_collect(context):
            if "privileged_helper" not in context.capabilities:
                return CollectorResult(
                    helper.collector_id, CollectorStatus.UNAVAILABLE, now(), evidence={},
                )
            item = Evidence(
                context.audit_id + ":firewall-state", "firewall-state", now(),
                CollectorStatus.OK, {"origin": "helper"},
            )
            return CollectorResult(
                helper.collector_id, CollectorStatus.OK, now(),
                evidence={"firewall-state": item},
            )

        helper.collect = helper_collect
        orchestrator = AuditOrchestrator(
            collectors=[OrdinaryFirewallCollector(), helper]
        )

        default_result = orchestrator.run()
        self.assertEqual(default_result.evidence[0].data["origin"], "ordinary")

        enabled_result = orchestrator.run(enable_privileged_helper=True)
        self.assertEqual(enabled_result.evidence[0].data["origin"], "helper")
        self.assertEqual(enabled_result.evidence[0].status, CollectorStatus.OK)

        def unavailable_helper(context):
            item = Evidence(
                context.audit_id + ":firewall-state", "firewall-state", now(),
                CollectorStatus.UNAVAILABLE, {}, warnings=["HELPER_TIMEOUT"],
            )
            return CollectorResult(
                helper.collector_id, CollectorStatus.UNAVAILABLE, now(),
                evidence={"firewall-state": item},
            )

        helper.collect = unavailable_helper
        fallback_result = orchestrator.run(enable_privileged_helper=True)
        self.assertEqual(fallback_result.evidence[0].data["origin"], "ordinary")
        self.assertTrue(any("ordinary evidence retained" in warning
                            for warning in fallback_result.audit.warnings))

        reverse_order = AuditOrchestrator(
            collectors=[helper, OrdinaryFirewallCollector()]
        )
        reverse_fallback = reverse_order.run(enable_privileged_helper=True)
        self.assertEqual(reverse_fallback.evidence[0].data["origin"], "ordinary")
        self.assertTrue(any("Helper fallback" in warning
                            for warning in reverse_fallback.audit.warnings))

        helper.collect = helper_collect
        reverse_precedence = reverse_order.run(enable_privileged_helper=True)
        self.assertEqual(reverse_precedence.evidence[0].data["origin"], "helper")

    def test_invalid_or_empty_rule_selection_runs_no_collectors(self):
        selections = (
            ("unknown", ["FW-999"]),
            ("duplicate", ["FW-001", "FW-001"]),
            ("empty", []),
        )

        for label, rule_ids in selections:
            with self.subTest(selection=label):
                collector = StubCollector()
                result = AuditOrchestrator(
                    collectors=[collector]
                ).run(rule_ids=rule_ids)

                self.assertEqual(collector.calls, 0)
                self.assertEqual(result.evidence, [])
                self.assertEqual(result.audit.status.value, "error")
                self.assertEqual(result.audit.findings, [])

    def test_invalid_audit_limit_rejected(self):
        with self.assertRaises(ValueError):
            AuditOrchestrator(collectors=[StubCollector()], max_duration_seconds=121)


if __name__ == "__main__":
    unittest.main()
