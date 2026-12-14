"""Unit tests for Freedom Check core contracts (standard library only)."""
import unittest

from freedom_check.contracts import (
    AuditResult,
    AuditStatus,
    CollectorContext,
    CollectorResult,
    CollectorStatus,
    Confidence,
    Evidence,
    Finding,
    FindingStatus,
    Rule,
    Severity,
)


STAMP = "2026-12-09T12:00:00+00:00"


class ContractTests(unittest.TestCase):
    def test_evidence_accepts_sanitized_mapping(self):
        item = Evidence("ev-1", "os-release", STAMP, CollectorStatus.OK, {"id": "altlinux"})
        self.assertEqual(item.status, CollectorStatus.OK)

    def test_evidence_rejects_invalid_timestamp(self):
        with self.assertRaises(ValueError):
            Evidence("ev-1", "os-release", "yesterday", CollectorStatus.OK)

    def test_evidence_rejects_non_mapping_data(self):
        with self.assertRaises(ValueError):
            Evidence("ev-1", "os-release", STAMP, CollectorStatus.OK, [])  # type: ignore[arg-type]

    def test_finding_accepts_unknown(self):
        item = Finding(
            "FW-005", "1.0", "Firewall state", FindingStatus.UNKNOWN,
            Severity.MEDIUM, Confidence.LOW, "Firewall state could not be verified.",
            reason="No supported firewall inspection utility was found.",
        )
        self.assertEqual(item.status, FindingStatus.UNKNOWN)

    def test_finding_rejects_unknown_status_spelling(self):
        with self.assertRaises(ValueError):
            Finding(
                "FW-005", "1.0", "Firewall", "not_checked",
                Severity.MEDIUM, Confidence.LOW, "Unknown",
            )  # type: ignore[arg-type]

    def test_finding_rejects_empty_evidence_identifier(self):
        with self.assertRaises(ValueError):
            Finding(
                "FW-005", "1.0", "Firewall", FindingStatus.UNKNOWN,
                Severity.MEDIUM, Confidence.LOW, "Unknown", [""],
            )

    def test_collector_context_rejects_negative_limit(self):
        with self.assertRaises(ValueError):
            CollectorContext(
                "audit-1", "desktop", "balanced", "linux", [],
                {"timeout_seconds": -1}, [], STAMP,
            )

    def test_collector_result_rejects_negative_duration(self):
        with self.assertRaises(ValueError):
            CollectorResult("network", CollectorStatus.ERROR, STAMP, duration_ms=-1)

    def test_collector_result_has_no_finding_status_field(self):
        item = CollectorResult("network", CollectorStatus.PARTIAL, STAMP)
        self.assertFalse(hasattr(item, "finding_status"))

    def test_rule_requires_non_empty_metadata(self):
        with self.assertRaises(ValueError):
            Rule("", "1.0", "Title", "security", "Description", Severity.LOW)

    def test_audit_result_requires_finding_instances(self):
        with self.assertRaises(ValueError):
            AuditResult(
                "audit-1", "desktop", "balanced", STAMP, STAMP,
                AuditStatus.PASS, findings=["not-a-finding"],
            )  # type: ignore[list-item]

    def test_audit_result_accepts_valid_finding(self):
        finding = Finding(
            "NW-005", "1.0", "TCP listeners", FindingStatus.PASS,
            Severity.INFO, Confidence.HIGH, "Listener inventory completed.",
        )
        result = AuditResult(
            "audit-1", "desktop", "balanced", STAMP, STAMP,
            AuditStatus.PASS, findings=[finding],
        )
        self.assertEqual(result.findings[0].rule_id, "NW-005")


if __name__ == "__main__":
    unittest.main()
