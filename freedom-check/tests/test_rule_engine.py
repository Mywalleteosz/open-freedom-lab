"""Tests for catalog integrity, evidence semantics and aggregation."""
import unittest

from freedom_check.contracts import (
    AuditStatus, CollectorStatus, Confidence, Evidence, Finding,
    FindingStatus, Rule, Severity,
)
from freedom_check.rule_engine import (
    DEFAULT_REGISTRY, Evaluation, RuleDefinition, RuleEngine, RuleRegistry,
    aggregate_findings, evaluate_rule,
)


STAMP = "2026-12-09T12:00:00+00:00"


def evidence(source="os-release", status=CollectorStatus.OK, data=None):
    return Evidence("ev-" + source, source, STAMP, status, data or {})


def finding(rule_id, status):
    return Finding(
        rule_id, "1.0", rule_id, status, Severity.INFO, Confidence.HIGH,
        "test result",
    )


class RuleCatalogTests(unittest.TestCase):
    def test_catalog_has_exactly_37_unique_rules(self):
        self.assertEqual(len(DEFAULT_REGISTRY.ids()), 37)
        self.assertEqual(len(set(DEFAULT_REGISTRY.ids())), 37)

    def test_catalog_contains_all_three_categories(self):
        rules = DEFAULT_REGISTRY.list()
        self.assertEqual({rule.category for rule in rules}, {"security", "network", "privacy"})

    def test_catalog_has_expected_id_ranges(self):
        ids = set(DEFAULT_REGISTRY.ids())
        self.assertEqual(sum(item.startswith("FW-") for item in ids), 13)
        self.assertEqual(sum(item.startswith("NW-") for item in ids), 12)
        self.assertEqual(sum(item.startswith("PR-") for item in ids), 12)

    def test_duplicate_rule_id_rejected(self):
        rule = DEFAULT_REGISTRY.get("FW-001").rule
        with self.assertRaises(ValueError):
            RuleRegistry((RuleDefinition(rule), RuleDefinition(rule)))

    def test_unknown_rule_rejected(self):
        with self.assertRaises(KeyError):
            DEFAULT_REGISTRY.get("XX-999")

    def test_category_filter(self):
        self.assertEqual(len(DEFAULT_REGISTRY.list("network")), 12)


class RuleEvaluationTests(unittest.TestCase):
    def test_missing_evidence_is_unknown(self):
        result = evaluate_rule(DEFAULT_REGISTRY.get("FW-001"), [])
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_partial_evidence_is_unknown(self):
        result = evaluate_rule(
            DEFAULT_REGISTRY.get("FW-001"),
            [evidence(status=CollectorStatus.PARTIAL)],
        )
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_unavailable_evidence_is_unknown(self):
        result = evaluate_rule(
            DEFAULT_REGISTRY.get("FW-001"),
            [evidence(status=CollectorStatus.UNAVAILABLE)],
        )
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_implemented_catalog_rule_stays_unknown_without_required_fields(self):
        result = evaluate_rule(DEFAULT_REGISTRY.get("FW-001"), [evidence()])
        self.assertEqual(result.status, FindingStatus.UNKNOWN)
        self.assertIn("OS release metadata", result.reason)

    def test_unsupported_platform_is_not_applicable(self):
        result = evaluate_rule(
            DEFAULT_REGISTRY.get("FW-001"), [], {"platform": "windows"}
        )
        self.assertEqual(result.status, FindingStatus.NOT_APPLICABLE)

    def test_custom_evaluator_can_return_fail(self):
        rule = DEFAULT_REGISTRY.get("FW-001").rule
        definition = RuleDefinition(
            rule, lambda r, e, c: Evaluation(
                FindingStatus.FAIL, "A tested condition failed.", Confidence.HIGH
            )
        )
        result = evaluate_rule(definition, [evidence()])
        self.assertEqual(result.status, FindingStatus.FAIL)
        self.assertEqual(result.confidence, Confidence.HIGH)

    def test_custom_evaluator_invalid_return_becomes_unknown(self):
        definition = RuleDefinition(
            DEFAULT_REGISTRY.get("FW-001").rule,
            lambda r, e, c: "pass",
        )
        result = evaluate_rule(definition, [evidence()])
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_evaluator_exception_is_suppressed_as_unknown(self):
        def broken(rule, items, context):
            raise RuntimeError("do not expose internal details")
        definition = RuleDefinition(DEFAULT_REGISTRY.get("FW-001").rule, broken)
        result = evaluate_rule(definition, [evidence()])
        self.assertEqual(result.status, FindingStatus.UNKNOWN)
        self.assertNotIn("internal details", result.summary)


class AggregationTests(unittest.TestCase):
    def test_empty_results_is_error(self):
        self.assertEqual(aggregate_findings([]), AuditStatus.ERROR)

    def test_any_fail_dominates_unknown(self):
        self.assertEqual(
            aggregate_findings([
                finding("FW-001", FindingStatus.UNKNOWN),
                finding("FW-002", FindingStatus.FAIL),
            ]),
            AuditStatus.FAIL,
        )

    def test_unknown_without_fail_is_partial(self):
        self.assertEqual(
            aggregate_findings([finding("FW-001", FindingStatus.UNKNOWN)]),
            AuditStatus.PARTIAL,
        )

    def test_all_pass_is_pass(self):
        self.assertEqual(
            aggregate_findings([finding("FW-001", FindingStatus.PASS)]),
            AuditStatus.PASS,
        )

    def test_pass_and_not_applicable_is_pass(self):
        self.assertEqual(
            aggregate_findings([
                finding("FW-001", FindingStatus.PASS),
                finding("FW-002", FindingStatus.NOT_APPLICABLE),
            ]),
            AuditStatus.PASS,
        )

    def test_duplicate_findings_rejected(self):
        with self.assertRaises(ValueError):
            aggregate_findings([
                finding("FW-001", FindingStatus.PASS),
                finding("FW-001", FindingStatus.FAIL),
            ])

    def test_engine_keeps_rules_unknown_when_required_evidence_is_missing(self):
        results = RuleEngine().evaluate([evidence()])
        self.assertEqual(len(results), 37)
        self.assertTrue(all(item.status == FindingStatus.UNKNOWN for item in results))

    def test_engine_rejects_duplicate_requested_ids(self):
        with self.assertRaises(ValueError):
            RuleEngine().evaluate([], rule_ids=["FW-001", "FW-001"])


if __name__ == "__main__":
    unittest.main()
