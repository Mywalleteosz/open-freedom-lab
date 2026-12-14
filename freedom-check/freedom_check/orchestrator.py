"""Coordinates one bounded read-only audit without changing the host."""
import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List

from .collectors import (
    NetworkCollector, PrivacyCollector, SecurityCollector, SystemCollector,
)
from .contracts import (
    AuditResult, AuditStatus, CollectorContext, CollectorResult,
    CollectorStatus, Evidence,
)
from .rule_engine import RuleEngine
from .helper_adapter import HelperAdapterCollector
from .storage import SQLiteStorage


SUPPORTED_PROFILE = "desktop"
SUPPORTED_DEPTHS = ("balanced",)
MAX_AUDIT_SECONDS = 120
MAX_EVIDENCE_ITEMS = 500
MAX_EVIDENCE_BYTES = 64 * 1024


def _now():
    return datetime.now(timezone.utc).isoformat()


@dataclass
class OrchestrationResult:
    """Complete in-memory output of one audit execution."""

    audit: AuditResult
    evidence: List[Evidence] = field(default_factory=list)
    collectors: List[CollectorResult] = field(default_factory=list)
    persisted: bool = False


class AuditOrchestrator:
    """Run collectors independently, evaluate rules, and optionally persist.

    Persistence is opt-in per call. No audit is started at import time.
    """

    def __init__(self, collectors=None, rule_engine=None, storage=None,
                 max_duration_seconds=MAX_AUDIT_SECONDS):
        self.collectors = tuple(collectors or (
            SystemCollector(), SecurityCollector(),
            NetworkCollector(), PrivacyCollector(),
        ))
        if not self.collectors:
            raise ValueError("at least one collector is required")
        for item in self.collectors:
            if item.collector_id == HelperAdapterCollector.collector_id and type(item) is not HelperAdapterCollector:
                raise ValueError("reserved privileged Helper collector identity cannot be spoofed")
            if type(item) is HelperAdapterCollector and item.collector_id != HelperAdapterCollector.collector_id:
                raise ValueError("privileged Helper collector identity is immutable")
        collector_ids = [item.collector_id for item in self.collectors]
        if len(set(collector_ids)) != len(collector_ids):
            raise ValueError("collector identifiers must be unique")
        source_owners = {}
        for item in self.collectors:
            for source_id in item.source_ids:
                source_owners.setdefault(source_id, []).append(item)
        for owners in source_owners.values():
            if len(owners) <= 1:
                continue
            helper_owners = [owner for owner in owners
                             if type(owner) is HelperAdapterCollector]
            if len(owners) != 2 or len(helper_owners) != 1:
                raise ValueError("collector source identifiers must be unique")
        self.rule_engine = rule_engine or RuleEngine()
        self.storage = storage
        if not isinstance(max_duration_seconds, (int, float)) or isinstance(max_duration_seconds, bool):
            raise ValueError("max_duration_seconds must be numeric")
        if max_duration_seconds <= 0 or max_duration_seconds > MAX_AUDIT_SECONDS:
            raise ValueError("max_duration_seconds exceeds the audit limit")
        self.max_duration_seconds = float(max_duration_seconds)
        self._lock = threading.Lock()

    def run(self, profile_id=SUPPORTED_PROFILE, depth="balanced",
            rule_ids=None, save=False, enable_privileged_helper=False):
        """Execute one audit. Privileged Helper capability is explicit opt-in.

        This flag only grants a collector capability; it does not launch a
        process, request authentication, or perform privilege escalation.
        """
        if profile_id != SUPPORTED_PROFILE:
            raise ValueError("unsupported profile")
        if depth not in SUPPORTED_DEPTHS:
            raise ValueError("unsupported audit depth")
        if not isinstance(save, bool):
            raise ValueError("save must be a boolean")
        if not isinstance(enable_privileged_helper, bool):
            raise ValueError("enable_privileged_helper must be a boolean")
        if save and self.storage is None:
            raise ValueError("storage must be configured before saving")
        if not self._lock.acquire(False):
            raise RuntimeError("an audit is already running on this instance")

        started_at = _now()
        started_clock = time.monotonic()
        audit_id = str(uuid.uuid4())
        evidence_by_source = {}
        helper_evidence_sources = set()
        privileged_evidence_sources = set()
        collector_results = []
        warnings = []
        try:
            # Helper may intentionally overlap ordinary collectors. Keep the
            # allowlist unique while retaining the explicit helper capability gate.
            allowed_sources = list(dict.fromkeys(
                source_id for collector in self.collectors
                for source_id in collector.source_ids
            ))

            requested_sources = None
            selected_rule_ids = rule_ids
            selection_error = False

            if rule_ids is not None:
                try:
                    selected_rule_ids = tuple(rule_ids)
                    if len(set(selected_rule_ids)) != len(selected_rule_ids):
                        raise ValueError("duplicate requested rule identifiers")

                    requested_sources = sorted({
                        source
                        for rule_id in selected_rule_ids
                        for source in self.rule_engine.registry.get(rule_id).rule.required_sources
                    })
                except Exception:
                    # Invalid selections must never trigger a full evidence collection.
                    requested_sources = []
                    selection_error = True

            context = CollectorContext(
                audit_id=audit_id,
                profile_id=profile_id,
                depth=depth,
                platform="linux",
                allowed_sources=list(allowed_sources),
                limits={
                    "audit_seconds": int(self.max_duration_seconds),
                    "collector_seconds": 15,
                    "source_seconds": 5,
                    "evidence_items": 500,
                    "evidence_bytes": 65536,
                    "source_bytes": 16384,
                },
                capabilities=["read_only", "local_only"],
                started_at=started_at,
                requested_sources=requested_sources,
            )

            for collector in self.collectors:
                if selection_error:
                    break
                if (requested_sources is not None
                        and not set(collector.source_ids).intersection(requested_sources)):
                    continue
                if time.monotonic() - started_clock >= self.max_duration_seconds:
                    warnings.append("Audit time limit reached; remaining collectors were skipped.")
                    break
                collector_context = context
                if (enable_privileged_helper
                        and type(collector) is HelperAdapterCollector
                        and collector.collector_id == HelperAdapterCollector.collector_id):
                    collector_context = CollectorContext(
                        audit_id=context.audit_id, profile_id=context.profile_id,
                        depth=context.depth, platform=context.platform,
                        allowed_sources=list(context.allowed_sources),
                        limits=dict(context.limits),
                        capabilities=context.capabilities + ["privileged_helper"],
                        started_at=context.started_at,
                        requested_sources=(list(context.requested_sources)
                                           if context.requested_sources is not None else None),
                    )
                try:
                    result = collector.collect(collector_context)
                    if not isinstance(result, CollectorResult):
                        raise TypeError("collector returned an invalid result")
                except Exception:
                    warnings.append("Collector {} failed; details suppressed.".format(
                        collector.collector_id
                    ))
                    result = self._failed_collector(collector, collector_context)
                collector_results.append(result)
                warnings.extend(
                    "Collector {}: {}".format(collector.collector_id, item)
                    for item in result.warnings
                )
                for source_id, item in result.evidence.items():
                    if not isinstance(item, Evidence):
                        warnings.append("Collector {} returned invalid evidence.".format(
                            collector.collector_id
                        ))
                        continue
                    if (item.source_id != source_id or source_id not in collector.source_ids
                            or (requested_sources is not None and source_id not in requested_sources)):
                        warnings.append("Collector {} returned mismatched or unapproved evidence.".format(
                            collector.collector_id
                        ))
                        continue
                    try:
                        encoded = json.dumps(
                            item.data, ensure_ascii=False, separators=(",", ":")
                        ).encode("utf-8")
                    except (TypeError, ValueError):
                        warnings.append("Non-serializable evidence rejected: " + source_id)
                        item = self._invalid_evidence(context, source_id, "DATA_PARSE_ERROR")
                    else:
                        if len(encoded) > MAX_EVIDENCE_BYTES:
                            warnings.append("Oversized evidence rejected: " + source_id)
                            item = self._invalid_evidence(context, source_id, "OUTPUT_LIMIT_EXCEEDED")
                    is_enabled_helper = (
                        enable_privileged_helper
                        and type(collector) is HelperAdapterCollector
                        and collector.collector_id == HelperAdapterCollector.collector_id
                    )
                    if source_id in evidence_by_source:
                        if is_enabled_helper:
                            helper_evidence_sources.add(source_id)
                            if item.status in (CollectorStatus.OK, CollectorStatus.PARTIAL):
                                # Explicitly enabled Helper evidence takes precedence
                                # only when usable; otherwise retain ordinary fallback.
                                evidence_by_source[source_id] = item
                                privileged_evidence_sources.add(source_id)
                                continue
                            warnings.append(
                                "Privileged Helper evidence unavailable; ordinary evidence retained: "
                                + source_id
                            )
                        elif source_id in privileged_evidence_sources:
                            warnings.append(
                                "Ordinary evidence ignored; privileged Helper evidence selected: "
                                + source_id
                            )
                        elif source_id in helper_evidence_sources:
                            # Helper ran first but could not supply usable evidence.
                            evidence_by_source[source_id] = item
                            warnings.append(
                                "Ordinary evidence selected as privileged Helper fallback: "
                                + source_id
                            )
                        else:
                            warnings.append("Duplicate evidence source ignored: " + source_id)
                        continue
                    if len(evidence_by_source) >= MAX_EVIDENCE_ITEMS:
                        warnings.append("Evidence item limit reached; additional evidence ignored.")
                        continue
                    evidence_by_source[source_id] = item
                    if is_enabled_helper:
                        helper_evidence_sources.add(source_id)
                        if item.status in (CollectorStatus.OK, CollectorStatus.PARTIAL):
                            privileged_evidence_sources.add(source_id)

            evidence = list(evidence_by_source.values())
            if not evidence:
                audit = AuditResult(
                    audit_id, profile_id, depth, started_at, _now(),
                    AuditStatus.ERROR, findings=[],
                    warnings=warnings + [
                        "Rule selection is invalid; no evidence was collected."
                        if selection_error else "No evidence was collected."
                    ],
                )
                output = OrchestrationResult(audit, evidence, collector_results, False)
                if save:
                    self.storage.save_audit(audit, evidence)
                    output.persisted = True
                return output

            if time.monotonic() - started_clock >= self.max_duration_seconds:
                warnings.append("Audit time limit reached before rule evaluation.")

            try:
                findings = self.rule_engine.evaluate(
                    evidence, context={"platform": "linux"}, rule_ids=selected_rule_ids
                )
                status = self.rule_engine.aggregate(findings)
            except Exception:
                findings = []
                status = AuditStatus.ERROR
                warnings.append("Rule evaluation failed; details suppressed.")

            audit = AuditResult(
                audit_id=audit_id, profile_id=profile_id, depth=depth,
                started_at=started_at, finished_at=_now(), status=status,
                findings=findings, warnings=warnings,
            )
            output = OrchestrationResult(
                audit=audit, evidence=evidence,
                collectors=collector_results, persisted=False,
            )
            if save:
                self.storage.save_audit(audit, evidence)
                output.persisted = True
            return output
        finally:
            self._lock.release()

    @staticmethod
    def _invalid_evidence(context, source_id, error_code):
        return Evidence(
            evidence_id="{}:{}".format(context.audit_id, source_id),
            source_id=source_id, collected_at=_now(),
            status=CollectorStatus.LIMIT_EXCEEDED if error_code == "OUTPUT_LIMIT_EXCEEDED"
            else CollectorStatus.ERROR,
            data={}, warnings=[error_code],
        )

    @staticmethod
    def _failed_collector(collector, context):
        """Represent collector exceptions as unavailable evidence, not PASS."""
        evidence = {}
        selected_sources = collector.source_ids
        if context.requested_sources is not None:
            requested = set(context.requested_sources)
            selected_sources = tuple(source for source in selected_sources if source in requested)
        for source_id in selected_sources:
            evidence[source_id] = Evidence(
                evidence_id="{}:{}".format(context.audit_id, source_id),
                source_id=source_id, collected_at=_now(),
                status=CollectorStatus.ERROR, data={},
                warnings=["COLLECTOR_INTERNAL_ERROR"],
            )
        return CollectorResult(
            collector_id=collector.collector_id,
            status=CollectorStatus.ERROR, collected_at=_now(),
            evidence=evidence,
            error_codes=["COLLECTOR_INTERNAL_ERROR"],
            warnings=["Collector failed; internal details suppressed."],
        )
