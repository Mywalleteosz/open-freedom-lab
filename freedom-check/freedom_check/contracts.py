"""Typed, dependency-free data contracts for Freedom Check.

These models validate structure only. They do not collect evidence, execute
commands, evaluate rules, access storage, or perform network operations.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
from datetime import datetime


class ValueEnum(str, Enum):
    """String enum compatible with JSON-friendly values."""


class FindingStatus(ValueEnum):
    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class Severity(ValueEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(ValueEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class CollectorStatus(ValueEnum):
    OK = "ok"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    NOT_APPLICABLE = "not_applicable"
    TIMEOUT = "timeout"
    LIMIT_EXCEEDED = "limit_exceeded"
    ERROR = "error"


class AuditStatus(ValueEnum):
    PASS = "pass"
    FAIL = "fail"
    PARTIAL = "partial"
    ERROR = "error"


def _non_empty(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be a non-empty string".format(field_name))


def _timestamp(value: str, field_name: str) -> None:
    _non_empty(value, field_name)
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("{} must be an ISO-8601 timestamp".format(field_name))


def _enum_value(value: Any, enum_type: Any, field_name: str) -> None:
    if not isinstance(value, enum_type):
        try:
            enum_type(value)
        except (TypeError, ValueError):
            raise ValueError("{} has an unsupported value".format(field_name))


@dataclass
class Evidence:
    """Sanitized observation from an explicitly allowed source."""

    evidence_id: str
    source_id: str
    collected_at: str
    status: CollectorStatus
    data: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        _non_empty(self.evidence_id, "evidence_id")
        _non_empty(self.source_id, "source_id")
        _timestamp(self.collected_at, "collected_at")
        _enum_value(self.status, CollectorStatus, "status")
        if not isinstance(self.data, dict):
            raise ValueError("data must be a dictionary")
        if not isinstance(self.warnings, list):
            raise ValueError("warnings must be a list")


@dataclass
class Finding:
    """Rule evaluation result. It must reference evidence by identifier."""

    rule_id: str
    rule_version: str
    title: str
    status: FindingStatus
    severity: Severity
    confidence: Confidence
    summary: str
    evidence_ids: List[str] = field(default_factory=list)
    reason: Optional[str] = None

    def __post_init__(self) -> None:
        for name in ("rule_id", "rule_version", "title", "summary"):
            _non_empty(getattr(self, name), name)
        _enum_value(self.status, FindingStatus, "status")
        _enum_value(self.severity, Severity, "severity")
        _enum_value(self.confidence, Confidence, "confidence")
        if not isinstance(self.evidence_ids, list):
            raise ValueError("evidence_ids must be a list")
        for evidence_id in self.evidence_ids:
            _non_empty(evidence_id, "evidence_id")
        if self.reason is not None and not isinstance(self.reason, str):
            raise ValueError("reason must be a string or None")


@dataclass
class CollectorContext:
    """Constrained inputs passed to a collector; never an arbitrary command."""

    audit_id: str
    profile_id: str
    depth: str
    platform: str
    allowed_sources: List[str]
    limits: Dict[str, int]
    capabilities: List[str]
    started_at: str
    requested_sources: List[str] = None

    def __post_init__(self) -> None:
        for name in ("audit_id", "profile_id", "depth", "platform"):
            _non_empty(getattr(self, name), name)
        _timestamp(self.started_at, "started_at")
        if not isinstance(self.allowed_sources, list):
            raise ValueError("allowed_sources must be a list")
        if self.requested_sources is not None:
            if not isinstance(self.requested_sources, list):
                raise ValueError("requested_sources must be a list or None")
            for source in self.requested_sources:
                _non_empty(source, "requested source")
            if len(set(self.requested_sources)) != len(self.requested_sources):
                raise ValueError("requested_sources must not contain duplicates")
            if not set(self.requested_sources).issubset(set(self.allowed_sources)):
                raise ValueError("requested_sources must be allowlisted")
        if not isinstance(self.capabilities, list):
            raise ValueError("capabilities must be a list")
        if not isinstance(self.limits, dict):
            raise ValueError("limits must be a dictionary")
        for key, value in self.limits.items():
            _non_empty(key, "limit name")
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError("limit values must be non-negative integers")


@dataclass
class CollectorResult:
    """Output from a collector; it does not contain PASS/FAIL decisions."""

    collector_id: str
    status: CollectorStatus
    collected_at: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    error_codes: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    duration_ms: int = 0
    truncated: bool = False

    def __post_init__(self) -> None:
        _non_empty(self.collector_id, "collector_id")
        _timestamp(self.collected_at, "collected_at")
        _enum_value(self.status, CollectorStatus, "status")
        if not isinstance(self.evidence, dict):
            raise ValueError("evidence must be a dictionary")
        if not isinstance(self.error_codes, list):
            raise ValueError("error_codes must be a list")
        if not isinstance(self.warnings, list):
            raise ValueError("warnings must be a list")
        if not isinstance(self.duration_ms, int) or isinstance(self.duration_ms, bool) or self.duration_ms < 0:
            raise ValueError("duration_ms must be a non-negative integer")
        if not isinstance(self.truncated, bool):
            raise ValueError("truncated must be a boolean")


@dataclass
class Rule:
    """Declarative rule metadata; evaluation logic lives elsewhere."""

    rule_id: str
    version: str
    title: str
    category: str
    description: str
    default_severity: Severity
    required_sources: List[str] = field(default_factory=list)
    supported_platforms: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        for name in ("rule_id", "version", "title", "category", "description"):
            _non_empty(getattr(self, name), name)
        _enum_value(self.default_severity, Severity, "default_severity")
        if not isinstance(self.required_sources, list):
            raise ValueError("required_sources must be a list")
        if not isinstance(self.supported_platforms, list):
            raise ValueError("supported_platforms must be a list")


@dataclass
class AuditResult:
    """Aggregated result for one audit execution."""

    audit_id: str
    profile_id: str
    depth: str
    started_at: str
    finished_at: str
    status: AuditStatus
    findings: List[Finding] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        for name in ("audit_id", "profile_id", "depth"):
            _non_empty(getattr(self, name), name)
        _timestamp(self.started_at, "started_at")
        _timestamp(self.finished_at, "finished_at")
        _enum_value(self.status, AuditStatus, "status")
        if not isinstance(self.findings, list):
            raise ValueError("findings must be a list")
        if not all(isinstance(item, Finding) for item in self.findings):
            raise ValueError("findings must contain Finding instances")
        if not isinstance(self.warnings, list):
            raise ValueError("warnings must be a list")
