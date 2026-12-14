"""Deterministic, side-effect-free rule catalog, evaluation and aggregation."""
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .contracts import (
    AuditStatus, Confidence, Evidence, Finding, FindingStatus, Rule, Severity,
)
from .rule_evaluators import evaluator_for


@dataclass(frozen=True)
class Evaluation:
    status: FindingStatus
    summary: str
    confidence: Confidence
    reason: Optional[str] = None

    def __post_init__(self):
        if not isinstance(self.status, FindingStatus):
            raise ValueError("status must be a FindingStatus")
        if not isinstance(self.confidence, Confidence):
            raise ValueError("confidence must be a Confidence")
        if not isinstance(self.summary, str) or not self.summary.strip():
            raise ValueError("summary must be non-empty")
        if self.reason is not None and not isinstance(self.reason, str):
            raise ValueError("reason must be a string or None")


Evaluator = Callable[[Rule, Sequence[Evidence], Mapping[str, str]], Evaluation]


@dataclass(frozen=True)
class RuleDefinition:
    rule: Rule
    evaluator: Optional[Evaluator] = None


def _rule(rule_id, title, category, source, severity=Severity.MEDIUM, description=None):
    return Rule(
        rule_id=rule_id, version="1.0", title=title, category=category,
        description=description or title,
        default_severity=severity,
        required_sources=list(source) if isinstance(source, (tuple, list)) else [source],
        supported_platforms=["linux"],
    )


def build_default_catalog():
    """Return the fixed v1.0 catalog with conservative, evidence-bound evaluators."""
    rows = [
        ("FW-001", "Operating system metadata", "security", "os-release", Severity.INFO),
        ("FW-002", "Security update metadata", "security", "package-metadata", Severity.MEDIUM),
        ("FW-003", "Active services", "security", "systemd-active", Severity.MEDIUM),
        ("FW-004", "Enabled services", "security", "systemd-enabled", Severity.MEDIUM),
        ("FW-005", "Firewall configuration", "security", ("firewall-state", "firewall-service-state"), Severity.HIGH),
        ("FW-006", "System users", "security", "passwd-metadata", Severity.MEDIUM),
        ("FW-007", "Sudo configuration metadata", "security", "sudo-metadata", Severity.HIGH),
        ("FW-008", "Critical file permissions", "security", "critical-permissions", Severity.HIGH),
        ("FW-009", "SSH configuration", "security", "ssh-metadata", Severity.HIGH),
        ("FW-010", "SUID/SGID inventory", "security", "suid-sgid", Severity.MEDIUM),
        ("FW-011", "Mounted filesystems", "security", "mounts", Severity.INFO),
        ("FW-012", "Kernel protection metadata", "security", "kernel-protections", Severity.MEDIUM),
        ("FW-013", "SMB server inventory", "security", "samba-metadata", Severity.MEDIUM),
        ("NW-001", "Network interfaces", "network", "ip-links", Severity.INFO),
        ("NW-002", "IP address metadata", "network", "ip-addresses", Severity.INFO),
        ("NW-003", "Routing table", "network", "routes", Severity.INFO),
        ("NW-004", "DNS configuration", "network", "dns-config", Severity.MEDIUM),
        ("NW-005", "TCP listeners", "network", "tcp-listeners", Severity.MEDIUM),
        ("NW-006", "UDP listeners", "network", "udp-listeners", Severity.MEDIUM),
        ("NW-007", "Active connections", "network", "connections", Severity.INFO),
        ("NW-008", "Listening process metadata", "network", "listener-processes", Severity.MEDIUM),
        ("NW-009", "IPv6 configuration", "network", "ipv6-config", Severity.INFO),
        ("NW-010", "Proxy configuration metadata", "network", "proxy-metadata", Severity.INFO),
        ("NW-011", "VPN interface metadata", "network", "vpn-interfaces", Severity.INFO),
        ("NW-012", "Local network services", "network", "local-services", Severity.MEDIUM),
        ("PR-001", "Home directory inventory", "privacy", "home-inventory", Severity.INFO),
        ("PR-002", "Home directory permissions", "privacy", "home-permissions", Severity.MEDIUM),
        ("PR-003", "Environment variable names", "privacy", "environment-names", Severity.INFO),
        ("PR-004", "Sensitive file metadata", "privacy", "sensitive-file-metadata", Severity.MEDIUM),
        ("PR-005", "Shell history metadata", "privacy", "history-metadata", Severity.INFO),
        ("PR-006", "System log configuration", "privacy", "log-config", Severity.INFO),
        ("PR-007", "Telemetry configuration metadata", "privacy", "telemetry-metadata", Severity.INFO),
        ("PR-008", "XDG autostart metadata", "privacy", "autostart-metadata", Severity.MEDIUM),
        ("PR-009", "Temporary directory permissions", "privacy", "temp-permissions", Severity.MEDIUM),
        ("PR-010", "Removable media mounts", "privacy", "removable-mounts", Severity.INFO),
        ("PR-011", "Remote filesystem mounts", "privacy", "remote-mounts", Severity.INFO),
        ("PR-012", "Log retention settings", "privacy", "log-retention", Severity.INFO),
    ]
    return tuple(
        RuleDefinition(_rule(*row), evaluator_for(row[0])) for row in rows
    )


class RuleRegistry:
    def __init__(self, definitions):
        items = tuple(definitions)
        by_id = {}
        for definition in items:
            if not isinstance(definition, RuleDefinition):
                raise TypeError("catalog entries must be RuleDefinition instances")
            rule_id = definition.rule.rule_id
            if rule_id in by_id:
                raise ValueError("duplicate rule identifier: " + rule_id)
            by_id[rule_id] = definition
        self._definitions = by_id

    def ids(self):
        return tuple(sorted(self._definitions))

    def get(self, rule_id):
        try:
            return self._definitions[rule_id]
        except KeyError:
            raise KeyError("unknown rule identifier: " + str(rule_id))

    def list(self, category=None):
        values = [self._definitions[key].rule for key in sorted(self._definitions)]
        if category is not None:
            values = [rule for rule in values if rule.category == category]
        return values


DEFAULT_REGISTRY = RuleRegistry(build_default_catalog())


def _unknown(rule, evidence, reason):
    return Finding(
        rule.rule_id, rule.version, rule.title, FindingStatus.UNKNOWN,
        rule.default_severity, Confidence.LOW,
        "The rule could not be evaluated with sufficient evidence.",
        [item.evidence_id for item in evidence], reason,
    )


def evaluate_rule(definition, evidence, context=None):
    """Evaluate one rule; missing/partial evidence never becomes PASS."""
    if not isinstance(definition, RuleDefinition):
        raise TypeError("definition must be a RuleDefinition")
    items = tuple(evidence)
    if not all(isinstance(item, Evidence) for item in items):
        raise TypeError("evidence must contain Evidence instances")
    context = context or {}
    if not isinstance(context, Mapping):
        raise TypeError("context must be a mapping")
    rule = definition.rule

    if rule.supported_platforms and context.get("platform", "linux") not in rule.supported_platforms:
        return Finding(
            rule.rule_id, rule.version, rule.title, FindingStatus.NOT_APPLICABLE,
            rule.default_severity, Confidence.HIGH,
            "This rule does not apply to the selected platform.",
            [], "Unsupported platform: " + str(context.get("platform")),
        )

    by_source = {}
    for item in items:
        by_source.setdefault(item.source_id, []).append(item)
    missing = [source for source in rule.required_sources if source not in by_source]
    if missing:
        return _unknown(rule, items, "Required evidence source missing: " + ", ".join(missing))

    selected = tuple(item for source in rule.required_sources for item in by_source[source])
    unusable = [item for item in selected if item.status.value != "ok"]
    if unusable:
        states = sorted(set(item.status.value for item in unusable))
        return _unknown(rule, selected, "Evidence is incomplete or unavailable: " + ", ".join(states))

    if definition.evaluator is None:
        return _unknown(rule, selected, "No rule-specific evaluator is implemented yet.")

    try:
        outcome = definition.evaluator(rule, selected, context)
    except Exception:
        return _unknown(rule, selected, "Rule evaluator failed; details were suppressed.")
    if not isinstance(outcome, Evaluation):
        return _unknown(rule, selected, "Rule evaluator returned an invalid result.")
    return Finding(
        rule.rule_id, rule.version, rule.title, outcome.status,
        rule.default_severity, outcome.confidence, outcome.summary,
        [item.evidence_id for item in selected], outcome.reason,
    )


def aggregate_findings(findings):
    """Aggregate according to the project policy; empty input is ERROR."""
    items = list(findings)
    if not items:
        return AuditStatus.ERROR
    if not all(isinstance(item, Finding) for item in items):
        raise TypeError("findings must contain Finding instances")
    if len({item.rule_id for item in items}) != len(items):
        raise ValueError("duplicate finding rule identifiers")
    statuses = {item.status for item in items}
    if FindingStatus.FAIL in statuses:
        return AuditStatus.FAIL
    if FindingStatus.UNKNOWN in statuses:
        return AuditStatus.PARTIAL
    if statuses.issubset({FindingStatus.PASS, FindingStatus.NOT_APPLICABLE}):
        return AuditStatus.PASS
    return AuditStatus.ERROR


class RuleEngine:
    def __init__(self, registry=DEFAULT_REGISTRY):
        if not isinstance(registry, RuleRegistry):
            raise TypeError("registry must be a RuleRegistry")
        self.registry = registry

    def evaluate(self, evidence, context=None, rule_ids=None):
        items = tuple(evidence)
        if not all(isinstance(item, Evidence) for item in items):
            raise TypeError("evidence must contain Evidence instances")
        selected_ids = self.registry.ids() if rule_ids is None else tuple(rule_ids)
        if len(set(selected_ids)) != len(selected_ids):
            raise ValueError("duplicate requested rule identifiers")
        findings = []
        for rule_id in selected_ids:
            definition = self.registry.get(rule_id)
            findings.append(evaluate_rule(definition, items, context))
        return findings

    def aggregate(self, findings):
        return aggregate_findings(findings)
