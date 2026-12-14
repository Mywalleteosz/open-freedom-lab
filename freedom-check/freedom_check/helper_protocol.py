"""Strict, unprivileged IPC contract for the future Freedom Check Helper.

This module validates protocol messages only. It never executes commands,
performs privilege escalation, opens sockets, reads files, or stores evidence.
"""
import json
import re
import uuid
from datetime import datetime
from typing import Any, Dict, Iterable, Optional

PROTOCOL = "freedom-check-helper"
PROTOCOL_VERSION = "1.1"
HELPER_VERSION_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$")
MAX_REQUEST_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
MAX_JSON_DEPTH = 8
MAX_EVIDENCE_ITEMS = 64
MAX_WARNINGS = 32
MAX_WARNING_LENGTH = 512
MAX_DATA_BYTES = 128 * 1024
MAX_SOCKET_ITEMS = 1024
MAX_FIREWALL_ITEMS = 512

OPERATIONS = frozenset((
    "system.firewall_state",
    "system.ssh_inventory",
    "system.kernel_security",
    "system.socket_process_metadata",
))
RESPONSE_STATUSES = frozenset(("ok", "partial", "unavailable", "error"))
EVIDENCE_STATUSES = frozenset(("available", "partial", "unavailable", "invalid"))
OPERATION_SOURCES = {
    "system.firewall_state": frozenset(("firewall-state", "firewall-service-state")),
    "system.ssh_inventory": frozenset(("ssh-metadata",)),
    "system.kernel_security": frozenset(("kernel-protections",)),
    "system.socket_process_metadata": frozenset(("listener-processes",)),
}
KERNEL_SETTING_KEYS = frozenset((
    "randomize_va_space", "kptr_restrict", "dmesg_restrict", "ptrace_scope",
    "protected_hardlinks", "protected_symlinks", "unprivileged_bpf_disabled",
))
SSH_UNIT_NAMES = frozenset(("sshd.service", "ssh.service", "dropbear.service"))
SSH_UNIT_STATES = frozenset(("enabled", "enabled-runtime", "linked", "linked-runtime",
                             "masked", "masked-runtime", "static", "indirect",
                             "disabled", "generated", "transient", "alias"))
SERVICE_LOAD_STATES = frozenset(("loaded", "not-found", "masked", "error"))
SERVICE_ACTIVE_STATES = frozenset(("active", "reloading", "inactive", "failed",
                                   "activating", "deactivating"))

REQUEST_FIELDS = frozenset(("protocol", "version", "request_id", "audit_id", "operation"))
RESPONSE_FIELDS = frozenset((
    "protocol", "version", "request_id", "audit_id", "helper_version",
    "status", "privileged", "evidence", "warnings",
))
EVIDENCE_FIELDS = frozenset(("source", "operation", "status", "collected_at", "data"))


class ProtocolError(ValueError):
    """Raised when a protocol message is malformed or violates the contract."""


def _reject_constant(value: str) -> None:
    raise ProtocolError("non-standard JSON constant is not allowed")


def _unique_object(pairs: Iterable[Any]) -> Dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("duplicate JSON object key")
        result[key] = value
    return result


def _depth(value: Any, level: int = 1) -> None:
    if level > MAX_JSON_DEPTH:
        raise ProtocolError("JSON nesting limit exceeded")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ProtocolError("JSON object keys must be strings")
            _depth(item, level + 1)
    elif isinstance(value, list):
        for item in value:
            _depth(item, level + 1)


def _decode(raw: Any, maximum: int) -> Dict[str, Any]:
    if isinstance(raw, bytes):
        if len(raw) > maximum:
            raise ProtocolError("message size limit exceeded")
        try:
            raw = raw.decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise ProtocolError("message must be UTF-8")
    elif isinstance(raw, str):
        try:
            size = len(raw.encode("utf-8", "strict"))
        except UnicodeEncodeError:
            raise ProtocolError("message must be valid UTF-8")
        if size > maximum:
            raise ProtocolError("message size limit exceeded")
    else:
        raise ProtocolError("message must be bytes or text")
    if raw.startswith("\ufeff"):
        raise ProtocolError("UTF-8 BOM is not allowed")
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except ProtocolError:
        raise
    except (TypeError, ValueError, RecursionError):
        raise ProtocolError("malformed JSON")
    if not isinstance(value, dict):
        raise ProtocolError("top-level JSON value must be an object")
    _depth(value)
    return value


def _exact_fields(value: Dict[str, Any], expected: frozenset, label: str) -> None:
    actual = frozenset(value.keys())
    if actual != expected:
        missing = expected - actual
        extra = actual - expected
        if missing:
            raise ProtocolError("{} has missing fields".format(label))
        if extra:
            raise ProtocolError("{} has unknown fields".format(label))


def _uuid(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ProtocolError("{} must be a UUID string".format(field))
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        raise ProtocolError("{} must be a UUID string".format(field))
    if str(parsed) != value:
        raise ProtocolError("{} must use canonical UUID format".format(field))
    return value


def _timestamp(value: Any, field: str) -> str:
    if not isinstance(value, str) or len(value) > 64:
        raise ProtocolError("{} must be an ISO-8601 timestamp".format(field))
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ProtocolError("{} must be an ISO-8601 timestamp".format(field))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ProtocolError("{} must include a timezone".format(field))
    return value


def parse_request(raw: Any) -> Dict[str, str]:
    """Parse and validate one version 1.1 request; reject all extra fields."""
    request = _decode(raw, MAX_REQUEST_BYTES)
    _exact_fields(request, REQUEST_FIELDS, "request")
    if request["protocol"] != PROTOCOL or request["version"] != PROTOCOL_VERSION:
        raise ProtocolError("unsupported protocol or version")
    request_id = _uuid(request["request_id"], "request_id")
    audit_id = _uuid(request["audit_id"], "audit_id")
    operation = request["operation"]
    if not isinstance(operation, str) or operation not in OPERATIONS:
        raise ProtocolError("unsupported operation")
    return {
        "protocol": PROTOCOL,
        "version": PROTOCOL_VERSION,
        "request_id": request_id,
        "audit_id": audit_id,
        "operation": operation,
    }


def _json_size(value: Any) -> int:
    try:
        return len(json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                              allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError):
        raise ProtocolError("value is not JSON serializable")


def _integer(value: Any, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _string(value: Any, maximum: int = 128) -> bool:
    return isinstance(value, str) and 0 < len(value) <= maximum


def _validate_service(service: Any) -> None:
    if not isinstance(service, dict) or set(service) != {
        "load_state", "active_state", "sub_state", "unit_file_state"
    }:
        raise ProtocolError("invalid service metadata")
    if not isinstance(service["load_state"], str) or service["load_state"] not in SERVICE_LOAD_STATES:
        raise ProtocolError("invalid service load state")
    if not isinstance(service["active_state"], str) or service["active_state"] not in SERVICE_ACTIVE_STATES:
        raise ProtocolError("invalid service active state")
    if not isinstance(service["sub_state"], str) or len(service["sub_state"]) > 64:
        raise ProtocolError("invalid service sub-state")
    if not isinstance(service["unit_file_state"], str) or len(service["unit_file_state"]) > 64:
        raise ProtocolError("invalid service unit-file state")


def _validate_evidence_data(source: str, status: str, data: Dict[str, Any]) -> None:
    """Validate sanitized collector-compatible evidence; raw command output is forbidden."""
    if status in ("unavailable", "invalid") and not data:
        return
    if source == "firewall-state":
        allowed = {"backend", "ruleset_state", "tables", "chains", "table_count", "chain_count"}
        if set(data) != allowed or data.get("backend") != "nftables":
            raise ProtocolError("firewall ruleset evidence has invalid fields")
        if not isinstance(data["ruleset_state"], str) or data["ruleset_state"] not in ("present", "empty"):
            raise ProtocolError("invalid firewall ruleset state")
        tables, chains = data["tables"], data["chains"]
        if not isinstance(tables, list) or len(tables) > MAX_FIREWALL_ITEMS:
            raise ProtocolError("invalid firewall table inventory")
        if not isinstance(chains, list) or len(chains) > MAX_FIREWALL_ITEMS:
            raise ProtocolError("invalid firewall chain inventory")
        for table in tables:
            if not isinstance(table, dict) or set(table) != {"family", "name"} or not all(
                _string(table[k], 128) for k in ("family", "name")
            ):
                raise ProtocolError("invalid firewall table record")
        for chain in chains:
            if not isinstance(chain, dict) or set(chain) - {"family", "table", "name", "type", "hook", "policy"}:
                raise ProtocolError("invalid firewall chain record")
            if not {"family", "table", "name"}.issubset(chain) or not all(
                _string(chain[k], 128) for k in ("family", "table", "name")
            ):
                raise ProtocolError("invalid firewall chain identity")
            if any(not isinstance(v, str) or len(v) > 128 for v in chain.values()):
                raise ProtocolError("invalid firewall chain attribute")
        if not _integer(data["table_count"], 0, 2048) or not _integer(data["chain_count"], 0, 2048):
            raise ProtocolError("invalid firewall inventory counts")
        if data["table_count"] != len(tables) or data["chain_count"] != len(chains):
            raise ProtocolError("firewall inventory counts are inconsistent")
        if data["ruleset_state"] == "empty" and (tables or chains):
            raise ProtocolError("empty firewall ruleset contains records")
    elif source == "firewall-service-state":
        if set(data) != {"service", "unit"} or data.get("unit") != "nftables.service":
            raise ProtocolError("invalid firewall service evidence")
        _validate_service(data["service"])
    elif source == "ssh-metadata":
        allowed = {"service", "config", "config_status", "ssh_unit_inventory",
                   "ssh_unit_inventory_status", "config_contents_collected"}
        if set(data) != allowed or data["config_contents_collected"] is not False:
            raise ProtocolError("SSH metadata fields or collection mode are invalid")
        _validate_service(data["service"])
        if not isinstance(data["config_status"], str) or data["config_status"] not in (
                "available", "SOURCE_NOT_FOUND", "SOURCE_PERMISSION_DENIED",
                "SOURCE_IO_ERROR", "SOURCE_NOT_REGULAR", "SOURCE_TOO_LARGE"):
            raise ProtocolError("invalid SSH config status")
        config = data["config"]
        if config is not None:
            if (not isinstance(config, dict) or set(config) !=
                    {"path_label", "mode", "owner_uid", "size_bytes", "is_directory"}
                    or config.get("path_label") != "/etc/ssh/sshd_config"
                    or not _integer(config.get("mode"), 0, 0o7777)
                    or not _integer(config.get("owner_uid"), 0, 2**31 - 1)
                    or not _integer(config.get("size_bytes"), 0, 2**63 - 1)
                    or not isinstance(config.get("is_directory"), bool)):
                raise ProtocolError("invalid SSH config metadata")
        inventory = data["ssh_unit_inventory"]
        if (not isinstance(inventory, dict) or set(inventory) != {"units", "count", "malformed_lines"}
                or not isinstance(inventory["units"], list) or len(inventory["units"]) > 3
                or not _integer(inventory["count"], 0, 3)
                or not _integer(inventory["malformed_lines"], 0, 512)
                or inventory["count"] != len(inventory["units"])):
            raise ProtocolError("invalid SSH unit inventory")
        seen = set()
        for unit in inventory["units"]:
            if (not isinstance(unit, dict) or set(unit) != {"unit", "unit_file_state"}
                    or not isinstance(unit.get("unit"), str) or unit.get("unit") not in SSH_UNIT_NAMES
                    or not isinstance(unit.get("unit_file_state"), str)
                    or unit.get("unit_file_state") not in SSH_UNIT_STATES
                    or unit["unit"] in seen):
                raise ProtocolError("invalid SSH unit record")
            seen.add(unit["unit"])
        inventory_status = data["ssh_unit_inventory_status"]
        if not isinstance(inventory_status, str) or inventory_status not in (
                "available", "DATA_PARSE_ERROR", "SOURCE_PERMISSION_DENIED",
                "COMMAND_NONZERO_EXIT", "COMMAND_TIMEOUT", "EXECUTABLE_NOT_FOUND"):
            raise ProtocolError("invalid SSH inventory status")
        malformed_lines = inventory["malformed_lines"]
        if inventory_status == "available" and malformed_lines != 0:
            raise ProtocolError("available SSH inventory contains malformed lines")
        if inventory_status == "DATA_PARSE_ERROR" and malformed_lines == 0:
            raise ProtocolError("SSH parse-error status requires malformed lines")
        if status == "available" and inventory_status != "available":
            raise ProtocolError("available SSH evidence requires a complete unit inventory")
        if status == "partial" and inventory_status == "available":
            raise ProtocolError("partial SSH evidence requires an incomplete unit inventory")
    elif source == "kernel-protections":
        if set(data) != {"values"} or not isinstance(data["values"], dict):
            raise ProtocolError("invalid kernel protection evidence")
        values = data["values"]
        if set(values) - KERNEL_SETTING_KEYS:
            raise ProtocolError("kernel evidence contains unknown setting names")
        if any(not _integer(value, 0, 16) for value in values.values()):
            raise ProtocolError("invalid kernel setting value")
    elif source == "listener-processes":
        if set(data) != {"items", "count", "malformed_lines", "missing_processes", "kind"}:
            raise ProtocolError("invalid listener process evidence fields")
        rows = data["items"]
        if (data["kind"] != "processes" or not isinstance(rows, list)
                or len(rows) > MAX_SOCKET_ITEMS or not _integer(data["count"], 0, MAX_SOCKET_ITEMS)
                or data["count"] != len(rows)
                or not _integer(data["malformed_lines"], 0, 1024)
                or not _integer(data["missing_processes"], 0, MAX_SOCKET_ITEMS)):
            raise ProtocolError("invalid listener process inventory")
        missing = 0
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"protocol", "local", "process"}:
                raise ProtocolError("invalid listener process record")
            if not isinstance(row["protocol"], str) or row["protocol"] not in ("tcp", "tcp6", "udp", "udp6"):
                raise ProtocolError("invalid listener protocol")
            endpoint = row["local"]
            if (not isinstance(endpoint, dict) or set(endpoint) != {"port", "bind", "family"}
                    or not _integer(endpoint["port"], 0, 65535)
                    or not isinstance(endpoint["bind"], str)
                    or endpoint["bind"] not in ("wildcard", "loopback", "specific")
                    or not isinstance(endpoint["family"], str)
                    or endpoint["family"] not in ("ipv4", "ipv6")):
                raise ProtocolError("invalid listener endpoint metadata")
            process = row["process"]
            if process is None:
                missing += 1
            elif not _string(process, 64) or not all(c.isalnum() or c in "_.-" for c in process):
                raise ProtocolError("invalid process name metadata")
        if data["missing_processes"] != missing:
            raise ProtocolError("listener missing-process count is inconsistent")
        incomplete = data["malformed_lines"] > 0 or missing > 0
        if status == "available" and incomplete:
            raise ProtocolError("available listener evidence contains incomplete records")
        if status == "partial" and not incomplete:
            raise ProtocolError("partial listener evidence has no incompleteness marker")


def validate_response(raw: Any, expected_request: Dict[str, str]) -> Dict[str, Any]:
    """Validate a v1.1 Helper response, including source binding and multi-source evidence."""
    response = _decode(raw, MAX_RESPONSE_BYTES)
    _exact_fields(response, RESPONSE_FIELDS, "response")
    if response["protocol"] != PROTOCOL or response["version"] != PROTOCOL_VERSION:
        raise ProtocolError("unsupported response protocol or version")
    if response["request_id"] != expected_request.get("request_id"):
        raise ProtocolError("response request_id mismatch")
    if response["audit_id"] != expected_request.get("audit_id"):
        raise ProtocolError("response audit_id mismatch")
    if not isinstance(response["helper_version"], str) or not HELPER_VERSION_PATTERN.fullmatch(response["helper_version"]):
        raise ProtocolError("invalid helper_version")
    if not isinstance(response["status"], str) or response["status"] not in RESPONSE_STATUSES:
        raise ProtocolError("unsupported response status")
    if response["privileged"] is not True:
        raise ProtocolError("response is not marked as privileged evidence")
    evidence = response["evidence"]
    if not isinstance(evidence, list) or len(evidence) > MAX_EVIDENCE_ITEMS:
        raise ProtocolError("invalid evidence collection")
    operation = expected_request.get("operation")
    allowed_sources = OPERATION_SOURCES.get(operation)
    if allowed_sources is None:
        raise ProtocolError("expected request has unsupported operation")
    seen_sources = set()
    for item in evidence:
        if not isinstance(item, dict):
            raise ProtocolError("evidence item must be an object")
        _exact_fields(item, EVIDENCE_FIELDS, "evidence item")
        source = item["source"]
        if not isinstance(source, str) or source not in allowed_sources:
            raise ProtocolError("evidence source does not match operation")
        if source in seen_sources:
            raise ProtocolError("duplicate evidence source")
        seen_sources.add(source)
        if item["operation"] != operation:
            raise ProtocolError("evidence operation mismatch")
        status = item["status"]
        if not isinstance(status, str) or status not in EVIDENCE_STATUSES:
            raise ProtocolError("unsupported evidence status")
        _timestamp(item["collected_at"], "collected_at")
        if not isinstance(item["data"], dict):
            raise ProtocolError("evidence data must be an object")
        if _json_size(item["data"]) > MAX_DATA_BYTES:
            raise ProtocolError("evidence data size limit exceeded")
        _validate_evidence_data(source, status, item["data"])
    evidence_statuses = [item["status"] for item in evidence]
    if response["status"] == "ok" and (
            not evidence_statuses or any(value != "available" for value in evidence_statuses)):
        raise ProtocolError("ok response requires non-empty, fully available evidence")
    if response["status"] == "partial" and (
            not evidence_statuses or all(value == "available" for value in evidence_statuses)):
        raise ProtocolError("partial response requires at least one non-available evidence item")
    if response["status"] == "unavailable" and any(
            value in ("available", "partial") for value in evidence_statuses):
        raise ProtocolError("unavailable response cannot contain usable evidence")
    warnings = response["warnings"]
    if not isinstance(warnings, list) or len(warnings) > MAX_WARNINGS:
        raise ProtocolError("invalid warnings collection")
    for warning in warnings:
        if not isinstance(warning, str) or len(warning) > MAX_WARNING_LENGTH:
            raise ProtocolError("invalid warning")
    return response

def encode_response(response: Dict[str, Any]) -> bytes:
    """Serialize a response under the wire-size limit; does not create one."""
    if not isinstance(response, dict):
        raise ProtocolError("response must be an object")
    _json_size(response)
    encoded = json.dumps(response, ensure_ascii=False, separators=(",", ":"),
                         allow_nan=False).encode("utf-8")
    if len(encoded) > MAX_RESPONSE_BYTES:
        raise ProtocolError("response size limit exceeded")
    return encoded
