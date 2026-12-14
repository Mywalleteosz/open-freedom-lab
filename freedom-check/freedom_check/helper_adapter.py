"""Pure adapter for validated Privileged Helper protocol responses.

This module never launches a process, requests elevation, accesses the host,
or writes to storage. Callers must supply a response received through a
separately authorized transport.
"""
import json
import uuid
import time
from datetime import datetime, timezone

from .contracts import CollectorStatus, CollectorResult, Evidence
from .helper_protocol import (
    OPERATIONS, OPERATION_SOURCES, ProtocolError, parse_request,
    validate_response,
)

_STATUS_MAP = {
    "available": CollectorStatus.OK,
    "partial": CollectorStatus.PARTIAL,
    "unavailable": CollectorStatus.UNAVAILABLE,
    "invalid": CollectorStatus.ERROR,
}


def build_helper_request(operation, audit_id):
    """Build a strict v1.1 request and return (wire_bytes, expected_request)."""
    if operation not in OPERATIONS:
        raise ProtocolError("unsupported operation")
    request = {
        "protocol": "freedom-check-helper",
        "version": "1.1",
        "request_id": str(uuid.uuid4()),
        "audit_id": audit_id,
        "operation": operation,
    }
    wire = json.dumps(request, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")
    expected = parse_request(wire)
    return wire, expected


def adapt_helper_response(raw_response, expected_request, audit_id):
    """Validate and convert helper Evidence to the application's Evidence model."""
    if not isinstance(audit_id, str) or not audit_id:
        raise ProtocolError("audit_id must be a non-empty string")
    expected = parse_request(json.dumps(expected_request, separators=(",", ":")))
    if expected["audit_id"] != audit_id:
        raise ProtocolError("expected request audit_id mismatch")

    response = validate_response(raw_response, expected)
    if response["audit_id"] != audit_id:
        raise ProtocolError("response audit_id mismatch")

    required_sources = set(OPERATION_SOURCES[expected["operation"]])
    returned_sources = {item["source"] for item in response["evidence"]}
    if returned_sources != required_sources:
        raise ProtocolError("helper response is missing or has unexpected evidence sources")

    converted = {}
    for item in response["evidence"]:
        source_id = item["source"]
        status = _STATUS_MAP[item["status"]]
        evidence = Evidence(
            evidence_id="{}:{}".format(audit_id, source_id),
            source_id=source_id,
            collected_at=item["collected_at"],
            status=status,
            data=item["data"],
            warnings=list(response["warnings"]),
        )
        converted[source_id] = evidence
    return converted


class HelperAdapterCollector:
    """Opt-in CollectorResult bridge; transport is injected by the caller.

    No default transport is provided. This class cannot invoke pkexec, sudo,
    subprocesses, or any privileged operation by itself.
    """
    collector_id = "privileged-helper"
    operations = (
        "system.firewall_state", "system.ssh_inventory",
        "system.kernel_security", "system.socket_process_metadata",
    )
    # The orchestrator uses this exact declaration to build its source allowlist.
    source_ids = tuple(sorted({
        source_id for operation in operations
        for source_id in OPERATION_SOURCES[operation]
    }))

    def __init__(self, transport):
        if not callable(transport):
            raise TypeError("transport must be an explicitly supplied callable")
        self.transport = transport

    def collect(self, context):
        from .contracts import CollectorContext
        if not isinstance(context, CollectorContext):
            raise TypeError("context must be a CollectorContext")
        started = time.monotonic()
        evidence = {}
        warnings = []
        errors = []
        if "privileged_helper" not in context.capabilities:
            return CollectorResult(
                collector_id=self.collector_id,
                status=CollectorStatus.UNAVAILABLE,
                collected_at=datetime.now(timezone.utc).isoformat(),
                evidence={}, error_codes=["HELPER_CAPABILITY_NOT_GRANTED"],
                warnings=["Privileged Helper was not explicitly enabled."],
                duration_ms=0,
            )
        for operation in self.operations:
            source_ids = OPERATION_SOURCES[operation]
            if (context.requested_sources is not None
                    and not set(source_ids).issubset(set(context.requested_sources))):
                continue
            if not set(source_ids).issubset(set(context.allowed_sources)):
                for source_id in source_ids:
                    evidence[source_id] = Evidence(
                        evidence_id="{}:{}".format(context.audit_id, source_id),
                        source_id=source_id,
                        collected_at=datetime.now(timezone.utc).isoformat(),
                        status=CollectorStatus.UNAVAILABLE,
                        data={}, warnings=["SOURCE_NOT_ALLOWED"],
                    )
                warnings.append("HELPER_SOURCE_NOT_ALLOWED")
                continue
            try:
                wire, expected = build_helper_request(operation, context.audit_id)
                raw_response = self.transport(wire)
                converted = adapt_helper_response(raw_response, expected, context.audit_id)
                evidence.update(converted)
                for item in converted.values():
                    if item.status != CollectorStatus.OK:
                        warnings.extend(item.warnings or ["HELPER_EVIDENCE_PARTIAL"])
            except Exception as exc:
                # Preserve only a narrow allowlist of stable transport codes;
                # never expose exception text, stderr, or response bytes.
                allowed_errors = {
                    "HELPER_METADATA_UNAVAILABLE", "HELPER_METADATA_INVALID",
                    "HELPER_NOT_TRUSTED", "HELPER_PARENT_NOT_TRUSTED",
                    "HELPER_NOT_EXECUTABLE", "HELPER_REQUEST_INVALID",
                    "HELPER_LAUNCH_FAILED", "HELPER_LAUNCH_RESULT_INVALID",
                    "HELPER_AUTHORIZATION_DENIED", "HELPER_TIMEOUT",
                    "HELPER_EXIT_NONZERO", "HELPER_RESPONSE_INVALID",
                    "HELPER_RESPONSE_REJECTED", "HELPER_STDOUT_LIMIT_EXCEEDED",
                    "HELPER_STDERR_LIMIT_EXCEEDED", "HELPER_PIPE_IO_FAILED",
                    "HELPER_LAUNCH_UNSUPPORTED", "HELPER_LAUNCH_ARGUMENT_INVALID",
                }
                candidate = getattr(exc, "code", None)
                error_code = candidate if candidate in allowed_errors else "HELPER_RESPONSE_REJECTED"
                source_ids = OPERATION_SOURCES[operation]
                for source_id in source_ids:
                    evidence[source_id] = Evidence(
                        evidence_id="{}:{}".format(context.audit_id, source_id),
                        source_id=source_id,
                        collected_at=datetime.now(timezone.utc).isoformat(),
                        status=CollectorStatus.UNAVAILABLE,
                        data={}, warnings=[error_code],
                    )
                errors.append(error_code)
        statuses = [item.status for item in evidence.values()]
        if not statuses or all(value == CollectorStatus.UNAVAILABLE for value in statuses):
            status = CollectorStatus.UNAVAILABLE
        elif any(value != CollectorStatus.OK for value in statuses):
            status = CollectorStatus.PARTIAL
        else:
            status = CollectorStatus.OK
        return CollectorResult(
            collector_id=self.collector_id, status=status,
            collected_at=datetime.now(timezone.utc).isoformat(),
            evidence=evidence, error_codes=sorted(set(errors)),
            warnings=sorted(set(warnings)),
            duration_ms=int((time.monotonic() - started) * 1000),
        )
