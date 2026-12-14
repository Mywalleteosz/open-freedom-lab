"""Tests for the strict, unprivileged Helper IPC contract."""
import json
import unittest

from freedom_check.helper_protocol import (
    MAX_REQUEST_BYTES, OPERATIONS, ProtocolError, encode_response,
    parse_request, validate_response,
)

REQUEST_ID = "7f13c9d0-4c83-4b61-a2c2-123456789abc"
AUDIT_ID = "18304f44-1b70-4101-89e2-6b06115b7da3"
STAMP = "2026-12-09T17:00:00Z"


def request(operation="system.firewall_state"):
    return {
        "protocol": "freedom-check-helper", "version": "1.1",
        "request_id": REQUEST_ID, "audit_id": AUDIT_ID,
        "operation": operation,
    }


def response(req=None):
    req = req or parse_request(json.dumps(request()))
    return {
        "protocol": "freedom-check-helper", "version": "1.1",
        "request_id": req["request_id"], "audit_id": req["audit_id"],
        "helper_version": "1.0.0", "status": "ok", "privileged": True,
        "evidence": [{
            "source": "firewall-state", "operation": req["operation"],
            "status": "available", "collected_at": STAMP,
            "data": {"backend": "nftables", "ruleset_state": "present", "tables": [{"family": "inet", "name": "filter"}], "chains": [{"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "policy": "drop"}], "table_count": 1, "chain_count": 1},
        }],
        "warnings": [],
    }


class HelperProtocolTests(unittest.TestCase):
    def test_accepts_all_allowlisted_operations(self):
        for operation in OPERATIONS:
            with self.subTest(operation=operation):
                self.assertEqual(parse_request(json.dumps(request(operation)))["operation"], operation)

    def test_accepts_bytes_and_valid_response(self):
        req = parse_request(json.dumps(request()).encode("utf-8"))
        self.assertEqual(validate_response(encode_response(response(req)), req)["status"], "ok")

    def test_rejects_unknown_operation(self):
        with self.assertRaises(ProtocolError):
            parse_request(json.dumps(request("system.run_command")))

    def test_rejects_unknown_request_field(self):
        item = request()
        item["path"] = "/etc/shadow"
        with self.assertRaises(ProtocolError):
            parse_request(json.dumps(item))

    def test_rejects_missing_request_field(self):
        item = request()
        del item["operation"]
        with self.assertRaises(ProtocolError):
            parse_request(json.dumps(item))

    def test_rejects_wrong_protocol_version(self):
        item = request()
        item["version"] = "2.0"
        with self.assertRaises(ProtocolError):
            parse_request(json.dumps(item))

    def test_rejects_noncanonical_or_invalid_uuid(self):
        item = request()
        item["request_id"] = "not-a-uuid"
        with self.assertRaises(ProtocolError):
            parse_request(json.dumps(item))

    def test_rejects_duplicate_json_keys(self):
        raw = '{"protocol":"freedom-check-helper","protocol":"other"}'
        with self.assertRaises(ProtocolError):
            parse_request(raw)

    def test_rejects_invalid_utf8(self):
        with self.assertRaises(ProtocolError):
            parse_request(b"\xff")

    def test_rejects_utf8_bom(self):
        with self.assertRaises(ProtocolError):
            parse_request(b"\xef\xbb\xbf{}")

    def test_rejects_oversized_request(self):
        with self.assertRaises(ProtocolError):
            parse_request(b" " * (MAX_REQUEST_BYTES + 1))

    def test_rejects_non_object_json(self):
        with self.assertRaises(ProtocolError):
            parse_request("[]")

    def test_rejects_nonstandard_nan(self):
        with self.assertRaises(ProtocolError):
            parse_request('{"x":NaN}')

    def test_rejects_excessive_nesting(self):
        with self.assertRaises(ProtocolError):
            parse_request('{"x":' + '[' * 10 + '0' + ']' * 10 + '}')

    def test_rejects_response_request_id_mismatch(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["request_id"] = "00000000-0000-4000-8000-000000000000"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_response_audit_id_mismatch(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["audit_id"] = "00000000-0000-4000-8000-000000000000"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_unprivileged_response_marker(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["privileged"] = False
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_unknown_response_field(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["extra"] = "unexpected"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_evidence_for_another_operation(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"][0]["operation"] = "system.kernel_security"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_evidence_timestamp_without_timezone(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"][0]["collected_at"] = "2026-12-09T17:00:00"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_source_not_bound_to_operation(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"][0]["source"] = "listener-processes"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_unallowlisted_firewall_data_field(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"][0]["data"]["raw_ruleset"] = "secret or raw output"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_unallowlisted_kernel_setting_name(self):
        req = parse_request(json.dumps(request("system.kernel_security")))
        item = response(req)
        item["evidence"][0]["source"] = "kernel-protections"
        item["evidence"][0]["operation"] = req["operation"]
        item["evidence"][0]["data"] = {"values": {"kernel.secret": 1}}
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_inconsistent_socket_counts(self):
        req = parse_request(json.dumps(request("system.socket_process_metadata")))
        item = response(req)
        item["evidence"][0]["source"] = "listener-processes"
        item["evidence"][0]["operation"] = req["operation"]
        item["evidence"][0]["data"] = {
            "items": [], "count": 1, "malformed_lines": 0,
            "missing_processes": 0, "kind": "processes",
        }
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_unknown_evidence_source(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"][0]["source"] = "arbitrary_file_reader"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_unhashable_response_status(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["status"] = []
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_unhashable_evidence_source(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"][0]["source"] = []
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_unhashable_evidence_status(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"][0]["status"] = []
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_invalid_status(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["status"] = "pass"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_non_boolean_privileged(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["privileged"] = 1
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_non_object_evidence_data(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"][0]["data"] = []
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_unknown_evidence_field(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"][0]["raw_stdout"] = "sensitive"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_non_string_warning(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["warnings"] = [42]
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_bad_helper_version(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["helper_version"] = "latest"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_unavailable_is_not_a_finding_status(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["status"] = "unavailable"
        item["evidence"] = []
        self.assertEqual(validate_response(json.dumps(item), req)["status"], "unavailable")

    def test_rejects_oversized_encoded_response(self):
        with self.assertRaises(ProtocolError):
            encode_response({"padding": "x" * (256 * 1024)})


    def _response_for(self, operation, source, data, status="available"):
        req = parse_request(json.dumps(request(operation)))
        item = response(req)
        item["evidence"] = [{"source": source, "operation": operation,
                             "status": status, "collected_at": STAMP, "data": data}]
        if status == "partial":
            item["status"] = "partial"
        elif status in ("unavailable", "invalid"):
            item["status"] = "unavailable"
        return req, item

    def test_accepts_two_distinct_firewall_evidence_sources(self):
        req = parse_request(json.dumps(request("system.firewall_state")))
        item = response(req)
        item["evidence"].append({
            "source": "firewall-service-state", "operation": req["operation"],
            "status": "available", "collected_at": STAMP,
            "data": {"unit": "nftables.service", "service": {
                "load_state": "loaded", "active_state": "inactive",
                "sub_state": "dead", "unit_file_state": "disabled",
            }},
        })
        self.assertEqual(len(validate_response(json.dumps(item), req)["evidence"]), 2)

    def test_rejects_duplicate_evidence_source(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"].append(dict(item["evidence"][0]))
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_accepts_collector_compatible_ssh_metadata(self):
        data = {
            "service": {"load_state": "loaded", "active_state": "inactive",
                        "sub_state": "dead", "unit_file_state": "disabled"},
            "config": {"path_label": "/etc/ssh/sshd_config", "mode": 0o600,
                       "owner_uid": 0, "size_bytes": 123, "is_directory": False},
            "config_status": "available",
            "ssh_unit_inventory": {"units": [{"unit": "sshd.service", "unit_file_state": "disabled"}],
                                    "count": 1, "malformed_lines": 0},
            "ssh_unit_inventory_status": "available", "config_contents_collected": False,
        }
        req, item = self._response_for("system.ssh_inventory", "ssh-metadata", data)
        self.assertEqual(validate_response(json.dumps(item), req)["status"], "ok")

    def test_accepts_partial_kernel_values_without_fabricating_missing_values(self):
        req, item = self._response_for("system.kernel_security", "kernel-protections",
                                       {"values": {"randomize_va_space": 2, "dmesg_restrict": 1}},
                                       status="partial")
        self.assertEqual(validate_response(json.dumps(item), req)["evidence"][0]["status"], "partial")

    def test_accepts_collector_compatible_socket_records_with_missing_process(self):
        data = {"items": [
            {"protocol": "tcp", "local": {"port": 445, "bind": "wildcard", "family": "ipv4"},
             "process": "smbd"},
            {"protocol": "tcp6", "local": {"port": 22, "bind": "loopback", "family": "ipv6"},
             "process": None},
        ], "count": 2, "malformed_lines": 0, "missing_processes": 1, "kind": "processes"}
        req, item = self._response_for("system.socket_process_metadata", "listener-processes", data,
                                       status="partial")
        self.assertEqual(validate_response(json.dumps(item), req)["evidence"][0]["data"]["missing_processes"], 1)

    def test_rejects_socket_ip_literals_and_pid_fields(self):
        data = {"items": [{"protocol": "tcp", "local": {
            "port": 22, "bind": "specific", "family": "ipv4", "address": "192.0.2.1"},
            "process": "sshd", "pid": 123}], "count": 1,
            "malformed_lines": 0, "missing_processes": 0, "kind": "processes"}
        req, item = self._response_for("system.socket_process_metadata", "listener-processes", data)
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_malformed_unhashable_service_state(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"].append({"source": "firewall-service-state",
            "operation": req["operation"], "status": "available", "collected_at": STAMP,
            "data": {"unit": "nftables.service", "service": {
                "load_state": [], "active_state": "inactive", "sub_state": "dead",
                "unit_file_state": "disabled"}}})
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_ssh_config_content_field(self):
        data = {"service": {"load_state": "loaded", "active_state": "inactive",
                "sub_state": "dead", "unit_file_state": "disabled"},
                "config": None, "config_status": "SOURCE_NOT_FOUND",
                "ssh_unit_inventory": {"units": [], "count": 0, "malformed_lines": 0},
                "ssh_unit_inventory_status": "available", "config_contents_collected": False,
                "config_text": "PermitRootLogin yes"}
        req, item = self._response_for("system.ssh_inventory", "ssh-metadata", data)
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)


    def test_rejects_ok_response_with_partial_evidence(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"][0]["status"] = "partial"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_ok_response_without_evidence(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["evidence"] = []
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)

    def test_rejects_unavailable_response_with_available_evidence(self):
        req = parse_request(json.dumps(request()))
        item = response(req)
        item["status"] = "unavailable"
        with self.assertRaises(ProtocolError):
            validate_response(json.dumps(item), req)


if __name__ == "__main__":
    unittest.main()
