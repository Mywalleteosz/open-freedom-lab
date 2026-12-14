"""Tests for conservative, evidence-bound default rule evaluators."""
import unittest

from freedom_check.contracts import (
    CollectorStatus, FindingStatus, Evidence,
)
from freedom_check.rule_engine import DEFAULT_REGISTRY, evaluate_rule


STAMP = "2026-12-09T12:00:00+00:00"


def ev(rule_id, data):
    source = DEFAULT_REGISTRY.get(rule_id).rule.required_sources[0]
    return Evidence("test:" + source, source, STAMP, CollectorStatus.OK, data)


class EvaluatorRegistrationTests(unittest.TestCase):
    def test_every_catalog_rule_has_a_fixed_evaluator(self):
        self.assertEqual(len(DEFAULT_REGISTRY.ids()), 37)
        self.assertTrue(all(DEFAULT_REGISTRY.get(rule_id).evaluator is not None
                            for rule_id in DEFAULT_REGISTRY.ids()))

    def test_missing_required_evidence_remains_unknown_for_every_rule(self):
        for rule_id in DEFAULT_REGISTRY.ids():
            with self.subTest(rule_id=rule_id):
                result = evaluate_rule(DEFAULT_REGISTRY.get(rule_id), [ev(rule_id, {})])
                self.assertEqual(result.status, FindingStatus.UNKNOWN)


class SecurityEvaluatorTests(unittest.TestCase):
    def evaluate(self, rule_id, data):
        return evaluate_rule(DEFAULT_REGISTRY.get(rule_id), [ev(rule_id, data)])

    def test_os_metadata_pass(self):
        self.assertEqual(self.evaluate("FW-001", {
            "NAME": "Simple Linux", "ID": "altlinux", "VERSION_ID": "10.4",
        }).status, FindingStatus.PASS)

    def test_os_metadata_missing_field_unknown(self):
        self.assertEqual(self.evaluate("FW-001", {"NAME": "Linux"}).status,
                         FindingStatus.UNKNOWN)

    def test_multiple_uid_zero_accounts_fail(self):
        self.assertEqual(self.evaluate("FW-006", {
            "account_count": 12, "uid_zero_count": 2,
        }).status, FindingStatus.FAIL)

    def test_single_uid_zero_account_pass(self):
        self.assertEqual(self.evaluate("FW-006", {
            "account_count": 12, "uid_zero_count": 1,
        }).status, FindingStatus.PASS)

    def test_sudoers_group_writable_fail(self):
        result = self.evaluate("FW-007", {"items": [{
            "path_label": "/etc/sudoers", "mode": 0o664, "owner_uid": 0,
            "size_bytes": 100, "is_directory": False,
        }]})
        self.assertEqual(result.status, FindingStatus.FAIL)

    def test_sudoers_secure_metadata_pass(self):
        result = self.evaluate("FW-007", {"items": [{
            "path_label": "/etc/sudoers", "mode": 0o440, "owner_uid": 0,
            "size_bytes": 100, "is_directory": False,
        }]})
        self.assertEqual(result.status, FindingStatus.PASS)

    def test_critical_files_incomplete_unknown(self):
        result = self.evaluate("FW-008", {"items": [{
            "path_label": "/etc/passwd", "mode": 0o644, "owner_uid": 0,
        }]})
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_shadow_world_readable_fail(self):
        rows = []
        for path, mode in (
            ("/etc/passwd", 0o644), ("/etc/shadow", 0o644),
            ("/etc/group", 0o644), ("/etc/gshadow", 0o640),
        ):
            rows.append({"path_label": path, "mode": mode, "owner_uid": 0})
        self.assertEqual(self.evaluate("FW-008", {"items": rows}).status,
                         FindingStatus.FAIL)

    def test_shadow_group_readable_without_group_metadata_is_unknown(self):
        rows = []
        for path, mode in (
            ("/etc/passwd", 0o644), ("/etc/shadow", 0o640),
            ("/etc/group", 0o644), ("/etc/gshadow", 0o640),
        ):
            rows.append({"path_label": path, "mode": mode, "owner_uid": 0})
        self.assertEqual(self.evaluate("FW-008", {"items": rows}).status,
                         FindingStatus.UNKNOWN)

    def test_sudoers_unexpected_path_is_unknown(self):
        result = self.evaluate("FW-007", {"items": [{
            "path_label": "/tmp/other", "mode": 0o440, "owner_uid": 0,
        }]})
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_ssh_permission_metadata_pass_is_scoped(self):
        result = self.evaluate("FW-009", {
            "service": {"load_state": "loaded", "active_state": "inactive",
                        "sub_state": "dead", "unit_file_state": "disabled"},
            "config": {"path_label": "/etc/ssh/sshd_config", "mode": 0o600,
                       "owner_uid": 0, "size_bytes": 200, "is_directory": False},
            "config_status": "available",
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("directives", result.reason)

    def test_ssh_absent_service_and_config_is_not_applicable(self):
        result = self.evaluate("FW-009", {
            "service": {"load_state": "not-found", "active_state": "inactive",
                        "sub_state": "dead", "unit_file_state": "not-found"},
            "config": None, "config_status": "SOURCE_NOT_FOUND",
            "ssh_unit_inventory": {"units": [], "count": 0},
            "ssh_unit_inventory_status": "available",
        })
        self.assertEqual(result.status, FindingStatus.NOT_APPLICABLE)

    def test_ssh_writable_config_fails(self):
        result = self.evaluate("FW-009", {
            "service": {"load_state": "loaded", "active_state": "active",
                        "sub_state": "running", "unit_file_state": "enabled"},
            "config": {"path_label": "/etc/ssh/sshd_config", "mode": 0o664,
                       "owner_uid": 0, "size_bytes": 200, "is_directory": False},
            "config_status": "available",
        })
        self.assertEqual(result.status, FindingStatus.FAIL)

    def test_ssh_absent_primary_with_alternative_unit_is_unknown(self):
        result = self.evaluate("FW-009", {
            "service": {"load_state": "not-found", "active_state": "inactive",
                        "sub_state": "dead", "unit_file_state": "not-found"},
            "config": None, "config_status": "SOURCE_NOT_FOUND",
            "ssh_unit_inventory": {"units": [{"unit": "dropbear.service",
                                                  "unit_file_state": "enabled"}], "count": 1},
            "ssh_unit_inventory_status": "available",
        })
        self.assertEqual(result.status, FindingStatus.UNKNOWN)
        self.assertIn("alternative SSH daemon", result.reason)

    def test_ssh_absent_primary_with_unavailable_inventory_is_unknown(self):
        result = self.evaluate("FW-009", {
            "service": {"load_state": "not-found", "active_state": "inactive",
                        "sub_state": "dead", "unit_file_state": "not-found"},
            "config": None, "config_status": "SOURCE_NOT_FOUND",
            "ssh_unit_inventory": {"units": [], "count": 0},
            "ssh_unit_inventory_status": "SOURCE_PERMISSION_DENIED",
        })
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_ssh_loaded_service_without_config_is_unknown(self):
        result = self.evaluate("FW-009", {
            "service": {"load_state": "loaded", "active_state": "inactive",
                        "sub_state": "dead", "unit_file_state": "disabled"},
            "config": None, "config_status": "SOURCE_NOT_FOUND",
            "ssh_unit_inventory": {"units": [], "count": 0},
            "ssh_unit_inventory_status": "available",
        })
        self.assertEqual(result.status, FindingStatus.UNKNOWN)


class NewSecurityEvaluatorTests(unittest.TestCase):
    def evaluate(self, rule_id, data):
        definition = DEFAULT_REGISTRY.get(rule_id)
        if rule_id == "FW-005":
            service = {
                "load_state": "loaded", "active_state": "active",
                "sub_state": "running", "unit_file_state": "enabled",
            }
            items = [
                Evidence("test:firewall-state", "firewall-state", STAMP,
                         CollectorStatus.OK, data),
                Evidence("test:firewall-service-state", "firewall-service-state",
                         STAMP, CollectorStatus.OK,
                         {"service": service, "unit": "nftables.service"}),
            ]
            return evaluate_rule(definition, items)
        return evaluate_rule(definition, [ev(rule_id, data)])

    def evaluate_firewall(self, ruleset, service):
        items = [
            Evidence("test:firewall-state", "firewall-state", STAMP,
                     CollectorStatus.OK, ruleset),
            Evidence("test:firewall-service-state", "firewall-service-state",
                     STAMP, CollectorStatus.OK, service),
        ]
        return evaluate_rule(DEFAULT_REGISTRY.get("FW-005"), items)

    def test_security_updates_current_metadata_pass(self):
        self.assertEqual(self.evaluate("FW-002", {
            "manager": "apt", "metadata_state": "current",
            "security_updates_count": 0,
        }).status, FindingStatus.PASS)

    def test_security_updates_pending_fail(self):
        self.assertEqual(self.evaluate("FW-002", {
            "manager": "rpm", "metadata_state": "current",
            "security_updates_count": 3,
        }).status, FindingStatus.FAIL)

    def test_security_advisory_classification_unavailable_is_unknown(self):
        result = self.evaluate("FW-002", {
            "manager": "apt", "metadata_state": "unsupported",
            "security_updates_count": None,
            "reason_code": "SECURITY_ADVISORY_METADATA_UNAVAILABLE",
        })
        self.assertEqual(result.status, FindingStatus.UNKNOWN)
        self.assertIn("ordinary upgrades", result.reason)

    def test_altrepo_pending_security_package_fails(self):
        result = self.evaluate("FW-002", {
            "manager": "apt", "metadata_state": "current",
            "security_updates_count": 1, "advisory_source": "ALTRepo",
            "branch": "p10", "cache_age_seconds": 60,
            "security_advisories_supported": True,
            "installed_package_count": 200,
            "pending_security_packages": [{
                "name": "openssl", "errata_id": "ALT-PU-2026-1234-1",
                "installed_version": "3.2.0", "fixed_version": "3.2.1",
                "vulnerability_count": 2,
            }],
            "ambiguous_package_count": 0, "comparison_complete": True,
        })
        self.assertEqual(result.status, FindingStatus.FAIL)
        self.assertIn("openssl", result.reason)

    def test_altrepo_empty_current_cache_passes(self):
        result = self.evaluate("FW-002", {
            "manager": "apt", "metadata_state": "current",
            "security_updates_count": 0, "advisory_source": "ALTRepo",
            "branch": "p10", "cache_age_seconds": 60,
            "security_advisories_supported": True,
            "installed_package_count": 200,
            "pending_security_packages": [],
            "ambiguous_package_count": 0, "comparison_complete": True,
        })
        self.assertEqual(result.status, FindingStatus.PASS)

    def test_altrepo_known_pending_package_fails_even_if_other_epoch_is_ambiguous(self):
        result = self.evaluate("FW-002", {
            "manager": "apt", "metadata_state": "current",
            "security_updates_count": 1, "advisory_source": "ALTRepo",
            "branch": "p10", "cache_age_seconds": 60,
            "security_advisories_supported": True,
            "installed_package_count": 200,
            "pending_security_packages": [{
                "name": "openssl", "errata_id": "ALT-PU-2026-1234-1",
                "installed_version": "3.2.0", "fixed_version": "3.2.1",
                "vulnerability_count": 2,
            }],
            "ambiguous_package_count": 1, "comparison_complete": False,
        })
        self.assertEqual(result.status, FindingStatus.FAIL)

    def test_altrepo_no_known_pending_with_ambiguous_epochs_is_unknown(self):
        result = self.evaluate("FW-002", {
            "manager": "apt", "metadata_state": "current",
            "security_updates_count": 0, "advisory_source": "ALTRepo",
            "branch": "p10", "cache_age_seconds": 60,
            "security_advisories_supported": True,
            "installed_package_count": 200,
            "pending_security_packages": [],
            "ambiguous_package_count": 1, "comparison_complete": False,
        })
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_altrepo_malformed_cache_metadata_is_unknown(self):
        result = self.evaluate("FW-002", {
            "manager": "apt", "metadata_state": "current",
            "security_updates_count": 0, "advisory_source": "ALTRepo",
            "branch": "p11", "cache_age_seconds": 60,
            "installed_package_count": 200,
            "pending_security_packages": [],
            "ambiguous_package_count": 0, "comparison_complete": True,
        })
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_missing_altrepo_cache_is_unknown_with_refresh_guidance(self):
        result = self.evaluate("FW-002", {
            "manager": "apt", "metadata_state": "stale",
            "security_updates_count": None,
            "reason_code": "SECURITY_ADVISORY_CACHE_MISSING",
        })
        self.assertEqual(result.status, FindingStatus.UNKNOWN)
        self.assertIn("refresh", result.reason)

    def test_security_updates_stale_metadata_unknown(self):
        self.assertEqual(self.evaluate("FW-002", {
            "manager": "apt", "metadata_state": "stale",
            "security_updates_count": 0,
        }).status, FindingStatus.UNKNOWN)

    def test_active_systemd_inventory_pass_is_inventory_only(self):
        result = self.evaluate("FW-003", {
            "count": 1,
            "units": [{"unit": "sshd.service", "load": "loaded",
                       "active": "active", "sub": "running"}],
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("Inventory only", result.reason)

    def test_empty_active_systemd_inventory_unknown(self):
        self.assertEqual(self.evaluate("FW-003", {
            "count": 0, "units": [],
        }).status, FindingStatus.UNKNOWN)

    def test_enabled_systemd_inventory_pass(self):
        self.assertEqual(self.evaluate("FW-004", {
            "count": 1,
            "units": [{"unit": "sshd.service", "state": "enabled",
                       "preset": "enabled"}],
        }).status, FindingStatus.PASS)

    def test_malformed_enabled_unit_unknown(self):
        self.assertEqual(self.evaluate("FW-004", {
            "count": 1,
            "units": [{"unit": "sshd.service", "state": "disabled",
                       "preset": "enabled"}],
        }).status, FindingStatus.UNKNOWN)

    def test_nftables_default_drop_input_pass(self):
        self.assertEqual(self.evaluate("FW-005", {
            "backend": "nftables",
            "chains": [{"family": "inet", "table": "filter",
                        "name": "input", "type": "filter",
                        "hook": "input", "policy": "drop"}],
        }).status, FindingStatus.PASS)

    def test_empty_nftables_ruleset_unknown_not_fail(self):
        self.assertEqual(self.evaluate("FW-005", {
            "backend": "nftables", "ruleset_state": "empty",
            "tables": [], "chains": [],
        }).status, FindingStatus.UNKNOWN)

    def test_nftables_accept_policy_unknown(self):
        self.assertEqual(self.evaluate("FW-005", {
            "backend": "nftables",
            "chains": [{"family": "inet", "table": "filter",
                        "name": "input", "type": "filter",
                        "hook": "input", "policy": "accept"}],
        }).status, FindingStatus.UNKNOWN)

    def test_missing_nftables_input_chain_unknown(self):
        self.assertEqual(self.evaluate("FW-005", {
            "backend": "nftables", "chains": [],
        }).status, FindingStatus.UNKNOWN)

    def test_mixed_nftables_input_policies_remain_unknown(self):
        self.assertEqual(self.evaluate("FW-005", {
            "backend": "nftables",
            "chains": [
                {"type": "filter", "hook": "input", "policy": "drop"},
                {"type": "filter", "hook": "input", "policy": "accept"},
            ],
        }).status, FindingStatus.UNKNOWN)

    def test_nftables_default_drop_requires_valid_service_evidence(self):
        ruleset = {
            "backend": "nftables",
            "chains": [{"family": "inet", "table": "filter",
                        "name": "input", "type": "filter",
                        "hook": "input", "policy": "drop"}],
        }
        result = self.evaluate_firewall(ruleset, {
            "unit": "nftables.service",
            "service": {"load_state": "loaded", "active_state": "active",
                        "sub_state": "running", "unit_file_state": "enabled"},
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("nftables.service is active", result.reason)

    def test_nftables_default_drop_with_inactive_service_is_current_snapshot_pass(self):
        ruleset = {
            "backend": "nftables",
            "chains": [{"type": "filter", "hook": "input", "policy": "drop"}],
        }
        result = self.evaluate_firewall(ruleset, {
            "unit": "nftables.service",
            "service": {"load_state": "loaded", "active_state": "inactive",
                        "sub_state": "dead", "unit_file_state": "disabled"},
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("persistence across reboot", result.reason)

    def test_nftables_empty_ruleset_remains_unknown_when_service_active(self):
        result = self.evaluate_firewall({
            "backend": "nftables", "ruleset_state": "empty", "tables": [], "chains": [],
        }, {
            "unit": "nftables.service",
            "service": {"load_state": "loaded", "active_state": "active",
                        "sub_state": "running", "unit_file_state": "enabled"},
        })
        self.assertEqual(result.status, FindingStatus.UNKNOWN)
        self.assertIn("contains no tables or chains", result.reason)

    def test_nftables_missing_or_malformed_service_metadata_unknown(self):
        ruleset = {
            "backend": "nftables",
            "chains": [{"type": "filter", "hook": "input", "policy": "drop"}],
        }
        for service in ({}, {"unit": "other.service", "service": {}},
                        {"unit": "nftables.service", "service": {
                            "load_state": "loaded", "active_state": "failed",
                            "sub_state": "failed", "unit_file_state": "enabled",
                        }}):
            with self.subTest(service=service):
                self.assertEqual(self.evaluate_firewall(ruleset, service).status,
                                 FindingStatus.UNKNOWN)

    def test_suid_sgid_safe_bounded_inventory_pass(self):
        self.assertEqual(self.evaluate("FW-010", {
            "count": 1, "truncated": False,
            "items": [{"mode": 0o4755, "owner_uid": 0,
                       "owner_gid": 0, "path": "/usr/bin/passwd"}],
        }).status, FindingStatus.PASS)

    def test_suid_sgid_group_writable_fail(self):
        self.assertEqual(self.evaluate("FW-010", {
            "count": 1, "truncated": False,
            "items": [{"mode": 0o4775, "owner_uid": 0,
                       "owner_gid": 0, "path": "/usr/bin/unsafe"}],
        }).status, FindingStatus.FAIL)

    def test_nonroot_owned_suid_fail(self):
        self.assertEqual(self.evaluate("FW-010", {
            "count": 1, "truncated": False,
            "items": [{"mode": 0o4755, "owner_uid": 1000,
                       "owner_gid": 1000, "path": "/usr/bin/unsafe"}],
        }).status, FindingStatus.FAIL)

    def test_truncated_suid_inventory_unknown(self):
        self.assertEqual(self.evaluate("FW-010", {
            "count": 1, "truncated": True,
            "items": [{"mode": 0o4755, "owner_uid": 0,
                       "owner_gid": 0, "path": "/usr/bin/passwd"}],
        }).status, FindingStatus.UNKNOWN)

    def test_kernel_baseline_pass(self):
        values = {
            "randomize_va_space": 2, "kptr_restrict": 1,
            "dmesg_restrict": 1, "ptrace_scope": 1,
            "protected_hardlinks": 1, "protected_symlinks": 1,
            "unprivileged_bpf_disabled": 1,
        }
        self.assertEqual(self.evaluate("FW-012", {"values": values}).status,
                         FindingStatus.PASS)

    def test_kernel_weak_value_fail(self):
        values = {
            "randomize_va_space": 0, "kptr_restrict": 1,
            "dmesg_restrict": 1, "ptrace_scope": 1,
            "protected_hardlinks": 1, "protected_symlinks": 1,
            "unprivileged_bpf_disabled": 1,
        }
        self.assertEqual(self.evaluate("FW-012", {"values": values}).status,
                         FindingStatus.FAIL)

    def test_kernel_missing_value_unknown(self):
        values = {
            "randomize_va_space": 2, "kptr_restrict": 1,
            "dmesg_restrict": 1, "ptrace_scope": 1,
            "protected_hardlinks": 1, "protected_symlinks": 1,
        }
        self.assertEqual(self.evaluate("FW-012", {"values": values}).status,
                         FindingStatus.UNKNOWN)


class SambaEvaluatorTests(unittest.TestCase):
    def evaluate_samba(self, services, processes=None, listeners=None,
                       unit_services=None, unit_sockets=None):
        return evaluate_rule(
            DEFAULT_REGISTRY.get("FW-013"),
            [ev("FW-013", {
                "services": services,
                "unit_services": unit_services if unit_services is not None else {
                    "count": 0, "malformed_lines": 0, "units": [],
                },
                "unit_sockets": unit_sockets if unit_sockets is not None else {
                    "count": 0, "malformed_lines": 0, "units": [],
                },
                "processes": processes if processes is not None else {
                    "process_count": 0, "processes": [],
                },
                "listeners": listeners if listeners is not None else {
                    "listener_count": 0, "listeners": [],
                },
            })],
        )

    def inactive(self):
        return {
            "load_state": "loaded",
            "active_state": "inactive",
            "sub_state": "dead",
            "unit_file_state": "disabled",
        }

    def test_both_samba_services_inactive_pass(self):
        result = self.evaluate_samba({
            "smb": self.inactive(),
            "nmb": self.inactive(),
        })
        self.assertEqual(result.status, FindingStatus.PASS)

    def test_active_samba_service_is_unknown(self):
        active = self.inactive()
        active["active_state"] = "active"
        result = self.evaluate_samba({
            "smb": active,
            "nmb": self.inactive(),
        })
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_missing_samba_service_is_unknown(self):
        result = self.evaluate_samba({"smb": self.inactive()})
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_invalid_samba_load_state_is_unknown(self):
        invalid = self.inactive()
        invalid["load_state"] = "error"
        result = self.evaluate_samba({
            "smb": invalid,
            "nmb": self.inactive(),
        })
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_known_smb_process_is_unknown(self):
        result = self.evaluate_samba(
            {"smb": self.inactive(), "nmb": self.inactive()},
            processes={"process_count": 1, "processes": ["smbd"]},
        )
        self.assertEqual(result.status, FindingStatus.UNKNOWN)
        self.assertIn("process", result.reason.lower())

    def test_standard_smb_listener_is_unknown(self):
        result = self.evaluate_samba(
            {"smb": self.inactive(), "nmb": self.inactive()},
            listeners={"listener_count": 1,
                       "listeners": [{"protocol": "tcp", "port": 445}]},
        )
        self.assertEqual(result.status, FindingStatus.UNKNOWN)
        self.assertIn("listener", result.reason.lower())

    def test_active_custom_smb_unit_is_unknown(self):
        result = self.evaluate_samba(
            {"smb": self.inactive(), "nmb": self.inactive()},
            unit_services={
                "count": 1, "malformed_lines": 0,
                "units": [{"unit": "custom-samba.service",
                           "active_state": "active"}],
            },
        )
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_malformed_samba_evidence_is_unknown(self):
        result = self.evaluate_samba(None)
        self.assertEqual(result.status, FindingStatus.UNKNOWN)


class NetworkEvaluatorTests(unittest.TestCase):
    def test_ip_interface_metadata_pass_without_literal_addresses(self):
        result = evaluate_rule(DEFAULT_REGISTRY.get("NW-002"), [ev("NW-002", {
            "count": 1, "items": [{"interface": "wlan0", "state": "UP",
                                  "addresses": [{"family": "ipv4", "prefix_length": 24}]}],
        })])
        self.assertEqual(result.status, FindingStatus.PASS)

    def test_ip_interface_empty_inventory_unknown(self):
        result = evaluate_rule(DEFAULT_REGISTRY.get("NW-002"), [ev("NW-002", {
            "count": 0, "items": [],
        })])
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_dns_nameserver_pass(self):
        result = evaluate_rule(DEFAULT_REGISTRY.get("NW-004"), [ev("NW-004", {
            "entries": [{"directive": "nameserver", "value": "127.0.0.53"}],
        })])
        self.assertEqual(result.status, FindingStatus.PASS)

    def test_dns_missing_nameserver_fail(self):
        result = evaluate_rule(DEFAULT_REGISTRY.get("NW-004"), [ev("NW-004", {
            "entries": [{"directive": "search", "value": "local"}],
        })])
        self.assertEqual(result.status, FindingStatus.FAIL)

    def test_inventory_empty_output_unknown(self):
        result = evaluate_rule(DEFAULT_REGISTRY.get("NW-002"), [ev("NW-002", {"lines": []})])
        self.assertEqual(result.status, FindingStatus.UNKNOWN)

    def test_tcp_listener_records_pass_without_security_claim(self):
        result = evaluate_rule(DEFAULT_REGISTRY.get("NW-005"), [ev("NW-005", {
            "lines": ["LISTEN 0 128 127.0.0.1:22 0.0.0.0:*"],
        })])
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("not individually classified", result.summary)

    def test_tcp_listener_header_only_is_valid_inventory(self):
        result = evaluate_rule(DEFAULT_REGISTRY.get("NW-005"), [ev("NW-005", {
            "lines": ["State Recv-Q Send-Q Local Address:Port Peer Address:Port"],
        })])
        self.assertEqual(result.status, FindingStatus.PASS)

    def test_tcp_listener_malformed_output_is_unknown(self):
        result = evaluate_rule(DEFAULT_REGISTRY.get("NW-005"), [ev("NW-005", {
            "lines": ["unexpected output"],
        })])
        self.assertEqual(result.status, FindingStatus.UNKNOWN)


class NewNetworkEvaluatorTests(unittest.TestCase):
    def evaluate(self, rule_id, data):
        return evaluate_rule(DEFAULT_REGISTRY.get(rule_id), [ev(rule_id, data)])

    def test_interface_inventory_pass(self):
        result = self.evaluate("NW-001", {
            "kind": "links", "count": 1,
            "items": [{"name": "wlan0", "flags": ["UP"], "mtu": 1500}],
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("inventory only", result.reason)

    def test_interface_inventory_malformed_unknown(self):
        self.assertEqual(self.evaluate("NW-001", {
            "kind": "links", "count": 1,
            "items": [{"name": "wlan0", "flags": "UP"}],
        }).status, FindingStatus.UNKNOWN)

    def test_routes_inventory_pass_without_gateway_values(self):
        result = self.evaluate("NW-003", {
            "kind": "routes", "count": 1,
            "items": [{"dst": "default", "dev": "wlan0", "table": "main"}],
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("Gateway addresses", result.reason)

    def test_empty_route_inventory_unknown(self):
        self.assertEqual(self.evaluate("NW-003", {
            "kind": "routes", "count": 0, "items": [],
        }).status, FindingStatus.UNKNOWN)

    def test_udp_listener_inventory_pass(self):
        self.assertEqual(self.evaluate("NW-006", {
            "kind": "udp", "count": 1,
            "items": [{"protocol": "udp", "local": {
                "port": 5353, "bind": "loopback", "family": "ipv4",
            }}],
        }).status, FindingStatus.PASS)

    def test_empty_udp_listener_inventory_is_valid(self):
        self.assertEqual(self.evaluate("NW-006", {
            "kind": "udp", "count": 0, "items": [],
        }).status, FindingStatus.PASS)

    def test_udp_malformed_endpoint_unknown(self):
        self.assertEqual(self.evaluate("NW-006", {
            "kind": "udp", "count": 1,
            "items": [{"protocol": "udp", "local": {
                "port": 70000, "bind": "wildcard", "family": "ipv4",
            }}],
        }).status, FindingStatus.UNKNOWN)

    def test_connections_inventory_pass_without_endpoints(self):
        result = self.evaluate("NW-007", {
            "kind": "connections", "count": 1,
            "items": [{"protocol": "tcp", "family": "ipv4"}],
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("peer identity", result.reason)

    def test_empty_connections_inventory_is_valid(self):
        self.assertEqual(self.evaluate("NW-007", {
            "kind": "connections", "count": 0, "items": [],
        }).status, FindingStatus.PASS)

    def test_listener_process_metadata_pass(self):
        result = self.evaluate("NW-008", {
            "kind": "processes", "count": 1,
            "items": [{"protocol": "tcp", "process": "sshd", "local": {
                "port": 22, "bind": "wildcard", "family": "ipv4",
            }}],
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("Process IDs", result.reason)

    def test_listener_process_missing_name_unknown(self):
        self.assertEqual(self.evaluate("NW-008", {
            "kind": "processes", "count": 1,
            "items": [{"protocol": "tcp", "process": None, "local": {
                "port": 22, "bind": "wildcard", "family": "ipv4",
            }}],
        }).status, FindingStatus.UNKNOWN)

    def test_ipv6_inventory_pass(self):
        result = self.evaluate("NW-009", {
            "kind": "ipv6", "count": 1,
            "items": [{"interface": "wlan0", "addresses": [
                {"family": "inet6", "prefixlen": 64, "scope": "link"},
            ]}],
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("does not establish global IPv6 disablement", result.reason)

    def test_ipv6_malformed_prefix_unknown(self):
        self.assertEqual(self.evaluate("NW-009", {
            "kind": "ipv6", "count": 1,
            "items": [{"interface": "wlan0", "addresses": [
                {"family": "inet6", "prefixlen": 129},
            ]}],
        }).status, FindingStatus.UNKNOWN)

    def test_proxy_metadata_pass_without_values(self):
        result = self.evaluate("NW-010", {
            "proxy_variable_names": ["HTTPS_PROXY"],
            "system_environment_file_status": "available",
            "system_environment_file": {"exists": True, "mode": 0o644},
            "values_collected": False,
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("does not prove", result.reason)

    def test_proxy_metadata_with_values_unknown(self):
        self.assertEqual(self.evaluate("NW-010", {
            "proxy_variable_names": ["HTTPS_PROXY"],
            "system_environment_file_status": "available",
            "values_collected": True,
        }).status, FindingStatus.UNKNOWN)

    def test_vpn_heuristic_pass_with_no_candidates(self):
        result = self.evaluate("NW-011", {
            "candidates": [], "candidate_count": 0,
            "interfaces_examined": 3, "heuristic_only": True,
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("does not prove", result.reason)

    def test_vpn_heuristic_inconsistent_count_unknown(self):
        self.assertEqual(self.evaluate("NW-011", {
            "candidates": [], "candidate_count": 1,
            "interfaces_examined": 3, "heuristic_only": True,
        }).status, FindingStatus.UNKNOWN)

    def test_local_service_inventory_pass(self):
        result = self.evaluate("NW-012", {
            "kind": "local_services", "count": 1,
            "items": [{"protocol": "tcp", "service": "ssh", "local": {
                "port": 22, "bind": "wildcard", "family": "ipv4",
            }}],
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("not itself a vulnerability", result.reason)

    def test_empty_local_service_inventory_is_valid(self):
        self.assertEqual(self.evaluate("NW-012", {
            "kind": "local_services", "count": 0, "items": [],
        }).status, FindingStatus.PASS)

    def test_local_service_invalid_protocol_unknown(self):
        self.assertEqual(self.evaluate("NW-012", {
            "kind": "local_services", "count": 1,
            "items": [{"protocol": "icmp", "service": None, "local": {
                "port": 22, "bind": "wildcard", "family": "ipv4",
            }}],
        }).status, FindingStatus.UNKNOWN)


class RemainingPrivacyEvaluatorTests(unittest.TestCase):
    def evaluate(self, rule_id, data):
        return evaluate_rule(DEFAULT_REGISTRY.get(rule_id), [ev(rule_id, data)])

    def test_log_config_metadata_pass(self):
        result = self.evaluate("PR-006", {"complete": True, "items": [
            {"path_label": "journald.conf", "exists": True, "mode": 0o644, "owner_uid": 0},
            {"path_label": "rsyslog.d", "exists": False},
        ]})
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("contents", result.reason)

    def test_log_config_incomplete_unknown(self):
        self.assertEqual(self.evaluate("PR-006", {"complete": False, "items": []}).status, FindingStatus.UNKNOWN)

    def test_log_config_unexpected_path_unknown(self):
        self.assertEqual(self.evaluate("PR-006", {"complete": True, "items": [
            {"path_label": "/etc/passwd", "exists": True, "mode": 0o644, "owner_uid": 0},
        ]}).status, FindingStatus.UNKNOWN)

    def test_telemetry_inventory_pass_without_contents(self):
        result = self.evaluate("PR-007", {"complete": True, "sources_examined": 2, "items": [
            {"source_id": "known-service-a", "config_present": True, "metadata_only": True},
            {"source_id": "known-service-b", "config_present": False, "metadata_only": True},
        ]})
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("does not establish active telemetry", result.reason)

    def test_telemetry_duplicate_source_unknown(self):
        self.assertEqual(self.evaluate("PR-007", {"complete": True, "sources_examined": 2, "items": [
            {"source_id": "service-a", "config_present": True, "metadata_only": True},
            {"source_id": "service-a", "config_present": False, "metadata_only": True},
        ]}).status, FindingStatus.UNKNOWN)

    def test_telemetry_missing_sources_unknown(self):
        self.assertEqual(self.evaluate("PR-007", {"complete": True, "sources_examined": 0, "items": []}).status, FindingStatus.UNKNOWN)

    def test_removable_mount_inventory_pass_empty(self):
        result = self.evaluate("PR-010", {"complete": True, "count": 0, "items": []})
        self.assertEqual(result.status, FindingStatus.PASS)

    def test_removable_mount_inventory_pass_metadata_only(self):
        result = self.evaluate("PR-010", {"complete": True, "count": 1, "items": [
            {"removable": True, "mountpoint_label": "removable-mount-1", "filesystem_type": "vfat"},
        ]})
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("device trust", result.reason)

    def test_removable_mount_malformed_unknown(self):
        self.assertEqual(self.evaluate("PR-010", {"complete": True, "count": 1, "items": [
            {"removable": False, "mountpoint_label": "/media/user/USB", "filesystem_type": "vfat"},
        ]}).status, FindingStatus.UNKNOWN)

    def test_remote_mount_inventory_pass_empty(self):
        self.assertEqual(self.evaluate("PR-011", {"complete": True, "count": 0, "items": []}).status, FindingStatus.PASS)

    def test_remote_mount_inventory_pass_known_type(self):
        result = self.evaluate("PR-011", {"complete": True, "count": 1, "items": [
            {"filesystem_type": "nfs4", "mountpoint_label": "remote-mount-1"},
        ]})
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("credentials", result.reason)

    def test_remote_mount_unknown_type_unknown(self):
        self.assertEqual(self.evaluate("PR-011", {"complete": True, "count": 1, "items": [
            {"filesystem_type": "ext4", "mountpoint_label": "mount-1"},
        ]}).status, FindingStatus.UNKNOWN)

    def test_log_retention_setting_names_pass_without_values(self):
        result = self.evaluate("PR-012", {"source_status": "available", "settings_present": [
            "SystemMaxUse", "SystemKeepFree", "MaxRetentionSec",
        ]})
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("Setting values", result.reason)

    def test_log_retention_unknown_when_source_unavailable(self):
        self.assertEqual(self.evaluate("PR-012", {"source_status": "unavailable", "settings_present": []}).status, FindingStatus.UNKNOWN)

    def test_log_retention_unexpected_or_duplicate_key_unknown(self):
        self.assertEqual(self.evaluate("PR-012", {"source_status": "available", "settings_present": [
            "SystemMaxUse", "UnknownSetting",
        ]}).status, FindingStatus.UNKNOWN)


class PrivacyEvaluatorTests(unittest.TestCase):
    def evaluate(self, rule_id, data):
        return evaluate_rule(DEFAULT_REGISTRY.get(rule_id), [ev(rule_id, data)])

    def test_home_exists_pass(self):
        self.assertEqual(self.evaluate("PR-001", {
            "home_exists": True, "mode": 0o700, "owner_uid": 500,
        }).status, FindingStatus.PASS)

    def test_home_execute_only_for_others_passes_with_caveat(self):
        result = self.evaluate("PR-002", {
            "home_exists": True, "mode": 0o701, "owner_uid": 500,
        })
        self.assertEqual(result.status, FindingStatus.PASS)
        self.assertIn("execute-only", result.summary)
        self.assertIn("known child path", result.reason)

    def test_home_group_or_other_read_fails(self):
        self.assertEqual(self.evaluate("PR-002", {
            "home_exists": True, "mode": 0o740, "owner_uid": 500,
        }).status, FindingStatus.FAIL)

    def test_home_group_or_other_write_fails(self):
        self.assertEqual(self.evaluate("PR-002", {
            "home_exists": True, "mode": 0o702, "owner_uid": 500,
        }).status, FindingStatus.FAIL)

    def test_home_execute_only_for_group_and_other_passes(self):
        self.assertEqual(self.evaluate("PR-002", {
            "home_exists": True, "mode": 0o711, "owner_uid": 500,
        }).status, FindingStatus.PASS)

    def test_home_private_mode_passes(self):
        self.assertEqual(self.evaluate("PR-002", {
            "home_exists": True, "mode": 0o700, "owner_uid": 500,
        }).status, FindingStatus.PASS)

    def test_home_invalid_mode_is_unknown(self):
        for mode in (True, -1, 0o10000):
            with self.subTest(mode=mode):
                self.assertEqual(self.evaluate("PR-002", {
                    "home_exists": True, "mode": mode, "owner_uid": 500,
                }).status, FindingStatus.UNKNOWN)

    def test_environment_names_pass_without_values(self):
        self.assertEqual(self.evaluate("PR-003", {"names": ["PATH", "HOME"]}).status,
                         FindingStatus.PASS)

    def test_ssh_directory_permissive_mode_fail(self):
        self.assertEqual(self.evaluate("PR-004", {"items": [{
            "path_label": ".ssh", "mode": 0o755, "owner_uid": 500,
            "size_bytes": 10, "is_directory": True,
        }]}).status, FindingStatus.FAIL)

    def test_history_private_mode_pass(self):
        self.assertEqual(self.evaluate("PR-005", {"items": [{
            "path_label": ".bash_history", "mode": 0o600, "owner_uid": 500,
            "size_bytes": 10, "is_directory": False,
        }]}).status, FindingStatus.PASS)

    def test_history_readable_by_others_fail(self):
        self.assertEqual(self.evaluate("PR-005", {"items": [{
            "path_label": ".bash_history", "mode": 0o644, "owner_uid": 500,
            "size_bytes": 10, "is_directory": False,
        }]}).status, FindingStatus.FAIL)

    def test_autostart_directory_group_writable_fail(self):
        self.assertEqual(self.evaluate("PR-008", {"items": [{
            "path_label": ".config/autostart", "mode": 0o775,
            "owner_uid": 500, "size_bytes": 10, "is_directory": True,
        }]}).status, FindingStatus.FAIL)

    def test_temp_world_writable_without_sticky_fail(self):
        result = self.evaluate("PR-009", {
            "/tmp": {"mode": 0o777, "owner_uid": 0, "is_directory": True},
            "/var/tmp": {"mode": 0o1777, "owner_uid": 0, "is_directory": True},
        })
        self.assertEqual(result.status, FindingStatus.FAIL)

    def test_temp_secure_modes_pass(self):
        result = self.evaluate("PR-009", {
            "/tmp": {"mode": 0o1777, "owner_uid": 0, "is_directory": True},
            "/var/tmp": {"mode": 0o1777, "owner_uid": 0, "is_directory": True},
        })
        self.assertEqual(result.status, FindingStatus.PASS)


if __name__ == "__main__":
    unittest.main()
