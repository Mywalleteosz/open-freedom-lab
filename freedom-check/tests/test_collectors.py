"""Collector boundary tests using temporary fixtures and mocked commands."""
import os
import tempfile
import unittest
from unittest import mock

from freedom_check.collectors import (
    FILE_SOURCES, NetworkCollector, PrivacyCollector, SecurityCollector,
    SystemCollector, _parse_ip_brief, _parse_ip_json, _parse_nft_ruleset,
    _parse_os_release, _parse_ss, _parse_sshd_state, _parse_suid_sgid, _parse_mount_inventory,
    _parse_log_retention_names, _parse_ssh_unit_inventory, _parse_rpm_inventory,
    _evaluate_altlinux_security_updates, _parse_smb_unit_inventory,
    _parse_smb_processes, _parse_smb_listeners, _read_fixed_file,
)
from freedom_check.contracts import CollectorContext, CollectorStatus, Evidence


def context(sources, audit_id="test-audit", requested_sources=None):
    return CollectorContext(
        audit_id=audit_id, profile_id="desktop", depth="balanced",
        platform="linux", allowed_sources=list(sources),
        limits={"source_bytes": 16384, "evidence_items": 500},
        capabilities=[], started_at="2026-12-09T12:00:00+00:00",
        requested_sources=requested_sources,
    )


class CollectorReaderTests(unittest.TestCase):
    def test_reads_small_regular_file(self):
        with tempfile.NamedTemporaryFile(mode="w+", encoding="utf-8") as handle:
            handle.write("NAME=Fixture\nID=fixture\n")
            handle.flush()
            value, error = _read_fixed_file(handle.name)
        self.assertIsNone(error)
        self.assertIn("NAME=Fixture", value)

    def test_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "target")
            link = os.path.join(directory, "link")
            with open(target, "w", encoding="utf-8") as handle:
                handle.write("safe")
            os.symlink(target, link)
            value, error = _read_fixed_file(link)
        self.assertIsNone(value)
        self.assertEqual(error, "SYMLINK_REJECTED")

    def test_rejects_directory_as_file(self):
        with tempfile.TemporaryDirectory() as directory:
            value, error = _read_fixed_file(directory)
        self.assertIsNone(value)
        self.assertEqual(error, "SOURCE_INVALID")

    def test_enforces_byte_limit(self):
        with tempfile.NamedTemporaryFile(mode="w+", encoding="utf-8") as handle:
            handle.write("12345")
            handle.flush()
            value, error = _read_fixed_file(handle.name, max_bytes=4)
        self.assertIsNone(value)
        self.assertEqual(error, "OUTPUT_LIMIT_EXCEEDED")

    def test_os_release_parser_uses_allowlisted_keys(self):
        parsed = _parse_os_release('NAME="Example"\nID=example\nSECRET=do-not-copy\n')
        self.assertEqual(parsed, {"NAME": "Example", "ID": "example"})
        self.assertNotIn("SECRET", parsed)


class PrivacyCollectorP16Tests(unittest.TestCase):
    def test_log_config_collects_metadata_only_and_handles_absent_paths(self):
        from types import SimpleNamespace
        def fake_stat(path):
            if path.endswith("journald.conf.d"):
                return SimpleNamespace(st_mode=0o40755, st_uid=0), None
            if path.endswith("rsyslog.conf"):
                return None, "SOURCE_NOT_FOUND"
            return SimpleNamespace(st_mode=0o100644, st_uid=0), None
        with mock.patch("freedom_check.collectors._safe_stat", side_effect=fake_stat):
            evidence = PrivacyCollector()._collect_source("log-config", context(["log-config"]))
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertTrue(evidence.data["complete"])
        self.assertEqual(len(evidence.data["items"]), 4)
        self.assertNotIn("contents", repr(evidence.data))

    def test_log_config_permission_error_is_partial(self):
        with mock.patch("freedom_check.collectors._safe_stat", return_value=(None, "SOURCE_PERMISSION_DENIED")):
            evidence = PrivacyCollector()._collect_source("log-config", context(["log-config"]))
        self.assertEqual(evidence.status, CollectorStatus.PARTIAL)
        self.assertFalse(evidence.data["complete"])

    def test_telemetry_inventory_keeps_allowlisted_labels_only(self):
        from types import SimpleNamespace
        def fake_stat(path):
            return SimpleNamespace(st_mode=0o100644, st_uid=0), None
        with mock.patch("freedom_check.collectors._safe_stat", side_effect=fake_stat):
            evidence = PrivacyCollector()._collect_source("telemetry-metadata", context(["telemetry-metadata"]))
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["sources_examined"], 5)
        self.assertTrue(all(row["metadata_only"] for row in evidence.data["items"]))
        self.assertNotIn("/etc/", repr(evidence.data))

    def test_telemetry_permission_error_is_partial(self):
        with mock.patch("freedom_check.collectors._safe_stat", return_value=(None, "SOURCE_PERMISSION_DENIED")):
            evidence = PrivacyCollector()._collect_source("telemetry-metadata", context(["telemetry-metadata"]))
        self.assertEqual(evidence.status, CollectorStatus.PARTIAL)
        self.assertFalse(evidence.data["complete"])

    def test_mount_parser_sanitizes_mountpoints_and_classifies_types(self):
        parsed = _parse_mount_inventory(
            "/media/private/USB vfat\n/mnt/private-share nfs4\n/home ext4\n")
        self.assertEqual(parsed["removable"]["count"], 1)
        self.assertEqual(parsed["remote"]["count"], 1)
        self.assertNotIn("private", repr(parsed))
        self.assertNotIn("/media", repr(parsed))

    def test_empty_mount_inventory_is_incomplete(self):
        parsed = _parse_mount_inventory("")
        self.assertFalse(parsed["removable"]["complete"])
        self.assertFalse(parsed["remote"]["complete"])

    def test_mount_parser_marks_malformed_inventory_incomplete(self):
        parsed = _parse_mount_inventory("/mount ext4 extra\n")
        self.assertEqual(parsed["malformed_lines"], 1)
        self.assertFalse(parsed["removable"]["complete"])
        self.assertFalse(parsed["remote"]["complete"])

    def test_removable_mount_collector_uses_fixed_runner_and_sanitizes(self):
        fake = mock.Mock(status="ok", truncated=False, stdout=b"/media/private vfat\n", error_code=None)
        collector = PrivacyCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        evidence = collector._collect_source("removable-mounts", context(["removable-mounts"]))
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["count"], 1)
        self.assertNotIn("/media/private", repr(evidence.data))
        collector.runner.run.assert_called_once_with("privacy.mount_inventory")

    def test_remote_mount_collector_uses_fixed_runner_and_sanitizes(self):
        fake = mock.Mock(status="ok", truncated=False, stdout=b"/mnt/private-server nfs4\n", error_code=None)
        collector = PrivacyCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        evidence = collector._collect_source("remote-mounts", context(["remote-mounts"]))
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["count"], 1)
        self.assertNotIn("private-server", repr(evidence.data))
        collector.runner.run.assert_called_once_with("privacy.mount_inventory")

    def test_mount_truncation_never_becomes_complete(self):
        fake = mock.Mock(status="ok", truncated=True, stdout=b"/media/private vfat\n", error_code=None)
        collector = PrivacyCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        evidence = collector._collect_source("removable-mounts", context(["removable-mounts"]))
        self.assertEqual(evidence.status, CollectorStatus.LIMIT_EXCEEDED)

    def test_log_retention_parser_keeps_setting_names_not_values(self):
        parsed = _parse_log_retention_names(
            "[Journal]\nSystemMaxUse=500M\nSystemKeepFree=1G\n# MaxRetentionSec=1month\nUnknown=secret\n")
        self.assertEqual(parsed, ["SystemKeepFree", "SystemMaxUse"])
        self.assertNotIn("500M", repr(parsed))
        self.assertNotIn("secret", repr(parsed))

    def test_log_retention_collector_does_not_retain_config_values(self):
        with mock.patch("freedom_check.collectors._read_fixed_file",
                        return_value=("[Journal]\nSystemMaxUse=999M\n", None)):
            evidence = PrivacyCollector()._collect_source("log-retention", context(["log-retention"]))
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["settings_present"], ["SystemMaxUse"])
        self.assertNotIn("999M", repr(evidence.data))
        self.assertFalse(evidence.data["values_collected"])

    def test_log_retention_unavailable_config_remains_unavailable(self):
        with mock.patch("freedom_check.collectors._read_fixed_file",
                        return_value=(None, "SOURCE_NOT_FOUND")):
            evidence = PrivacyCollector()._collect_source("log-retention", context(["log-retention"]))
        self.assertEqual(evidence.status, CollectorStatus.UNAVAILABLE)


class CollectorBehaviorTests(unittest.TestCase):
    def test_collectors_cover_expected_groups(self):
        self.assertEqual(len(SystemCollector.source_ids), 8)
        self.assertEqual(len(SecurityCollector.source_ids), 8)
        self.assertEqual(len(NetworkCollector.source_ids), 12)
        self.assertEqual(len(PrivacyCollector.source_ids), 12)

    def test_requested_sources_none_preserves_full_collection(self):
        collector = NetworkCollector(runner=mock.Mock())
        calls = []

        def collect_source(source_id, collector_context):
            calls.append(source_id)
            return Evidence(
                collector_context.audit_id + ":" + source_id,
                source_id, "2026-12-09T12:00:00+00:00",
                CollectorStatus.OK, {},
            )

        with mock.patch.object(collector, "_collect_source", side_effect=collect_source):
            result = collector.collect(context(collector.source_ids))

        self.assertEqual(set(result.evidence), set(collector.source_ids))
        self.assertEqual(set(calls), set(collector.source_ids))
        self.assertEqual(len(calls), len(collector.source_ids))

    def test_empty_requested_sources_collects_nothing(self):
        collector = NetworkCollector(runner=mock.Mock())

        with mock.patch.object(collector, "_collect_source") as source:
            result = collector.collect(context(
                collector.source_ids, requested_sources=[]
            ))

        source.assert_not_called()
        collector.runner.run.assert_not_called()
        self.assertEqual(result.evidence, {})

    def test_requested_sources_collects_only_selected_source(self):
        collector = NetworkCollector(runner=mock.Mock())
        selected = "ip-addresses"

        def collect_source(source_id, collector_context):
            return Evidence(
                collector_context.audit_id + ":" + source_id,
                source_id, "2026-12-09T12:00:00+00:00",
                CollectorStatus.OK, {},
            )

        with mock.patch.object(
            collector, "_collect_source", side_effect=collect_source
        ) as source:
            result = collector.collect(context(
                collector.source_ids, requested_sources=[selected]
            ))

        self.assertEqual(list(result.evidence), [selected])
        source.assert_called_once()
        self.assertEqual(source.call_args.args[0], selected)

    def test_requested_source_outside_allowlist_is_rejected_by_context(self):
        with self.assertRaisesRegex(ValueError, "requested_sources must be allowlisted"):
            context([], requested_sources=["ip-links"])

    def test_disallowed_requested_source_runs_no_command(self):
        collector = NetworkCollector(runner=mock.Mock())
        item = collector._collect_source(
            "ip-links", context([])
        )

        self.assertEqual(item.status, CollectorStatus.UNAVAILABLE)
        self.assertEqual(item.warnings, ["SOURCE_NOT_ALLOWED"])
        collector.runner.run.assert_not_called()

    def test_disallowed_sources_become_unavailable_without_running_commands(self):
        collector = NetworkCollector(runner=mock.Mock())
        result = collector.collect(context([]))
        collector.runner.run.assert_not_called()
        self.assertEqual(result.evidence["ip-links"].status, CollectorStatus.UNAVAILABLE)

    def test_disallowed_source_is_not_read(self):
        collector = SystemCollector()
        with mock.patch("freedom_check.collectors._read_fixed_file") as reader:
            result = collector.collect(context(["package-metadata"]))
        self.assertEqual(reader.call_args_list, [mock.call("/etc/os-release", max_bytes=4096)])
        self.assertEqual(result.evidence["os-release"].warnings, ["SOURCE_NOT_ALLOWED"])

    def test_environment_collector_returns_names_not_values(self):
        with mock.patch.dict(os.environ, {"FC_SECRET_CANARY": "never-store-this"}, clear=True):
            result = PrivacyCollector().collect(context(["environment-names"]))
        evidence = result.evidence["environment-names"]
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertIn("FC_SECRET_CANARY", evidence.data["names"])
        self.assertNotIn("never-store-this", repr(evidence.data))

    def test_command_output_is_bounded_and_stderr_is_not_exposed(self):
        fake = mock.Mock()
        fake.status = "ok"
        fake.stdout = b"lo UNKNOWN 127.0.0.1/8\nwlan0 UP 192.0.2.1/24\n"
        fake.stderr = b"private diagnostic"
        fake.error_code = None
        fake.truncated = False
        collector = NetworkCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        result = collector.collect(context(["ip-addresses"]))
        evidence = result.evidence["ip-addresses"]
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["count"], 2)
        self.assertNotIn("192.0.2.1", repr(evidence))
        self.assertNotIn("private diagnostic", repr(evidence))

    def test_collector_failure_does_not_abort_other_sources(self):
        collector = SystemCollector()
        def read(path, max_bytes=16384):
            return None, "SOURCE_PERMISSION_DENIED"
        with mock.patch("freedom_check.collectors._read_fixed_file", side_effect=read):
            result = collector.collect(context(["os-release", "package-metadata"]))
        self.assertIn("os-release", result.evidence)
        self.assertIn("package-metadata", result.evidence)
        self.assertEqual(result.evidence["os-release"].status, CollectorStatus.UNAVAILABLE)
        self.assertEqual(result.evidence["package-metadata"].status, CollectorStatus.UNAVAILABLE)

    def test_rpm_inventory_parser_and_altrepo_version_matching(self):
        installed = _parse_rpm_inventory(
            "openssl\t0\t3.2.0\talt1\n"
            "bash\t0\t4.4.23\talt1\n"
        )
        self.assertEqual(len(installed), 2)
        cache = {"packages": [{
            "name": "openssl", "epoch": 0, "version": "3.2.1",
            "release": "alt1", "errata_id": "ALT-PU-2026-1234-1",
            "vulnerability_count": 2,
        }]}
        pending, ambiguous = _evaluate_altlinux_security_updates(installed, cache)
        self.assertFalse(ambiguous)
        self.assertEqual([item["name"] for item in pending], ["openssl"])

    def test_altrepo_comparison_marks_nonzero_epoch_as_ambiguous(self):
        installed = {"openssl": [(1, "3.2.0", "alt1")]}
        cache = {"packages": [{
            "name": "openssl", "epoch": 0, "version": "3.2.1",
            "release": "alt1", "errata_id": "ALT-PU-2026-1234-1",
            "vulnerability_count": 2,
        }]}
        pending, ambiguous = _evaluate_altlinux_security_updates(installed, cache)
        self.assertEqual(pending, [])
        self.assertEqual(ambiguous, ["openssl"])

    def test_rpm_inventory_parser_rejects_malformed_rows(self):
        self.assertIsNone(_parse_rpm_inventory("openssl\t0\t3.2.0\n"))
        self.assertIsNone(_parse_rpm_inventory("bad name\t0\t1.0\talt1\n"))

    def test_package_metadata_uses_fresh_altrepo_cache_and_read_only_rpm_inventory(self):
        from types import SimpleNamespace
        fake_stat = SimpleNamespace(st_mode=0o100755, st_uid=0, st_size=4096)
        cache = {"packages": [{
            "name": "openssl", "epoch": 0, "version": "3.2.1",
            "release": "alt1", "errata_id": "ALT-PU-2026-1234-1",
            "vulnerability_count": 2,
        }]}
        command_result = mock.Mock(
            status="ok", truncated=False, error_code=None,
            stdout=b"openssl\t0\t3.2.0\talt1\nbash\t0\t4.4.23\talt1\n",
        )
        collector = SystemCollector(runner=mock.Mock())
        collector.runner.run.return_value = command_result
        with mock.patch("freedom_check.collectors._read_fixed_file",
                        return_value=('ID=altlinux\nVERSION_ID="10.4"\n', None)), \
             mock.patch("freedom_check.collectors._safe_stat",
                        return_value=(fake_stat, None)), \
             mock.patch("freedom_check.collectors.load_advisory_cache",
                        return_value=(cache, None, 60)):
            evidence = collector._collect_source(
                "package-metadata", context(["package-metadata"]))
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["manager"], "apt")
        self.assertEqual(evidence.data["metadata_state"], "current")
        self.assertEqual(evidence.data["security_updates_count"], 1)
        self.assertEqual(evidence.data["pending_security_packages"][0]["name"], "openssl")
        self.assertEqual(evidence.data["branch"], "p10")
        self.assertFalse(evidence.data["package_lists_refreshed"])
        self.assertFalse(evidence.data["packages_changed"])
        collector.runner.run.assert_called_once_with("system.rpm_packages")
        self.assertNotIn("bash", repr(evidence.data))

    def test_package_metadata_without_altrepo_cache_stays_unknown_and_runs_no_package_query(self):
        from types import SimpleNamespace
        fake_stat = SimpleNamespace(st_mode=0o100755, st_uid=0, st_size=4096)
        collector = SystemCollector(runner=mock.Mock())
        with mock.patch("freedom_check.collectors._read_fixed_file",
                        return_value=('ID=altlinux\nVERSION_ID="10.4"\n', None)), \
             mock.patch("freedom_check.collectors._safe_stat",
                        return_value=(fake_stat, None)), \
             mock.patch("freedom_check.collectors.load_advisory_cache",
                        return_value=(None, "SECURITY_ADVISORY_CACHE_MISSING", None)):
            evidence = collector._collect_source(
                "package-metadata", context(["package-metadata"]))
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["metadata_state"], "stale")
        self.assertIsNone(evidence.data["security_updates_count"])
        self.assertEqual(evidence.data["reason_code"], "SECURITY_ADVISORY_CACHE_MISSING")
        collector.runner.run.assert_not_called()

    def test_sshd_state_parser_retains_only_allowlisted_fields(self):
        parsed = _parse_sshd_state(
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=disabled\n")
        self.assertEqual(parsed, {
            "load_state": "loaded", "active_state": "inactive",
            "sub_state": "dead", "unit_file_state": "disabled",
        })
        self.assertIsNone(_parse_sshd_state("LoadState=loaded\nDescription=private\n"))
        self.assertIsNone(_parse_sshd_state("LoadState=loaded\n"))
        absent = _parse_sshd_state(
            "LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=\n")
        self.assertEqual(absent["load_state"], "not-found")
        self.assertEqual(absent["unit_file_state"], "")
        self.assertIsNone(_parse_sshd_state(
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=\n"))

    def test_samba_metadata_collects_only_two_fixed_service_states(self):
        inactive = (
            b"LoadState=loaded\nActiveState=inactive\n"
            b"SubState=dead\nUnitFileState=disabled\n"
        )
        outputs = [
            inactive,
            inactive,
            b"smb.service loaded inactive dead Samba SMB daemon\n",
            b"smbd.socket loaded inactive dead Samba socket\n",
            b"systemd\nsshd\n",
            b"tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nudp UNCONN 0 0 0.0.0.0:68 0.0.0.0:*\n",
        ]
        results = []
        for output in outputs:
            result = mock.Mock(status="ok", truncated=False, error_code=None)
            result.stdout = output
            results.append(result)

        collector = SecurityCollector(runner=mock.Mock())
        collector.runner.run.side_effect = results

        evidence = collector._collect_source(
            "samba-metadata", context(["samba-metadata"])
        )

        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["services"]["smb"]["active_state"], "inactive")
        self.assertEqual(evidence.data["services"]["nmb"]["active_state"], "inactive")
        self.assertEqual(evidence.data["unit_services"]["count"], 1)
        self.assertEqual(evidence.data["unit_sockets"]["count"], 1)
        self.assertEqual(evidence.data["processes"]["processes"], [])
        self.assertEqual(evidence.data["listeners"]["listeners"], [])
        self.assertFalse(evidence.data["configuration_inspected"])
        self.assertFalse(evidence.data["network_probes_performed"])
        self.assertFalse(evidence.data["process_arguments_collected"])
        self.assertFalse(evidence.data["listener_addresses_collected"])
        self.assertEqual(
            [call.args[0] for call in collector.runner.run.call_args_list],
            [
                "systemd.smb_state", "systemd.nmb_state",
                "systemd.smb_services", "systemd.smb_sockets",
                "security.smb_processes", "security.smb_listeners",
            ],
        )

    def test_smb_unit_parser_keeps_only_relevant_unit_metadata(self):
        parsed = _parse_smb_unit_inventory(
            "smb.service loaded active running Samba server\n"
            "cups.service loaded active running CUPS\n"
            "ksmbd.socket loaded inactive dead Kernel SMB socket\n"
        )
        self.assertEqual(parsed["count"], 2)
        self.assertEqual(
            [row["unit"] for row in parsed["units"]],
            ["smb.service", "ksmbd.socket"],
        )
        self.assertNotIn("Samba server", repr(parsed))

    def test_smb_process_parser_keeps_only_allowlisted_names(self):
        parsed = _parse_smb_processes(
            "systemd\nkworker/0:0H-events_highpri\nsmbd\nsshd\nksmbd.mountd\n"
        )
        self.assertEqual(parsed["processes"], ["ksmbd.mountd", "smbd"])
        self.assertNotIn("systemd", repr(parsed))

    def test_smb_listener_parser_keeps_protocol_and_port_only(self):
        parsed = _parse_smb_listeners(
            "tcp LISTEN 0 128 0.0.0.0:445 0.0.0.0:*\n"
            "udp UNCONN 0 0 [::]:137 [::]:*\n"
            "tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\n"
        )
        self.assertEqual(parsed["listeners"], [
            {"protocol": "tcp", "port": 445},
            {"protocol": "udp", "port": 137},
        ])
        self.assertNotIn("0.0.0.0", repr(parsed))
        self.assertNotIn("127.0.0.1", repr(parsed))

    def test_smb_parsers_reject_oversized_or_malformed_inventory(self):
        self.assertIsNone(_parse_smb_unit_inventory("\n".join(["bad"] * 513)))
        self.assertIsNone(_parse_smb_processes("bad\x00process"))
        self.assertIsNone(_parse_smb_processes("x" * 65))
        self.assertIsNone(_parse_smb_listeners("not ss output"))

    def test_samba_metadata_permission_error_is_unavailable(self):
        denied = mock.Mock(
            status="error", truncated=False,
            error_code="COMMAND_PERMISSION_DENIED",
        )
        collector = SecurityCollector(runner=mock.Mock())
        collector.runner.run.return_value = denied

        evidence = collector._collect_source(
            "samba-metadata", context(["samba-metadata"])
        )

        self.assertEqual(evidence.status, CollectorStatus.UNAVAILABLE)
        self.assertEqual(evidence.warnings, ["SOURCE_PERMISSION_DENIED"])

    def test_samba_metadata_malformed_state_is_error(self):
        malformed = mock.Mock(status="ok", truncated=False, error_code=None)
        malformed.stdout = b"not a systemd property response\\n"
        collector = SecurityCollector(runner=mock.Mock())
        collector.runner.run.return_value = malformed

        evidence = collector._collect_source(
            "samba-metadata", context(["samba-metadata"])
        )

        self.assertEqual(evidence.status, CollectorStatus.ERROR)
        self.assertEqual(evidence.warnings, ["DATA_PARSE_ERROR"])

    def test_ssh_metadata_combines_service_state_and_config_metadata_only(self):
        from types import SimpleNamespace
        fake = mock.Mock(status="ok", truncated=False, error_code=None)
        fake.stdout = (b"LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                       b"UnitFileState=disabled\n")
        info = SimpleNamespace(st_mode=0o100600, st_uid=0, st_size=256)
        collector = SecurityCollector(runner=mock.Mock())
        inventory = mock.Mock(status="ok", truncated=False, error_code=None)
        inventory.stdout = b"sshd.service disabled\nssh.service static\ndropbear.service disabled\n"
        collector.runner.run.side_effect = [inventory, fake]
        with mock.patch("freedom_check.collectors._safe_stat", return_value=(info, None)):
            evidence = collector._collect_source("ssh-metadata", context(["ssh-metadata"]))
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["service"]["active_state"], "inactive")
        self.assertEqual(evidence.data["config"]["mode"], 0o600)
        self.assertFalse(evidence.data["config_contents_collected"])
        self.assertEqual(evidence.data["ssh_unit_inventory"]["count"], 3)
        self.assertEqual(evidence.data["ssh_unit_inventory_status"], "available")
        self.assertNotIn("Description", repr(evidence.data))
        self.assertEqual([call.args[0] for call in collector.runner.run.call_args_list],
                         ["systemd.ssh_units", "systemd.sshd_state"])

    def test_ssh_unit_inventory_is_allowlisted_and_sanitized(self):
        parsed = _parse_ssh_unit_inventory(
            "sshd.service enabled\nssh.service static\ndropbear.service disabled\n"
            "custom-malware.service enabled\n"
        )
        self.assertEqual(parsed["count"], 3)
        self.assertNotIn("custom-malware", repr(parsed))

    def test_ssh_unit_inventory_rejects_invalid_state(self):
        parsed = _parse_ssh_unit_inventory("sshd.service suspicious\n")
        self.assertEqual(parsed["count"], 0)
        self.assertEqual(parsed["malformed_lines"], 1)

    def test_firewall_service_state_uses_fixed_systemd_metadata(self):
        fake = mock.Mock(status="ok", truncated=False, error_code=None)
        fake.stdout = (b"LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                       b"UnitFileState=disabled\n")
        collector = SecurityCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        evidence = collector._collect_source(
            "firewall-service-state", context(["firewall-service-state"])
        )
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["unit"], "nftables.service")
        self.assertEqual(evidence.data["service"]["active_state"], "inactive")
        collector.runner.run.assert_called_once_with("systemd.nftables_state")

    def test_nft_permission_failure_is_reported_as_unavailable_not_disabled(self):
        fake = mock.Mock(status="error", error_code="COMMAND_PERMISSION_DENIED", truncated=False)
        collector = SecurityCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        evidence = collector._collect_source("firewall-state", context(["firewall-state"]))
        self.assertEqual(evidence.status, CollectorStatus.UNAVAILABLE)
        self.assertEqual(evidence.warnings, ["SOURCE_PERMISSION_DENIED"])

    def test_file_sources_are_fixed_absolute_paths(self):
        for path, parser in FILE_SOURCES.values():
            self.assertTrue(path.startswith("/"))
            self.assertTrue(callable(parser))

    def test_systemd_active_services_are_sanitized(self):
        fake = mock.Mock()
        fake.status, fake.returncode = "ok", 0
        fake.stdout = b"sshd.service loaded active running OpenSSH server\nsmb.service loaded active running Samba\n"
        fake.stderr, fake.error_code, fake.truncated = b"", None, False
        collector = SystemCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        result = collector.collect(context(["systemd-active"]))
        evidence = result.evidence["systemd-active"]
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["count"], 2)
        self.assertEqual(evidence.data["units"][0]["unit"], "sshd.service")
        self.assertNotIn("OpenSSH server", repr(evidence.data))

    def test_systemd_enabled_units_use_unit_file_columns(self):
        fake = mock.Mock()
        fake.status, fake.returncode = "ok", 0
        fake.stdout = b"sshd.service enabled enabled\nsmb.service disabled enabled\n"
        fake.stderr, fake.error_code, fake.truncated = b"", None, False
        collector = SystemCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        result = collector.collect(context(["systemd-enabled"]))
        evidence = result.evidence["systemd-enabled"]
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["units"][0]["state"], "enabled")

    def test_nft_parser_discards_rule_expressions_and_addresses(self):
        raw = '{"nftables":[{"table":{"family":"inet","name":"filter"}},{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","policy":"drop"}},{"rule":{"expr":[{"match":{"right":"203.0.113.8"}}]}}]}'
        parsed = _parse_nft_ruleset(raw)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["chain_count"], 1)
        self.assertNotIn("203.0.113.8", repr(parsed))
        self.assertEqual(parsed["chains"][0]["policy"], "drop")

    def test_empty_nft_ruleset_is_explicitly_distinguished(self):
        parsed = _parse_nft_ruleset('{"nftables": []}')
        self.assertEqual(parsed["ruleset_state"], "empty")
        self.assertEqual(parsed["table_count"], 0)
        self.assertEqual(parsed["chain_count"], 0)

    def test_nonempty_nft_ruleset_is_marked_present(self):
        parsed = _parse_nft_ruleset(
            '{"nftables":[{"table":{"family":"inet","name":"filter"}}]}'
        )
        self.assertEqual(parsed["ruleset_state"], "present")

    def test_invalid_nft_json_is_rejected(self):
        self.assertIsNone(_parse_nft_ruleset("not-json"))

    def test_suid_sgid_parser_accepts_only_expected_paths_and_modes(self):
        parsed = _parse_suid_sgid(
            "4755 0 0 /usr/bin/passwd\n"
            "2755 0 0 /usr/sbin/unix_chkpwd\n"
            "0755 0 0 /usr/bin/ordinary\n"
            "4755 0 0 /tmp/untrusted\n"
        )
        self.assertEqual(parsed["count"], 2)
        self.assertEqual(parsed["malformed_lines"], 2)
        self.assertEqual(parsed["items"][0]["path"], "/usr/bin/passwd")

    def test_kernel_protections_collect_allowlisted_integer_values(self):
        collector = SystemCollector()
        with mock.patch(
            "freedom_check.collectors._read_fixed_file",
            return_value=("2", None),
        ) as reader:
            result = collector.collect(context(["kernel-protections"]))
        evidence = result.evidence["kernel-protections"]
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["values"]["randomize_va_space"], 2)
        self.assertEqual(reader.call_count, 7)

    def test_kernel_protections_partial_sources_remain_partial(self):
        collector = SystemCollector()
        def read(path, max_bytes=16384):
            if path.endswith("randomize_va_space"):
                return "2", None
            return None, "SOURCE_NOT_FOUND"
        with mock.patch("freedom_check.collectors._read_fixed_file", side_effect=read):
            result = collector.collect(context(["kernel-protections"]))
        self.assertEqual(result.evidence["kernel-protections"].status,
                         CollectorStatus.PARTIAL)

    def test_truncated_security_command_is_not_reported_as_complete(self):
        fake = mock.Mock()
        fake.status, fake.returncode = "ok", 0
        fake.stdout, fake.stderr = b"{}", b""
        fake.error_code, fake.truncated = None, True
        collector = SecurityCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        result = collector.collect(context(["firewall-state"]))
        self.assertEqual(result.evidence["firewall-state"].status,
                         CollectorStatus.LIMIT_EXCEEDED)

    def test_ip_links_parser_discards_mac_addresses(self):
        parsed = _parse_ip_json(
            '[{"ifname":"wlan0","flags":["BROADCAST","UP"],"mtu":1500,'
            '"operstate":"UP","address":"aa:bb:cc:dd:ee:ff","link_type":"ether"}]',
            "links",
        )
        self.assertEqual(parsed["count"], 1)
        self.assertEqual(parsed["items"][0]["name"], "wlan0")
        self.assertNotIn("aa:bb:cc:dd:ee:ff", repr(parsed))

    def test_route_parser_discards_gateway_and_preferred_source(self):
        parsed = _parse_ip_json(
            '[{"dst":"default","gateway":"192.0.2.1","dev":"wlan0",'
            '"table":254,"protocol":"dhcp","prefsrc":"192.0.2.10"}]',
            "routes",
        )
        self.assertEqual(parsed["items"][0]["dev"], "wlan0")
        self.assertNotIn("gateway", parsed["items"][0])
        self.assertNotIn("192.0.2.1", repr(parsed))

    def test_ipv6_parser_keeps_scope_not_address(self):
        parsed = _parse_ip_json(
            '[{"ifname":"wlan0","addr_info":[{"family":"inet6",'
            '"local":"2001:db8::10","prefixlen":64,"scope":"global"}]}]',
            "ipv6",
        )
        self.assertEqual(parsed["items"][0]["addresses"][0]["scope"], "global")
        self.assertNotIn("2001:db8::10", repr(parsed))

    def test_ip_json_invalid_shape_rejected(self):
        self.assertIsNone(_parse_ip_json('{"not":"an array"}', "links"))
        self.assertIsNone(_parse_ip_json("not-json", "routes"))

    def test_ip_brief_collector_uses_sanitized_parser(self):
        fake = mock.Mock()
        fake.status, fake.returncode = "ok", 0
        fake.stdout = b"wlan0 UP 192.0.2.10/24\n"
        fake.stderr, fake.error_code, fake.truncated = b"", None, False
        collector = NetworkCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        result = collector.collect(context(["ip-addresses"]))
        evidence = result.evidence["ip-addresses"]
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertNotIn("192.0.2.10", repr(evidence.data))
        self.assertEqual(collector.runner.run.call_args.args[0], "network.ip_addresses")

    def test_ip_json_over_record_limit_is_rejected_not_silently_truncated(self):
        raw = "[" + ",".join("{}" for _ in range(513)) + "]"
        self.assertIsNone(_parse_ip_json(raw, "links"))

    def test_ip_brief_parser_discards_literal_addresses(self):
        parsed = _parse_ip_brief(
            "wlan0 UP 192.0.2.10/24 2001:db8::10/64\n"
            "lo UNKNOWN 127.0.0.1/8 ::1/128\n"
        )
        self.assertEqual(parsed["count"], 2)
        self.assertEqual(parsed["items"][0]["addresses"], [
            {"family": "ipv4", "prefix_length": 24},
            {"family": "ipv6", "prefix_length": 64},
        ])
        self.assertNotIn("192.0.2.10", repr(parsed))
        self.assertNotIn("2001:db8::10", repr(parsed))
        self.assertNotIn("127.0.0.1", repr(parsed))

    def test_udp_listener_parser_keeps_port_and_bind_class_only(self):
        parsed = _parse_ss(
            "udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*",
            "udp",
        )
        self.assertEqual(parsed["count"], 1)
        self.assertEqual(parsed["items"][0]["local"]["port"], 5353)
        self.assertEqual(parsed["items"][0]["local"]["bind"], "wildcard")
        self.assertNotIn("0.0.0.0", repr(parsed))

    def test_udp_parser_accepts_output_without_netid_column(self):
        parsed = _parse_ss("UNCONN 0 0 0.0.0.0:5353 *:*\nUNCONN 0 0 [::]:5353 *:*", "udp")
        self.assertEqual(parsed["count"], 2)
        self.assertEqual(parsed["malformed_lines"], 0)
        self.assertEqual([r["protocol"] for r in parsed["items"]], ["udp", "udp6"])
        self.assertEqual([r["local"]["family"] for r in parsed["items"]], ["ipv4", "ipv6"])
        self.assertNotIn("0.0.0.0", repr(parsed))

    def test_connections_parser_does_not_retain_endpoints(self):
        parsed = _parse_ss(
            "tcp ESTAB 0 0 192.0.2.10:443 198.51.100.20:50000",
            "connections",
        )
        self.assertEqual(parsed["count"], 1)
        self.assertNotIn("192.0.2.10", repr(parsed))
        self.assertNotIn("198.51.100.20", repr(parsed))

    def test_listener_process_parser_keeps_name_not_pid_or_address(self):
        parsed = _parse_ss(
            'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=123,fd=3))',
            "processes",
        )
        self.assertEqual(parsed["items"][0]["process"], "sshd")
        self.assertNotIn("123", repr(parsed))
        self.assertNotIn("0.0.0.0", repr(parsed))

    def test_connections_parser_accepts_established_output_without_state_column(self):
        parsed = _parse_ss(
            "tcp 0 0 192.0.2.10:443 198.51.100.20:50000\n"
            "tcp6 0 0 [2001:db8::10]:443 [2001:db8::20]:50000",
            "connections",
        )
        self.assertEqual(parsed["count"], 2)
        self.assertEqual(parsed["malformed_lines"], 0)
        self.assertEqual([r["family"] for r in parsed["items"]], ["ipv4", "ipv6"])
        self.assertEqual([r["protocol"] for r in parsed["items"]], ["tcp", "tcp6"])
        for secret in ("192.0.2.10", "198.51.100.20", "2001:db8::10", "2001:db8::20", "443", "50000"):
            self.assertNotIn(secret, repr(parsed))

    def test_connections_parser_accepts_state_column_and_rejects_bad_queue_fields(self):
        parsed = _parse_ss(
            "tcp ESTAB 0 0 192.0.2.10:443 198.51.100.20:50000\n"
            "tcp ESTAB x 0 192.0.2.11:443 198.51.100.21:50000",
            "connections",
        )
        self.assertEqual(parsed["count"], 1)
        self.assertEqual(parsed["malformed_lines"], 1)
        self.assertEqual(parsed["items"][0]["family"], "ipv4")

    def test_connections_parser_validates_ipv4_and_ipv6_peers(self):
        parsed = _parse_ss("tcp ESTAB 0 0 192.0.2.10:443 198.51.100.20:50000\ntcp6 ESTAB 0 0 [2001:db8::10]:443 [2001:db8::20]:50000", "connections")
        self.assertEqual(parsed["count"], 2)
        self.assertEqual(parsed["malformed_lines"], 0)
        self.assertEqual([r["family"] for r in parsed["items"]], ["ipv4", "ipv6"])
        self.assertNotIn("192.0.2.10", repr(parsed))
        self.assertNotIn("198.51.100.20", repr(parsed))
        self.assertNotIn("2001:db8::", repr(parsed))

    def test_listener_process_without_process_metadata_is_counted(self):
        parsed = _parse_ss(
            "tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*",
            "processes",
        )
        self.assertEqual(parsed["missing_processes"], 1)

    def test_missing_process_metadata_does_not_degrade_socket_inventory(self):
        fake = mock.Mock()
        fake.status, fake.returncode = "ok", 0
        fake.stdout = b"tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\n"
        fake.stderr, fake.error_code, fake.truncated = b"", None, False
        collector = NetworkCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        evidence = collector._collect_source("listener-processes", context(["listener-processes"]))
        self.assertEqual(evidence.status, CollectorStatus.OK)
        self.assertEqual(evidence.data["count"], 1)
        self.assertEqual(evidence.data["missing_processes"], 1)
        self.assertEqual(evidence.warnings, ["PROCESS_METADATA_UNAVAILABLE"])
        self.assertIsNone(evidence.data["items"][0]["process"])

    def test_local_services_labels_allowlisted_ports(self):
        parsed = _parse_ss(
            "tcp LISTEN 0 128 0.0.0.0:445 0.0.0.0:*",
            "local_services",
        )
        self.assertEqual(parsed["items"][0]["service"], "smb")

    def test_network_collector_dispatches_new_static_commands(self):
        fake = mock.Mock()
        fake.status, fake.returncode = "ok", 0
        fake.stdout, fake.stderr = b"[]", b""
        fake.error_code, fake.truncated = None, False
        collector = NetworkCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        result = collector.collect(context(["ip-links", "routes", "ipv6-config"]))
        self.assertEqual(result.evidence["ip-links"].status, CollectorStatus.OK)
        self.assertEqual(result.evidence["routes"].status, CollectorStatus.OK)
        self.assertEqual(result.evidence["ipv6-config"].status, CollectorStatus.OK)
        self.assertEqual(
            [call.args[0] for call in collector.runner.run.call_args_list],
            ["network.ip_links", "network.routes", "network.ipv6"],
        )

    def test_vpn_interface_collection_is_explicitly_heuristic(self):
        fake = mock.Mock()
        fake.status, fake.returncode = "ok", 0
        fake.stdout = b'[{"ifname":"wg0","flags":["UP"],"operstate":"UNKNOWN"}]'
        fake.stderr, fake.error_code, fake.truncated = b"", None, False
        collector = NetworkCollector(runner=mock.Mock())
        collector.runner.run.return_value = fake
        result = collector.collect(context(["vpn-interfaces"]))
        data = result.evidence["vpn-interfaces"].data
        self.assertTrue(data["heuristic_only"])
        self.assertEqual(data["candidate_count"], 1)
        self.assertEqual(data["candidates"][0]["name"], "wg0")

    def test_proxy_collector_records_names_not_values(self):
        collector = NetworkCollector()
        with mock.patch.dict(os.environ, {
            "HTTPS_PROXY": "https://user:secret@example.invalid",
            "OTHER_SECRET": "do-not-copy",
        }, clear=True), mock.patch(
            "freedom_check.collectors._safe_stat", return_value=(None, "SOURCE_NOT_FOUND")
        ):
            evidence = collector._collect_source("proxy-metadata", context(["proxy-metadata"]))
        self.assertEqual(evidence.data["proxy_variable_names"], ["HTTPS_PROXY"])
        self.assertNotIn("secret", repr(evidence.data))
        self.assertNotIn("example.invalid", repr(evidence.data))


if __name__ == "__main__":
    unittest.main()
