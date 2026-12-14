"""CLI tests; audits are stubbed and database fixtures are temporary."""
import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

from freedom_check import cli
from freedom_check.contracts import (
    AuditResult, AuditStatus, Confidence, Finding, FindingStatus, Severity,
)
from freedom_check.storage import SQLiteStorage


def sample_audit(audit_id="fixture-audit"):
    finding = Finding(
        rule_id="FW-001", rule_version="1.0", title="OS metadata",
        status=FindingStatus.UNKNOWN, severity=Severity.INFO,
        confidence=Confidence.LOW, summary="Insufficient evidence.",
        evidence_ids=[], reason="fixture",
    )
    return AuditResult(
        audit_id=audit_id, profile_id="desktop", depth="balanced",
        started_at="2026-12-09T10:00:00+00:00",
        finished_at="2026-12-09T10:00:01+00:00",
        status=AuditStatus.PARTIAL, findings=[finding], warnings=[],
    )


class CLIBasicTests(unittest.TestCase):
    def capture(self, args):
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = cli.main(args)
        return code, output.getvalue(), errors.getvalue()

    def test_version(self):
        code, output, _ = self.capture(["version"])
        self.assertEqual(code, cli.EXIT_PASS)
        self.assertIn("Freedom Check", output)

    def test_system_is_metadata_only(self):
        code, output, _ = self.capture(["system"])
        self.assertEqual(code, cli.EXIT_PASS)
        self.assertIn("Auto-fix: disabled", output)
        self.assertIn("Network: disabled", output)

    def test_advisory_refresh_is_explicit_and_reports_cache_metadata(self):
        cache = {
            "branch": "p10", "errata_records_scanned": 120,
            "packages": [{"name": "openssl"}],
            "retrieved_at": "2026-12-14T00:00:00+00:00",
        }
        with mock.patch("freedom_check.advisory_cache.refresh_advisory_cache",
                        return_value=cache) as refresh:
            code, output, errors = self.capture(["advisories", "refresh"])
        self.assertEqual(code, cli.EXIT_PASS)
        self.assertEqual(errors, "")
        self.assertIn("ALTRepo advisory cache refreshed", output)
        self.assertIn("Security-fixed packages indexed: 1", output)
        refresh.assert_called_once_with(branch="p10")

    def test_advisory_refresh_failure_is_reported(self):
        from freedom_check.advisory_cache import AdvisoryCacheError
        with mock.patch("freedom_check.advisory_cache.refresh_advisory_cache",
                        side_effect=AdvisoryCacheError("fixture failure")):
            code, output, errors = self.capture(["advisories", "refresh"])
        self.assertEqual(code, cli.EXIT_EXECUTION)
        self.assertEqual(output, "")
        self.assertIn("fixture failure", errors)

    def test_rules_list_contains_37_rules(self):
        code, output, _ = self.capture(["rules", "list"])
        self.assertEqual(code, cli.EXIT_PASS)
        self.assertEqual(len([line for line in output.splitlines() if line.strip()]), 37)

    def test_rules_show_known_rule(self):
        code, output, _ = self.capture(["rules", "show", "FW-005"])
        self.assertEqual(code, cli.EXIT_PASS)
        self.assertIn("Firewall configuration", output)

    def test_rules_show_unknown_rule(self):
        code, _, errors = self.capture(["rules", "show", "NO-999"])
        self.assertEqual(code, cli.EXIT_ARGUMENT)
        self.assertIn("Unknown rule ID", errors)

    def test_history_rejects_bad_limit(self):
        with self.assertRaises(SystemExit) as raised:
            cli.main(["history", "--limit", "0"])
        self.assertEqual(raised.exception.code, cli.EXIT_ARGUMENT)

    def test_default_database_path_is_outside_package_directory(self):
        path = cli._default_db_path()
        self.assertTrue(path.endswith(os.path.join("freedom-check", "freedom-check.sqlite3")))
        self.assertNotIn("site-packages", path)

    def test_history_without_data_directory_is_empty_and_does_not_create_it(self):
        with tempfile.TemporaryDirectory() as temp:
            missing_data = os.path.join(temp, "not-created", "freedom-check")
            with mock.patch.object(cli, "DEFAULT_DATA_DIR", missing_data):
                code, output, errors = self.capture(["history"])
            self.assertEqual(code, cli.EXIT_PASS)
            self.assertEqual(output, "")
            self.assertEqual(errors, "")
            self.assertFalse(os.path.exists(missing_data))

    def test_unknown_command_is_argument_error(self):
        with self.assertRaises(SystemExit) as raised:
            cli.main(["unknown"])
        self.assertEqual(raised.exception.code, cli.EXIT_ARGUMENT)

    def test_invalid_rule_prevents_audit_construction(self):
        code, _, errors = self.capture(["audit", "--rule", "NO-999"])
        self.assertEqual(code, cli.EXIT_ARGUMENT)
        self.assertIn("Unknown rule ID", errors)


class CLIStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.data_dir = os.path.join(self.temp.name, "data")
        os.mkdir(self.data_dir, 0o700)
        self.storage = SQLiteStorage(self.data_dir)
        self.storage.save_audit(sample_audit())

    def tearDown(self):
        self.temp.cleanup()

    def test_history_reads_existing_database(self):
        rows = cli._read_history(self.storage.db_path, 20)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["audit_id"], "fixture-audit")

    def test_report_reads_existing_database(self):
        report = cli._read_report(self.storage.db_path, latest=True)
        self.assertEqual(report["audit"]["audit_id"], "fixture-audit")
        self.assertEqual(report["findings"][0]["rule_id"], "FW-001")

    def test_report_json_cli(self):
        code, output, _ = self._capture_report()
        self.assertEqual(code, cli.EXIT_PASS)
        self.assertIn('"audit_id": "fixture-audit"', output)

    def _capture_report(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = cli.main([
                "report", "--latest", "--format", "json",
                "--db", self.storage.db_path,
            ])
        return code, output.getvalue(), ""

    def test_readonly_report_does_not_change_database_bytes(self):
        with open(self.storage.db_path, "rb") as handle:
            before = handle.read()
        cli._read_report(self.storage.db_path, latest=True)
        with open(self.storage.db_path, "rb") as handle:
            after = handle.read()
        self.assertEqual(before, after)

    def test_missing_report_is_none(self):
        self.assertIsNone(cli._read_report(self.storage.db_path, audit_id="missing"))

    def test_report_without_data_directory_is_none(self):
        missing_db = os.path.join(self.temp.name, "not-created", "data", "db.sqlite3")
        self.assertIsNone(cli._read_report(missing_db, latest=True))
        self.assertFalse(os.path.exists(os.path.dirname(missing_db)))

    def test_readonly_connection_rejects_symlink_parent_component(self):
        alias = os.path.join(self.temp.name, "data-alias")
        os.symlink(self.data_dir, alias)
        linked_db = os.path.join(alias, "freedom-check.sqlite3")
        with self.assertRaises(ValueError):
            cli._readonly_connection(linked_db)

    def test_readonly_db_uri_escapes_query_characters(self):
        special_dir = os.path.join(self.temp.name, "data?mode=rw#fragment")
        os.mkdir(special_dir, 0o700)
        special_storage = SQLiteStorage(special_dir)
        rows = cli._read_history(special_storage.db_path, 20)
        self.assertEqual(rows, [])


class CLIAuditTests(unittest.TestCase):
    def test_audit_without_save_does_not_configure_storage(self):
        fake_result = mock.Mock()
        fake_result.audit.audit_id = "synthetic"
        fake_result.audit.status.value = "partial"
        fake_result.audit.findings = sample_audit().findings
        fake_result.audit.warnings = []
        fake_result.evidence = [object()]
        fake_result.persisted = False

        with mock.patch("freedom_check.orchestrator.AuditOrchestrator") as orchestrator:
            orchestrator.return_value.run.return_value = fake_result
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = cli.main(["audit"])
        orchestrator.assert_called_once_with(storage=None)
        orchestrator.return_value.run.assert_called_once_with(
            profile_id="desktop", depth="balanced", rule_ids=None, save=False
        )
        self.assertEqual(code, cli.EXIT_PARTIAL)
        self.assertIn("Persisted: no", output.getvalue())
        self.assertIn("Finding details:", output.getvalue())
        self.assertIn("FW-001 [unknown]", output.getvalue())
        self.assertIn("Severity: info", output.getvalue())
        self.assertIn("Confidence: low", output.getvalue())
        self.assertIn("Summary: Insufficient evidence.", output.getvalue())
        self.assertIn("Reason: fixture", output.getvalue())

    def test_cli_privileged_helper_flag_builds_explicit_opt_in_collector_set(self):
        fake_result = mock.Mock()
        fake_result.audit.audit_id = "synthetic-helper"
        fake_result.audit.status.value = "partial"
        fake_result.audit.findings = []
        fake_result.audit.warnings = []
        fake_result.evidence = []
        fake_result.persisted = False
        helper = mock.Mock()
        helper.collector_id = "privileged-helper"
        helper.source_ids = ("firewall-state",)

        with mock.patch("freedom_check.helper_production.create_production_helper_collector",
                        return_value=helper) as factory:
            with mock.patch("freedom_check.orchestrator.AuditOrchestrator") as orchestrator:
                orchestrator.return_value.run.return_value = fake_result
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = cli.main(["audit", "--enable-privileged-helper"])

        self.assertEqual(code, cli.EXIT_PARTIAL)
        factory.assert_called_once_with()
        kwargs = orchestrator.call_args.kwargs
        self.assertIsNone(kwargs["storage"])
        self.assertEqual(len(kwargs["collectors"]), 5)
        self.assertIs(kwargs["collectors"][-1], helper)
        orchestrator.return_value.run.assert_called_once_with(
            profile_id="desktop", depth="balanced", rule_ids=None, save=False,
            enable_privileged_helper=True,
        )
        self.assertIn("Polkit authorization may be requested", output.getvalue())

    def test_cli_privileged_helper_factory_is_not_constructed_without_opt_in(self):
        fake_result = mock.Mock()
        fake_result.audit.audit_id = "synthetic"
        fake_result.audit.status.value = "partial"
        fake_result.audit.findings = []
        fake_result.audit.warnings = []
        fake_result.evidence = []
        fake_result.persisted = False

        with mock.patch("freedom_check.orchestrator.AuditOrchestrator") as orchestrator:
            orchestrator.return_value.run.return_value = fake_result
            with mock.patch(
                    "freedom_check.helper_production.create_production_helper_collector") as factory:
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = cli.main(["audit"])

        self.assertEqual(code, cli.EXIT_PARTIAL)
        factory.assert_not_called()
        orchestrator.assert_called_once_with(storage=None)
        self.assertNotIn("Privileged Helper:", output.getvalue())

    def test_normal_cli_audit_does_not_invoke_production_launcher(self):
        fake_result = mock.Mock()
        fake_result.audit.audit_id = "synthetic"
        fake_result.audit.status.value = "partial"
        fake_result.audit.findings = []
        fake_result.audit.warnings = []
        fake_result.evidence = []
        fake_result.persisted = False

        with mock.patch("freedom_check.orchestrator.AuditOrchestrator") as orchestrator:
            orchestrator.return_value.run.return_value = fake_result
            with mock.patch("freedom_check.helper_launcher.subprocess.Popen") as popen:
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = cli.main(["audit"])
        self.assertEqual(code, cli.EXIT_PARTIAL)
        orchestrator.assert_called_once_with(storage=None)
        call_kwargs = orchestrator.return_value.run.call_args.kwargs
        self.assertNotIn("enable_privileged_helper", call_kwargs)
        popen.assert_not_called()

    def test_storage_security_error_is_handled_without_traceback(self):
        from freedom_check.storage import StorageSecurityError

        output = io.StringIO()
        errors = io.StringIO()
        with mock.patch("freedom_check.storage.SQLiteStorage",
                        side_effect=StorageSecurityError("unsafe storage")):
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                code = cli.main(["audit", "--save"])
        self.assertEqual(code, cli.EXIT_STORAGE)
        self.assertIn("unsafe storage", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
