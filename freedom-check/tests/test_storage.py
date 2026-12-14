"""Unit and security-boundary tests for SQLite storage."""
import os
import tempfile
import unittest

from freedom_check.contracts import (
    AuditResult, AuditStatus, Confidence, Evidence, Finding,
    FindingStatus, Severity, CollectorStatus,
)
from freedom_check.storage import (
    SQLiteStorage, StorageIntegrityError, StorageSecurityError,
)


STAMP = "2026-12-09T12:00:00+00:00"


def make_audit(audit_id="audit-1", evidence_ids=None):
    evidence_ids = evidence_ids or ["ev-1"]
    finding = Finding(
        "NW-005", "1.0", "TCP listeners", FindingStatus.PASS,
        Severity.INFO, Confidence.HIGH, "Listener inventory collected.",
        evidence_ids=evidence_ids,
    )
    return AuditResult(
        audit_id, "desktop", "balanced", STAMP, STAMP,
        AuditStatus.PASS, findings=[finding], warnings=["test warning"],
    )


class SQLiteStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.data_dir = os.path.join(self.temp.name, "data")
        os.mkdir(self.data_dir, 0o700)
        os.chmod(self.data_dir, 0o700)
        self.storage = SQLiteStorage(self.data_dir)

    def tearDown(self):
        self.temp.cleanup()

    def test_database_created_with_private_permissions(self):
        self.assertEqual(os.stat(self.storage.db_path).st_mode & 0o777, 0o600)

    def test_missing_data_directory_is_created_private(self):
        missing = os.path.join(self.temp.name, "nested", "freedom-check")
        storage = SQLiteStorage(missing)
        self.assertTrue(os.path.isfile(storage.db_path))
        self.assertEqual(os.stat(missing).st_mode & 0o777, 0o700)

    def test_data_path_symlink_component_rejected(self):
        real_parent = os.path.join(self.temp.name, "real-parent")
        os.mkdir(real_parent, 0o700)
        alias = os.path.join(self.temp.name, "alias")
        os.symlink(real_parent, alias)
        with self.assertRaises(StorageSecurityError):
            SQLiteStorage(os.path.join(alias, "freedom-check"))

    def test_schema_version_is_recorded(self):
        with self.storage._connection() as connection:
            row = connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
        self.assertEqual(row[0], 1)

    def test_save_and_read_audit_round_trip(self):
        evidence = Evidence("ev-1", "ss-listeners", STAMP, CollectorStatus.OK, {"count": 2})
        self.storage.save_audit(make_audit(), [evidence])
        result = self.storage.get_audit("audit-1")
        self.assertEqual(result["audit"]["status"], "pass")
        self.assertEqual(result["findings"][0]["evidence_ids"], ["ev-1"])
        self.assertEqual(result["evidence"][0]["data"], {"count": 2})
        self.assertEqual(result["audit"]["warnings"], ["test warning"])

    def test_history_limit(self):
        self.storage.save_audit(make_audit(), [
            Evidence("ev-1", "source", STAMP, CollectorStatus.OK)
        ])
        self.assertEqual(len(self.storage.history(1)), 1)

    def test_duplicate_audit_is_rejected(self):
        self.storage.save_audit(make_audit(), [
            Evidence("ev-1", "source", STAMP, CollectorStatus.OK)
        ])
        with self.assertRaises(Exception):
            self.storage.save_audit(make_audit(), [
                Evidence("ev-1", "source", STAMP, CollectorStatus.OK)
            ])

    def test_missing_evidence_reference_rejected(self):
        with self.assertRaises(StorageIntegrityError):
            self.storage.save_audit(make_audit(evidence_ids=["missing"]), [])

    def test_invalid_history_limit_rejected(self):
        with self.assertRaises(ValueError):
            self.storage.history(0)

    def test_unknown_audit_returns_none(self):
        self.assertIsNone(self.storage.get_audit("missing"))

    def test_failed_write_rolls_back_entire_audit(self):
        duplicate = Finding(
            "NW-005", "1.0", "Duplicate rule", FindingStatus.UNKNOWN,
            Severity.INFO, Confidence.LOW, "Duplicate result.",
        )
        audit = make_audit()
        audit.findings.append(duplicate)
        with self.assertRaises(Exception):
            self.storage.save_audit(audit, [
                Evidence("ev-1", "source", STAMP, CollectorStatus.OK)
            ])
        self.assertEqual(self.storage.history(), [])

    def test_newer_schema_version_is_rejected(self):
        with self.storage._connection() as connection:
            connection.execute("UPDATE schema_migrations SET version = 999")
            connection.commit()
        with self.assertRaises(StorageIntegrityError):
            SQLiteStorage(self.data_dir)

    def test_database_symlink_rejected(self):
        os.unlink(self.storage.db_path)
        target = os.path.join(self.temp.name, "target")
        with open(target, "w") as stream:
            stream.write("not a database")
        os.symlink(target, self.storage.db_path)
        with self.assertRaises(StorageSecurityError):
            SQLiteStorage(self.data_dir)

    def test_directory_with_group_permissions_rejected(self):
        os.chmod(self.data_dir, 0o750)
        with self.assertRaises(StorageSecurityError):
            SQLiteStorage(self.data_dir)

    def test_database_with_group_permissions_rejected(self):
        os.chmod(self.storage.db_path, 0o640)
        with self.assertRaises(StorageSecurityError):
            SQLiteStorage(self.data_dir)

    def test_foreign_keys_are_enabled(self):
        with self.storage._connection() as connection:
            self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
