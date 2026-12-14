"""Private, local SQLite storage for sanitized Freedom Check audit results."""
import json
import os
import sqlite3
import stat
from contextlib import contextmanager
from datetime import datetime, timezone
from enum import Enum

from .contracts import AuditResult, Evidence


SCHEMA_VERSION = 1

def _user_data_dir():
    """Return the per-user data directory, independent of package location."""
    xdg_data_home = os.environ.get("XDG_DATA_HOME")
    if xdg_data_home and os.path.isabs(xdg_data_home):
        base = xdg_data_home
    else:
        base = os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "freedom-check")


DEFAULT_DATA_DIR = _user_data_dir()
MAX_JSON_BYTES = 1024 * 1024


class StorageError(Exception):
    """Base class for storage errors."""


class StorageSecurityError(StorageError):
    """Raised when a storage path or its permissions are unsafe."""


class StorageIntegrityError(StorageError):
    """Raised when stored or supplied records violate integrity rules."""


def _json_default(value):
    if isinstance(value, Enum):
        return value.value
    raise TypeError("unsupported value for JSON serialization")


def _json_bytes(value):
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), default=_json_default).encode("utf-8")
    if len(encoded) > MAX_JSON_BYTES:
        raise StorageIntegrityError("serialized record exceeds the storage limit")
    return encoded.decode("utf-8")


class SQLiteStorage:
    """SQLite repository rooted in a private application data directory."""

    def __init__(self, data_dir=DEFAULT_DATA_DIR):
        if not isinstance(data_dir, str) or not os.path.isabs(data_dir):
            raise ValueError("data_dir must be an absolute path")
        self.data_dir = os.path.abspath(data_dir)
        self.db_path = os.path.join(self.data_dir, "freedom-check.sqlite3")
        self._prepare_paths()
        self._initialize()

    def _prepare_paths(self):
        # Create missing path components without following symlinks. Existing
        # shared parent directories (for example ~/.local/share) may be 755;
        # only the application-owned leaf directory must be private (0700).
        current = os.path.sep
        for part in self.data_dir.split(os.path.sep):
            if not part:
                continue
            current = os.path.join(current, part)
            try:
                info = os.lstat(current)
            except FileNotFoundError:
                try:
                    os.mkdir(current, 0o700)
                except FileExistsError:
                    pass
                info = os.lstat(current)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise StorageSecurityError("data path components must be real directories")

        directory_info = os.lstat(self.data_dir)
        if directory_info.st_uid != os.getuid():
            raise StorageSecurityError("data directory must be owned by the current user")
        if directory_info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise StorageSecurityError("data directory permissions must be 700 or stricter")

        try:
            db_info = os.lstat(self.db_path)
        except FileNotFoundError:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(self.db_path, flags, 0o600)
            except FileExistsError:
                db_info = os.lstat(self.db_path)
            else:
                os.close(fd)
                db_info = os.lstat(self.db_path)
        if stat.S_ISLNK(db_info.st_mode) or not stat.S_ISREG(db_info.st_mode):
            raise StorageSecurityError("database path must be a regular non-symlink file")
        if db_info.st_uid != os.getuid():
            raise StorageSecurityError("database must be owned by the current user")
        if db_info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise StorageSecurityError("database permissions must be 600 or stricter")
        os.chmod(self.db_path, 0o600)

    @contextmanager
    def _connection(self):
        connection = sqlite3.connect(self.db_path, timeout=3.0)
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA busy_timeout = 3000")
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("PRAGMA journal_mode = DELETE")
            yield connection
        except sqlite3.DatabaseError as exc:
            raise StorageError("database operation failed") from exc
        finally:
            connection.close()

    def _initialize(self):
        with self._connection() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations "
                "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            connection.commit()
            row = connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
            current = row[0] or 0
            if current > SCHEMA_VERSION:
                raise StorageIntegrityError("database schema is newer than this application")
            if current < 1:
                with connection:
                    statements = (
                        "CREATE TABLE audits (audit_id TEXT PRIMARY KEY, profile_id TEXT NOT NULL, depth TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pass','fail','partial','error')), warnings_json TEXT NOT NULL DEFAULT '[]')",
                        "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, audit_id TEXT NOT NULL REFERENCES audits(audit_id) ON DELETE CASCADE, source_id TEXT NOT NULL, collected_at TEXT NOT NULL, status TEXT NOT NULL, data_json TEXT NOT NULL, warnings_json TEXT NOT NULL DEFAULT '[]')",
                        "CREATE TABLE findings (finding_id INTEGER PRIMARY KEY AUTOINCREMENT, audit_id TEXT NOT NULL REFERENCES audits(audit_id) ON DELETE CASCADE, rule_id TEXT NOT NULL, rule_version TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pass','fail','unknown','not_applicable')), severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low','info')), confidence TEXT NOT NULL CHECK(confidence IN ('high','medium','low')), summary TEXT NOT NULL, reason TEXT, UNIQUE(audit_id, rule_id))",
                        "CREATE TABLE finding_evidence (finding_id INTEGER NOT NULL REFERENCES findings(finding_id) ON DELETE CASCADE, evidence_id TEXT NOT NULL REFERENCES evidence(evidence_id) ON DELETE CASCADE, PRIMARY KEY(finding_id, evidence_id))",
                        "CREATE TABLE audit_warnings (warning_id INTEGER PRIMARY KEY AUTOINCREMENT, audit_id TEXT NOT NULL REFERENCES audits(audit_id) ON DELETE CASCADE, warning TEXT NOT NULL)",
                        "CREATE INDEX idx_audits_started_at ON audits(started_at DESC)",
                        "CREATE INDEX idx_findings_audit_status ON findings(audit_id, status)",
                        "CREATE INDEX idx_evidence_audit_source ON evidence(audit_id, source_id)",
                    )
                    for statement in statements:
                        connection.execute(statement)
                    connection.execute(
                        "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                        (1, datetime.now(timezone.utc).isoformat()),
                    )

    def save_audit(self, audit, evidence=()):
        """Atomically save one completed audit and its sanitized evidence."""
        if not isinstance(audit, AuditResult):
            raise TypeError("audit must be an AuditResult")
        evidence_items = list(evidence)
        if not all(isinstance(item, Evidence) for item in evidence_items):
            raise TypeError("evidence must contain Evidence instances")
        evidence_by_id = {}
        for item in evidence_items:
            if item.evidence_id in evidence_by_id:
                raise StorageIntegrityError("duplicate evidence identifier")
            evidence_by_id[item.evidence_id] = item
        for finding in audit.findings:
            for evidence_id in finding.evidence_ids:
                if evidence_id not in evidence_by_id:
                    raise StorageIntegrityError("finding references evidence outside this audit")

        with self._connection() as connection:
            with connection:
                connection.execute(
                    "INSERT INTO audits(audit_id, profile_id, depth, started_at, finished_at, status, warnings_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (audit.audit_id, audit.profile_id, audit.depth, audit.started_at,
                     audit.finished_at, getattr(audit.status, "value", audit.status),
                     _json_bytes(audit.warnings)),
                )
                for item in evidence_items:
                    connection.execute(
                        "INSERT INTO evidence(evidence_id, audit_id, source_id, collected_at, status, data_json, warnings_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (item.evidence_id, audit.audit_id, item.source_id, item.collected_at,
                         getattr(item.status, "value", item.status), _json_bytes(item.data),
                         _json_bytes(item.warnings)),
                    )
                for finding in audit.findings:
                    cursor = connection.execute(
                        "INSERT INTO findings(audit_id, rule_id, rule_version, title, status, severity, confidence, summary, reason) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (audit.audit_id, finding.rule_id, finding.rule_version, finding.title,
                         getattr(finding.status, "value", finding.status),
                         getattr(finding.severity, "value", finding.severity),
                         getattr(finding.confidence, "value", finding.confidence),
                         finding.summary, finding.reason),
                    )
                    for evidence_id in finding.evidence_ids:
                        connection.execute(
                            "INSERT INTO finding_evidence(finding_id, evidence_id) VALUES (?, ?)",
                            (cursor.lastrowid, evidence_id),
                        )
                for warning in audit.warnings:
                    connection.execute(
                        "INSERT INTO audit_warnings(audit_id, warning) VALUES (?, ?)",
                        (audit.audit_id, warning),
                    )
        return audit.audit_id

    def history(self, limit=20):
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer between 1 and 100")
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT audit_id, profile_id, depth, started_at, finished_at, status "
                "FROM audits ORDER BY started_at DESC, audit_id DESC LIMIT ?", (limit,)
            ).fetchall()
        keys = ("audit_id", "profile_id", "depth", "started_at", "finished_at", "status")
        return [dict(zip(keys, row)) for row in rows]

    def get_audit(self, audit_id):
        if not isinstance(audit_id, str) or not audit_id.strip():
            raise ValueError("audit_id must be non-empty")
        with self._connection() as connection:
            audit = connection.execute(
                "SELECT audit_id, profile_id, depth, started_at, finished_at, status, warnings_json "
                "FROM audits WHERE audit_id = ?", (audit_id,)
            ).fetchone()
            if audit is None:
                return None
            findings = connection.execute(
                "SELECT finding_id, rule_id, rule_version, title, status, severity, confidence, summary, reason "
                "FROM findings WHERE audit_id = ? ORDER BY rule_id", (audit_id,)
            ).fetchall()
            evidence = connection.execute(
                "SELECT evidence_id, source_id, collected_at, status, data_json, warnings_json "
                "FROM evidence WHERE audit_id = ? ORDER BY evidence_id", (audit_id,)
            ).fetchall()
            links = connection.execute(
                "SELECT fe.finding_id, fe.evidence_id FROM finding_evidence fe "
                "JOIN findings f ON f.finding_id = fe.finding_id WHERE f.audit_id = ?", (audit_id,)
            ).fetchall()
        link_map = {}
        for finding_id, evidence_id in links:
            link_map.setdefault(finding_id, []).append(evidence_id)
        return {
            "audit": dict(zip(
                ("audit_id", "profile_id", "depth", "started_at", "finished_at", "status"),
                audit[:6],
            ), warnings=json.loads(audit[6])),
            "findings": [
                dict(zip(
                    ("finding_id", "rule_id", "rule_version", "title", "status", "severity",
                     "confidence", "summary", "reason"), row
                ), evidence_ids=link_map.get(row[0], []))
                for row in findings
            ],
            "evidence": [
                dict(zip(("evidence_id", "source_id", "collected_at", "status"), row[:4]),
                     data=json.loads(row[4]), warnings=json.loads(row[5]))
                for row in evidence
            ],
        }
