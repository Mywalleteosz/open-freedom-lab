"""Command-line interface for Freedom Check (Python 3.9+)."""
import argparse
import json
import os
import platform
import sqlite3
import stat
import sys
from urllib.parse import quote

from . import __version__
from .rule_engine import DEFAULT_REGISTRY
from .storage import DEFAULT_DATA_DIR, StorageError


EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_ARGUMENT = 2
EXIT_EXECUTION = 3
EXIT_PARTIAL = 4
EXIT_STORAGE = 5


def _default_db_path():
    return os.path.join(DEFAULT_DATA_DIR, "freedom-check.sqlite3")


def _history_limit(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("limit must be an integer")
    if not 1 <= number <= 100:
        raise argparse.ArgumentTypeError("limit must be between 1 and 100")
    return number


def _parser():
    parser = argparse.ArgumentParser(
        prog="freedom-check",
        description="Local-first, read-only Linux security, network and privacy audit.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("version", help="show application version")
    sub.add_parser("system", help="show basic platform metadata without scanning")

    rules = sub.add_parser("rules", help="inspect the rule catalog")
    rules_sub = rules.add_subparsers(dest="rules_command", required=True)
    rules_sub.add_parser("list", help="list registered rules")
    show = rules_sub.add_parser("show", help="show one registered rule")
    show.add_argument("rule_id")

    audit = sub.add_parser("audit", help="run an explicit local audit")
    audit.add_argument("--profile", choices=("desktop",), default="desktop")
    audit.add_argument("--depth", choices=("balanced",), default="balanced")
    audit.add_argument("--rule", action="append", dest="rule_ids",
                       help="limit evaluation to a rule ID; may be repeated")
    audit.add_argument("--save", action="store_true",
                       help="explicitly persist the completed audit in local SQLite")
    audit.add_argument(
        "--enable-privileged-helper", action="store_true",
        help=("explicitly enable the separately installed privileged Helper; "
              "may request Polkit authentication"),
    )

    advisories = sub.add_parser(
        "advisories", help="manage the optional local security-advisory cache"
    )
    advisories_sub = advisories.add_subparsers(
        dest="advisories_command", required=True
    )
    refresh = advisories_sub.add_parser(
        "refresh", help="download the public ALTRepo p10 security update index"
    )
    refresh.add_argument("--branch", choices=("p10",), default="p10")

    history = sub.add_parser("history", help="show previously saved audits")
    history.add_argument("--limit", type=_history_limit, default=20)

    report = sub.add_parser("report", help="show a previously saved report")
    target = report.add_mutually_exclusive_group(required=True)
    target.add_argument("--latest", action="store_true")
    target.add_argument("--audit-id")
    report.add_argument("--format", choices=("text", "json"), default="text")
    report.add_argument("--db", default=_default_db_path(),
                        help=argparse.SUPPRESS)

    return parser


def _print_rules():
    for rule in DEFAULT_REGISTRY.list():
        print("{}  [{}]  {}  ({})".format(
            rule.rule_id, rule.category, rule.title, rule.default_severity.value
        ))


def _show_rule(rule_id):
    try:
        rule = DEFAULT_REGISTRY.get(rule_id).rule
    except KeyError:
        print("Unknown rule ID: {}".format(rule_id), file=sys.stderr)
        return EXIT_ARGUMENT
    print("ID: {}".format(rule.rule_id))
    print("Version: {}".format(rule.version))
    print("Category: {}".format(rule.category))
    print("Title: {}".format(rule.title))
    print("Severity: {}".format(rule.default_severity.value))
    print("Description: {}".format(rule.description))
    print("Required sources: {}".format(", ".join(rule.required_sources)))
    print("Supported platforms: {}".format(", ".join(rule.supported_platforms)))
    return EXIT_PASS


def _reject_symlink_components(path):
    current = os.path.sep
    for part in os.path.abspath(path).split(os.path.sep):
        if not part:
            continue
        current = os.path.join(current, part)
        info = os.lstat(current)
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("database path contains a symlink component")


def _readonly_connection(db_path):
    if not isinstance(db_path, str) or not os.path.isabs(db_path):
        raise ValueError("database path must be absolute")
    absolute_path = os.path.abspath(db_path)
    try:
        _reject_symlink_components(absolute_path)
    except FileNotFoundError:
        raise FileNotFoundError(absolute_path)
    parent = os.path.dirname(absolute_path)
    parent_info = os.lstat(parent)
    if not stat.S_ISDIR(parent_info.st_mode):
        raise ValueError("database directory is not a real directory")
    if parent_info.st_uid != os.getuid() or parent_info.st_mode & 0o077:
        raise ValueError("database directory ownership or permissions are unsafe")
    info = os.lstat(absolute_path)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("database must be a regular file")
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("database ownership or permissions are unsafe")
    uri = "file:{}?mode=ro".format(quote(absolute_path, safe="/"))
    connection = sqlite3.connect(uri, uri=True, timeout=3.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")
    return connection


def _read_history(db_path, limit):
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")
    try:
        connection = _readonly_connection(db_path)
    except FileNotFoundError:
        return []
    try:
        rows = connection.execute(
            "SELECT audit_id, profile_id, depth, started_at, finished_at, status "
            "FROM audits ORDER BY started_at DESC, audit_id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def _read_report(db_path, audit_id=None, latest=False):
    try:
        connection = _readonly_connection(db_path)
    except FileNotFoundError:
        return None
    try:
        if latest:
            row = connection.execute(
                "SELECT audit_id FROM audits ORDER BY started_at DESC, audit_id DESC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            audit_id = row["audit_id"]
        audit = connection.execute(
            "SELECT audit_id, profile_id, depth, started_at, finished_at, status, warnings_json "
            "FROM audits WHERE audit_id = ?", (audit_id,)
        ).fetchone()
        if audit is None:
            return None
        findings = connection.execute(
            "SELECT rule_id, rule_version, title, status, severity, confidence, summary, reason "
            "FROM findings WHERE audit_id = ? ORDER BY rule_id", (audit_id,)
        ).fetchall()
        evidence = connection.execute(
            "SELECT evidence_id, source_id, collected_at, status, data_json, warnings_json "
            "FROM evidence WHERE audit_id = ? ORDER BY evidence_id", (audit_id,)
        ).fetchall()
        return {
            "audit": {
                "audit_id": audit["audit_id"], "profile_id": audit["profile_id"],
                "depth": audit["depth"], "started_at": audit["started_at"],
                "finished_at": audit["finished_at"], "status": audit["status"],
                "warnings": json.loads(audit["warnings_json"]),
            },
            "findings": [
                {"rule_id": item["rule_id"], "rule_version": item["rule_version"],
                 "title": item["title"], "status": item["status"],
                 "severity": item["severity"], "confidence": item["confidence"],
                 "summary": item["summary"], "reason": item["reason"]}
                for item in findings
            ],
            "evidence": [
                {"evidence_id": item["evidence_id"], "source_id": item["source_id"],
                 "collected_at": item["collected_at"], "status": item["status"],
                 "data": json.loads(item["data_json"]),
                 "warnings": json.loads(item["warnings_json"])}
                for item in evidence
            ],
        }
    finally:
        connection.close()


def _print_finding_details(findings):
    """Print rule outcomes and their explanations without requiring persistence."""
    if not findings:
        return
    print("Finding details:")
    for finding in findings:
        print("  {} [{}]".format(finding.rule_id, finding.status.value))
        print("    Severity: {}".format(finding.severity.value))
        print("    Confidence: {}".format(finding.confidence.value))
        print("    Summary: {}".format(finding.summary))
        if finding.reason:
            print("    Reason: {}".format(finding.reason))


def _audit(args):
    from .orchestrator import AuditOrchestrator
    from .storage import SQLiteStorage

    if args.rule_ids:
        unknown = [rule_id for rule_id in args.rule_ids
                   if rule_id not in DEFAULT_REGISTRY.ids()]
        if unknown:
            print("Unknown rule ID: {}".format(", ".join(unknown)), file=sys.stderr)
            return EXIT_ARGUMENT
    storage = SQLiteStorage() if args.save else None
    if args.enable_privileged_helper:
        # Keep the default collector set explicit in this opt-in branch.
        # The production factory does not spawn until the Helper collector runs.
        from .collectors import (
            NetworkCollector, PrivacyCollector, SecurityCollector, SystemCollector,
        )
        from .helper_production import create_production_helper_collector

        collectors = (
            SystemCollector(), SecurityCollector(),
            NetworkCollector(), PrivacyCollector(),
            create_production_helper_collector(),
        )
        orchestrator = AuditOrchestrator(collectors=collectors, storage=storage)
        result = orchestrator.run(
            profile_id=args.profile, depth=args.depth,
            rule_ids=args.rule_ids, save=args.save,
            enable_privileged_helper=True,
        )
    else:
        result = AuditOrchestrator(storage=storage).run(
            profile_id=args.profile, depth=args.depth,
            rule_ids=args.rule_ids, save=args.save,
        )
    audit = result.audit
    print("Audit ID: {}".format(audit.audit_id))
    print("Status: {}".format(audit.status.value))
    print("Findings: {}".format(len(audit.findings)))
    _print_finding_details(audit.findings)
    print("Evidence sources: {}".format(len(result.evidence)))
    print("Persisted: {}".format("yes" if result.persisted else "no"))
    if args.enable_privileged_helper:
        print("Privileged Helper: explicitly enabled; Polkit authorization may be requested.")
    for warning in audit.warnings:
        print("Warning: {}".format(warning))
    if audit.status.value == "fail":
        return EXIT_FAIL
    if audit.status.value == "partial":
        return EXIT_PARTIAL
    if audit.status.value == "error":
        return EXIT_EXECUTION
    return EXIT_PASS


def main(argv=None):
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "version":
            print("Freedom Check {}".format(__version__))
            return EXIT_PASS
        if args.command == "system":
            print("Platform: {}".format(platform.system()))
            print("Release: {}".format(platform.release()))
            print("Machine: {}".format(platform.machine()))
            print("Python: {}".format(platform.python_version()))
            print("Profile available: desktop")
            print("Depth available: balanced")
            print("Network: disabled during audit; advisory refresh uses explicit HTTPS")
            print("Auto-fix: disabled")
            return EXIT_PASS
        if args.command == "rules":
            if args.rules_command == "list":
                _print_rules()
                return EXIT_PASS
            return _show_rule(args.rule_id)
        if args.command == "audit":
            return _audit(args)
        if args.command == "advisories":
            from .advisory_cache import AdvisoryCacheError, advisory_cache_path, refresh_advisory_cache
            try:
                cache = refresh_advisory_cache(branch=args.branch)
            except AdvisoryCacheError as exc:
                print("Advisory refresh failed: {}".format(str(exc)), file=sys.stderr)
                return EXIT_EXECUTION
            print("ALTRepo advisory cache refreshed.")
            print("Branch: {}".format(cache["branch"]))
            print("Errata records scanned: {}".format(cache["errata_records_scanned"]))
            print("Security-fixed packages indexed: {}".format(len(cache["packages"])))
            print("Retrieved: {}".format(cache["retrieved_at"]))
            print("Cache path: {}".format(advisory_cache_path(args.branch)))
            return EXIT_PASS
        if args.command == "history":
            for item in _read_history(_default_db_path(), args.limit):
                print("{audit_id}  {status}  {started_at}  {profile_id}/{depth}".format(**item))
            return EXIT_PASS
        if args.command == "report":
            report = _read_report(args.db, audit_id=args.audit_id, latest=args.latest)
            if report is None:
                print("No matching saved audit was found.", file=sys.stderr)
                return EXIT_STORAGE
            if args.format == "json":
                print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
            else:
                audit = report["audit"]
                print("Audit: {}".format(audit["audit_id"]))
                print("Status: {}".format(audit["status"]))
                print("Profile: {}/{}".format(audit["profile_id"], audit["depth"]))
                print("Started: {}".format(audit["started_at"]))
                print("Finished: {}".format(audit["finished_at"]))
                print("Findings:")
                for finding in report["findings"]:
                    print("  {}  {}  {}".format(
                        finding["rule_id"], finding["status"], finding["title"]
                    ))
                print("Evidence sources: {}".format(len(report["evidence"])))
                for warning in audit["warnings"]:
                    print("Warning: {}".format(warning))
            return EXIT_PASS
    except (OSError, sqlite3.Error, StorageError, ValueError, RuntimeError) as exc:
        # Never dump raw DB content or traceback to normal CLI output.
        print("Freedom Check error: {}".format(str(exc)), file=sys.stderr)
        if isinstance(exc, StorageError) or args.command in ("history", "report"):
            return EXIT_STORAGE
        return EXIT_EXECUTION
    return EXIT_ARGUMENT


if __name__ == "__main__":
    sys.exit(main())
