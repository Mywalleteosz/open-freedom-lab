# SQLite Storage

## Scope

freedom_check.storage.SQLiteStorage provides local persistence for completed audit results. It uses Python's standard-library sqlite3 and stores data in the per-user application data directory, independent of the installed package location.

The storage layer does not collect evidence, execute commands, evaluate rules, access the network, or repair the host.

## Layout and permissions

- Data directory must already exist, be owned by the current user, and have permissions 0700 or stricter.
- Default database file: `$XDG_DATA_HOME/freedom-check/freedom-check.sqlite3` when `XDG_DATA_HOME` is an absolute path; otherwise `~/.local/share/freedom-check/freedom-check.sqlite3`.
- The application directory is created with permissions 0700; the database file is created with permissions 0600.
- `SQLiteStorage(data_dir=...)` can still receive an explicit absolute directory for tests or controlled deployments.
- Symlink database and directory paths are rejected.
- The database is not encrypted. Data minimization and local filesystem permissions are the MVP protection.
- The application does not change permissions on an existing unsafe directory or database; it fails closed.

## Schema version 1

- schema_migrations: applied schema versions.
- audits: one row per completed audit.
- findings: one row per rule result; unique (audit_id, rule_id).
- evidence: sanitized source observations associated with an audit.
- finding_evidence: explicit finding-to-evidence references.
- audit_warnings: audit-level warnings.

Foreign keys and CHECK constraints are enabled. Indexes support history and audit lookups.

## API

- SQLiteStorage(data_dir=...) initializes or validates the local database.
- save_audit(audit, evidence=()) saves a completed AuditResult and its evidence in one transaction.
- history(limit=20) returns compact metadata, newest first.
- get_audit(audit_id) returns an audit with findings and evidence, or None.

Only contract model instances are accepted. Finding evidence references must resolve to evidence supplied for the same audit. Duplicate audit IDs, duplicate rule results, and broken references fail without a partial write.

## Durability and recovery

Connections use a 3-second busy timeout, foreign_keys=ON, journal_mode=DELETE, and synchronous=FULL. Writes use SQLite transactions; an interrupted transaction is rolled back by SQLite journal recovery on the next open. No custom recovery or automatic deletion is performed.

Schema changes must be introduced as numbered migrations. A database with a newer schema version is rejected rather than silently downgraded.

## Security boundaries and residual risks

- JSON payloads are bounded to 1 MiB per serialized field.
- Storage does not persist Secure Runner stdout/stderr directly; collectors must sanitize and minimize evidence before constructing Evidence.
- SQLite is not encrypted at rest.
- Path checks reject symlink components and unsafe permissions. Read-only `history` and `report` do not create a missing data directory or database; an empty history is returned when no database exists. The database is opened by pathname because Python's SQLite API does not accept an already-verified file descriptor; the private 0700 directory reduces unprivileged replacement risk but does not protect against a hostile process running as the same UID or root.
- No automatic cleanup, backup, cloud sync, or export is performed.
