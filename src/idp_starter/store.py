"""SQLite storage layer for apps, immutable releases, previews, and audit logs."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

PreviewStatus = Literal["active", "promoted", "torn_down", "expired"]

GENESIS_HASH = "0" * 64


class AppRecord(BaseModel):
    """Registered application metadata and active production release pointer."""

    name: str
    display_name: str
    owner: str
    active_release_version: int | None
    created_at: str
    updated_at: str


class ReleaseRecord(BaseModel):
    """Immutable versioned deployment snapshot."""

    id: int
    app_name: str
    version: int
    environment: str
    manifest_json: str
    manifest_sha256: str
    git_sha: str
    deployed_by: str
    source_preview_id: str | None
    rollback_from_version: int | None
    created_at: str


class PreviewRecord(BaseModel):
    """Ephemeral pull request preview environment state."""

    preview_id: str
    app_name: str
    pr_number: int
    branch: str
    git_sha: str
    url: str
    manifest_json: str
    status: PreviewStatus
    created_by: str
    created_at: str
    updated_at: str
    promoted_release_version: int | None
    torn_down_at: str | None
    expires_at: str


class AuditEntry(BaseModel):
    """Append-only tamper-evident deployment audit event."""

    id: int
    event_id: str
    timestamp: str
    action: str
    app_name: str
    actor: str
    environment: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_audit_hash(
    *,
    event_id: str,
    timestamp: str,
    action: str,
    app_name: str,
    actor: str,
    environment: str,
    details_json: str,
    prev_hash: str,
) -> str:
    payload = "|".join(
        [event_id, timestamp, action, app_name, actor, environment, details_json, prev_hash]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS apps (
    name TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    owner TEXT NOT NULL,
    active_release_version INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS releases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_name TEXT NOT NULL REFERENCES apps(name),
    version INTEGER NOT NULL,
    environment TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    git_sha TEXT NOT NULL,
    deployed_by TEXT NOT NULL,
    source_preview_id TEXT,
    rollback_from_version INTEGER,
    created_at TEXT NOT NULL,
    UNIQUE(app_name, environment, version)
);

CREATE TRIGGER IF NOT EXISTS prevent_releases_update
BEFORE UPDATE ON releases
BEGIN
    SELECT RAISE(ABORT, 'releases table is immutable');
END;

CREATE TRIGGER IF NOT EXISTS prevent_releases_delete
BEFORE DELETE ON releases
BEGIN
    SELECT RAISE(ABORT, 'releases table is immutable');
END;

CREATE TABLE IF NOT EXISTS previews (
    preview_id TEXT PRIMARY KEY,
    app_name TEXT NOT NULL REFERENCES apps(name),
    pr_number INTEGER NOT NULL,
    branch TEXT NOT NULL,
    git_sha TEXT NOT NULL,
    url TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    promoted_release_version INTEGER,
    torn_down_at TEXT,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_previews_app_status
ON previews(app_name, status);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    action TEXT NOT NULL,
    app_name TEXT NOT NULL,
    actor TEXT NOT NULL,
    environment TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_app
ON audit_log(app_name, id);

CREATE TRIGGER IF NOT EXISTS prevent_audit_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log table is append-only');
END;

CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log table is append-only');
END;
"""


class ControlPlaneStore:
    """Transactional SQLite store backing the Control Plane."""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @property
    def db_path(self) -> Path:
        """Return path to the underlying SQLite database file."""
        return self._db_path

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self._db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._transaction() as conn:
            conn.executescript(SCHEMA_SQL)

    def _upsert_app(
        self,
        conn: sqlite3.Connection,
        *,
        name: str,
        display_name: str,
        owner: str,
        now: str,
        active_release_version: int | None = None,
    ) -> None:
        existing = conn.execute(
            "SELECT active_release_version FROM apps WHERE name = ?", (name,)
        ).fetchone()
        if existing is None:
            conn.execute(
                """
                INSERT INTO apps (
                    name, display_name, owner, active_release_version, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (name, display_name, owner, active_release_version, now, now),
            )
        else:
            next_active = (
                active_release_version
                if active_release_version is not None
                else existing["active_release_version"]
            )
            conn.execute(
                """
                UPDATE apps
                SET display_name = ?, owner = ?, active_release_version = ?, updated_at = ?
                WHERE name = ?
                """,
                (display_name, owner, next_active, now, name),
            )

    def _append_audit(
        self,
        conn: sqlite3.Connection,
        *,
        action: str,
        app_name: str,
        actor: str,
        environment: str,
        details: dict[str, Any],
        timestamp: str | None = None,
    ) -> AuditEntry:
        last_row = conn.execute(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(last_row["entry_hash"]) if last_row is not None else GENESIS_HASH
        ts = timestamp or _utc_now_iso()
        event_id = f"evt-{uuid.uuid4().hex[:12]}"
        details_json = json.dumps(details, sort_keys=True)
        entry_hash = _compute_audit_hash(
            event_id=event_id,
            timestamp=ts,
            action=action,
            app_name=app_name,
            actor=actor,
            environment=environment,
            details_json=details_json,
            prev_hash=prev_hash,
        )
        cursor = conn.execute(
            """
            INSERT INTO audit_log (
                event_id, timestamp, action, app_name, actor, environment,
                details_json, prev_hash, entry_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                ts,
                action,
                app_name,
                actor,
                environment,
                details_json,
                prev_hash,
                entry_hash,
            ),
        )
        row_id = int(cursor.lastrowid or 0)
        return AuditEntry(
            id=row_id,
            event_id=event_id,
            timestamp=ts,
            action=action,
            app_name=app_name,
            actor=actor,
            environment=environment,
            details=details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def record_audit_event(
        self,
        *,
        action: str,
        app_name: str,
        actor: str,
        environment: str,
        details: dict[str, Any],
    ) -> AuditEntry:
        """Append a standalone audit event (for example, rejected policy checks)."""
        with self._transaction() as conn:
            return self._append_audit(
                conn,
                action=action,
                app_name=app_name,
                actor=actor,
                environment=environment,
                details=details,
            )

    def create_release(
        self,
        *,
        app_name: str,
        display_name: str,
        owner: str,
        environment: str,
        manifest_json: str,
        manifest_sha256: str,
        git_sha: str,
        deployed_by: str,
        source_preview_id: str | None = None,
        rollback_from_version: int | None = None,
        audit_action: str = "release.deployed",
    ) -> ReleaseRecord:
        """Atomically persist a new immutable release, update active version, and log audit."""
        now = _utc_now_iso()
        with self._transaction() as conn:
            self._upsert_app(
                conn,
                name=app_name,
                display_name=display_name,
                owner=owner,
                now=now,
            )
            max_row = conn.execute(
                """
                SELECT COALESCE(MAX(version), 0) AS max_ver
                FROM releases
                WHERE app_name = ? AND environment = ?
                """,
                (app_name, environment),
            ).fetchone()
            next_version = int(max_row["max_ver"]) + 1

            cursor = conn.execute(
                """
                INSERT INTO releases (
                    app_name, version, environment, manifest_json, manifest_sha256,
                    git_sha, deployed_by, source_preview_id, rollback_from_version, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    app_name,
                    next_version,
                    environment,
                    manifest_json,
                    manifest_sha256,
                    git_sha,
                    deployed_by,
                    source_preview_id,
                    rollback_from_version,
                    now,
                ),
            )
            if environment == "production":
                self._upsert_app(
                    conn,
                    name=app_name,
                    display_name=display_name,
                    owner=owner,
                    now=now,
                    active_release_version=next_version,
                )

            details: dict[str, Any] = {
                "version": next_version,
                "git_sha": git_sha,
                "manifest_sha256": manifest_sha256,
            }
            if source_preview_id is not None:
                details["source_preview_id"] = source_preview_id
            if rollback_from_version is not None:
                details["rollback_from_version"] = rollback_from_version

            self._append_audit(
                conn,
                action=audit_action,
                app_name=app_name,
                actor=deployed_by,
                environment=environment,
                details=details,
                timestamp=now,
            )

            return ReleaseRecord(
                id=int(cursor.lastrowid or 0),
                app_name=app_name,
                version=next_version,
                environment=environment,
                manifest_json=manifest_json,
                manifest_sha256=manifest_sha256,
                git_sha=git_sha,
                deployed_by=deployed_by,
                source_preview_id=source_preview_id,
                rollback_from_version=rollback_from_version,
                created_at=now,
            )

    def create_preview(
        self,
        *,
        app_name: str,
        display_name: str,
        owner: str,
        pr_number: int,
        branch: str,
        git_sha: str,
        manifest_json: str,
        created_by: str,
        expires_at: str,
        now: str | None = None,
    ) -> PreviewRecord:
        """Create a new ephemeral PR preview, superseding any active preview for the same PR."""
        now = now or _utc_now_iso()
        preview_id = f"prev-{app_name}-pr{pr_number}-{uuid.uuid4().hex[:6]}"
        url = f"https://pr-{pr_number}.{app_name}.preview.idp.local"

        with self._transaction() as conn:
            self._upsert_app(
                conn,
                name=app_name,
                display_name=display_name,
                owner=owner,
                now=now,
            )
            superseded_rows = conn.execute(
                """
                SELECT preview_id FROM previews
                WHERE app_name = ? AND pr_number = ? AND status = 'active'
                """,
                (app_name, pr_number),
            ).fetchall()
            for row in superseded_rows:
                old_id = str(row["preview_id"])
                conn.execute(
                    """
                    UPDATE previews
                    SET status = 'torn_down', updated_at = ?, torn_down_at = ?
                    WHERE preview_id = ?
                    """,
                    (now, now, old_id),
                )
                self._append_audit(
                    conn,
                    action="preview.superseded",
                    app_name=app_name,
                    actor=created_by,
                    environment="preview",
                    details={"superseded_preview_id": old_id, "replaced_by": preview_id},
                    timestamp=now,
                )

            conn.execute(
                """
                INSERT INTO previews (
                    preview_id, app_name, pr_number, branch, git_sha, url,
                    manifest_json, status, created_by, created_at, updated_at,
                    promoted_release_version, torn_down_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, NULL, NULL, ?)
                """,
                (
                    preview_id,
                    app_name,
                    pr_number,
                    branch,
                    git_sha,
                    url,
                    manifest_json,
                    created_by,
                    now,
                    now,
                    expires_at,
                ),
            )
            self._append_audit(
                conn,
                action="preview.created",
                app_name=app_name,
                actor=created_by,
                environment="preview",
                details={
                    "preview_id": preview_id,
                    "pr_number": pr_number,
                    "branch": branch,
                    "git_sha": git_sha,
                    "url": url,
                    "expires_at": expires_at,
                },
                timestamp=now,
            )

        return PreviewRecord(
            preview_id=preview_id,
            app_name=app_name,
            pr_number=pr_number,
            branch=branch,
            git_sha=git_sha,
            url=url,
            manifest_json=manifest_json,
            status="active",
            created_by=created_by,
            created_at=now,
            updated_at=now,
            promoted_release_version=None,
            torn_down_at=None,
            expires_at=expires_at,
        )

    def mark_preview_promoted(
        self,
        *,
        preview_id: str,
        release_version: int,
        actor: str,
    ) -> PreviewRecord:
        """Mark an active preview as promoted and record the production release pointer."""
        now = _utc_now_iso()
        with self._transaction() as conn:
            conn.execute(
                """
                UPDATE previews
                SET status = 'promoted', promoted_release_version = ?, updated_at = ?
                WHERE preview_id = ?
                """,
                (release_version, now, preview_id),
            )
            row = conn.execute(
                "SELECT * FROM previews WHERE preview_id = ?", (preview_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Preview not found: {preview_id}")
            self._append_audit(
                conn,
                action="preview.promoted",
                app_name=str(row["app_name"]),
                actor=actor,
                environment="production",
                details={"preview_id": preview_id, "release_version": release_version},
                timestamp=now,
            )
            return self._row_to_preview(row)

    def teardown_preview(self, *, preview_id: str, actor: str) -> PreviewRecord:
        """Mark an active preview as torn_down and record an audit event."""
        now = _utc_now_iso()
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT * FROM previews WHERE preview_id = ?", (preview_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Preview not found: {preview_id}")
            conn.execute(
                """
                UPDATE previews
                SET status = 'torn_down', updated_at = ?, torn_down_at = ?
                WHERE preview_id = ?
                """,
                (now, now, preview_id),
            )
            self._append_audit(
                conn,
                action="preview.torn_down",
                app_name=str(row["app_name"]),
                actor=actor,
                environment="preview",
                details={"preview_id": preview_id, "pr_number": int(row["pr_number"])},
                timestamp=now,
            )
            updated = conn.execute(
                "SELECT * FROM previews WHERE preview_id = ?", (preview_id,)
            ).fetchone()
            assert updated is not None
            return self._row_to_preview(updated)

    def expire_previews(self, *, now: str, actor: str) -> list[PreviewRecord]:
        """Mark every active preview whose TTL has elapsed as expired, auditing each one."""
        with self._transaction() as conn:
            rows = conn.execute(
                """
                SELECT preview_id, app_name, pr_number FROM previews
                WHERE status = 'active' AND expires_at <= ?
                ORDER BY expires_at ASC
                """,
                (now,),
            ).fetchall()
            expired_ids: list[str] = []
            for row in rows:
                preview_id = str(row["preview_id"])
                conn.execute(
                    """
                    UPDATE previews
                    SET status = 'expired', updated_at = ?, torn_down_at = ?
                    WHERE preview_id = ?
                    """,
                    (now, now, preview_id),
                )
                self._append_audit(
                    conn,
                    action="preview.expired",
                    app_name=str(row["app_name"]),
                    actor=actor,
                    environment="preview",
                    details={"preview_id": preview_id, "pr_number": int(row["pr_number"])},
                    timestamp=now,
                )
                expired_ids.append(preview_id)
            result: list[PreviewRecord] = []
            for preview_id in expired_ids:
                updated = conn.execute(
                    "SELECT * FROM previews WHERE preview_id = ?", (preview_id,)
                ).fetchone()
                if updated is not None:
                    result.append(self._row_to_preview(updated))
            return result

    def get_app(self, app_name: str) -> AppRecord | None:
        """Fetch an application record by name."""
        with self._transaction() as conn:
            row = conn.execute("SELECT * FROM apps WHERE name = ?", (app_name,)).fetchone()
            return self._row_to_app(row) if row is not None else None

    def list_apps(self) -> list[AppRecord]:
        """List all registered applications."""
        with self._transaction() as conn:
            rows = conn.execute("SELECT * FROM apps ORDER BY name ASC").fetchall()
            return [self._row_to_app(r) for r in rows]

    def get_release(
        self, app_name: str, version: int, environment: str = "production"
    ) -> ReleaseRecord | None:
        """Fetch a specific immutable release by app name and version."""
        with self._transaction() as conn:
            row = conn.execute(
                """
                SELECT * FROM releases
                WHERE app_name = ? AND environment = ? AND version = ?
                """,
                (app_name, environment, version),
            ).fetchone()
            return self._row_to_release(row) if row is not None else None

    def list_releases(self, app_name: str, environment: str = "production") -> list[ReleaseRecord]:
        """List releases for an app in reverse chronological version order."""
        with self._transaction() as conn:
            rows = conn.execute(
                """
                SELECT * FROM releases
                WHERE app_name = ? AND environment = ?
                ORDER BY version DESC
                """,
                (app_name, environment),
            ).fetchall()
            return [self._row_to_release(r) for r in rows]

    def get_preview(self, preview_id: str) -> PreviewRecord | None:
        """Fetch a preview environment by preview_id."""
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT * FROM previews WHERE preview_id = ?", (preview_id,)
            ).fetchone()
            return self._row_to_preview(row) if row is not None else None

    def list_previews(
        self, app_name: str, status: PreviewStatus | None = None
    ) -> list[PreviewRecord]:
        """List previews for an app, optionally filtered by lifecycle status."""
        with self._transaction() as conn:
            if status is None:
                rows = conn.execute(
                    "SELECT * FROM previews WHERE app_name = ? ORDER BY created_at DESC",
                    (app_name,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM previews
                    WHERE app_name = ? AND status = ?
                    ORDER BY created_at DESC
                    """,
                    (app_name, status),
                ).fetchall()
            return [self._row_to_preview(r) for r in rows]

    def list_audit_entries(self, app_name: str | None = None) -> list[AuditEntry]:
        """Return append-only audit log entries in chronological order."""
        with self._transaction() as conn:
            if app_name is None:
                rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_log WHERE app_name = ? ORDER BY id ASC",
                    (app_name,),
                ).fetchall()
            return [self._row_to_audit(r) for r in rows]

    def verify_audit_chain(self) -> bool:
        """Verify cryptographic hash continuity across the entire audit_log table."""
        entries = self.list_audit_entries()
        expected_prev = GENESIS_HASH
        for entry in entries:
            if entry.prev_hash != expected_prev:
                return False
            recomputed = _compute_audit_hash(
                event_id=entry.event_id,
                timestamp=entry.timestamp,
                action=entry.action,
                app_name=entry.app_name,
                actor=entry.actor,
                environment=entry.environment,
                details_json=json.dumps(entry.details, sort_keys=True),
                prev_hash=entry.prev_hash,
            )
            if recomputed != entry.entry_hash:
                return False
            expected_prev = entry.entry_hash
        return True

    @staticmethod
    def _row_to_app(row: sqlite3.Row) -> AppRecord:
        return AppRecord(
            name=str(row["name"]),
            display_name=str(row["display_name"]),
            owner=str(row["owner"]),
            active_release_version=(
                int(row["active_release_version"])
                if row["active_release_version"] is not None
                else None
            ),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def _row_to_release(row: sqlite3.Row) -> ReleaseRecord:
        return ReleaseRecord(
            id=int(row["id"]),
            app_name=str(row["app_name"]),
            version=int(row["version"]),
            environment=str(row["environment"]),
            manifest_json=str(row["manifest_json"]),
            manifest_sha256=str(row["manifest_sha256"]),
            git_sha=str(row["git_sha"]),
            deployed_by=str(row["deployed_by"]),
            source_preview_id=(
                str(row["source_preview_id"]) if row["source_preview_id"] is not None else None
            ),
            rollback_from_version=(
                int(row["rollback_from_version"])
                if row["rollback_from_version"] is not None
                else None
            ),
            created_at=str(row["created_at"]),
        )

    @staticmethod
    def _row_to_preview(row: sqlite3.Row) -> PreviewRecord:
        status_raw = str(row["status"])
        status: PreviewStatus
        if status_raw == "active":
            status = "active"
        elif status_raw == "promoted":
            status = "promoted"
        elif status_raw == "expired":
            status = "expired"
        else:
            status = "torn_down"
        return PreviewRecord(
            preview_id=str(row["preview_id"]),
            app_name=str(row["app_name"]),
            pr_number=int(row["pr_number"]),
            branch=str(row["branch"]),
            git_sha=str(row["git_sha"]),
            url=str(row["url"]),
            manifest_json=str(row["manifest_json"]),
            status=status,
            created_by=str(row["created_by"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            promoted_release_version=(
                int(row["promoted_release_version"])
                if row["promoted_release_version"] is not None
                else None
            ),
            torn_down_at=(str(row["torn_down_at"]) if row["torn_down_at"] is not None else None),
            expires_at=str(row["expires_at"]),
        )

    @staticmethod
    def _row_to_audit(row: sqlite3.Row) -> AuditEntry:
        parsed_details: Any = json.loads(str(row["details_json"]))
        details: dict[str, Any] = parsed_details if isinstance(parsed_details, dict) else {}
        return AuditEntry(
            id=int(row["id"]),
            event_id=str(row["event_id"]),
            timestamp=str(row["timestamp"]),
            action=str(row["action"]),
            app_name=str(row["app_name"]),
            actor=str(row["actor"]),
            environment=str(row["environment"]),
            details=details,
            prev_hash=str(row["prev_hash"]),
            entry_hash=str(row["entry_hash"]),
        )
