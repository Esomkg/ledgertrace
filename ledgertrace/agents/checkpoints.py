"""Persistent checkpoint storage for crash-safe multi-agent execution and HITL resume."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Protocol

from ledgertrace.agents.state import AuditState, utc_now_iso


class CheckpointStore(Protocol):
    """Abstract checkpoint store (implemented by SQLite locally and DynamoDB on AWS)."""

    def save(self, state: AuditState, *, expected_version: int | None = None) -> None: ...

    def load(self, run_id: str) -> AuditState | None: ...

    def list_runs(self, *, limit: int = 50) -> list[AuditState]: ...


class SqliteCheckpointStore:
    """Atomic SQLite checkpoint store persisting full AuditState snapshots per run_id."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @staticmethod
    def _create_private_if_missing(path: Path) -> None:
        if os.name != "posix" or path.exists():
            return
        if path.is_symlink():
            raise ValueError(f"Checkpoint database path is a dangling symlink: {path}")
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(path), flags, 0o600)
            os.close(fd)
        except FileExistsError:
            if path.is_symlink() and not path.exists():
                raise ValueError(
                    f"Checkpoint database path is a dangling symlink: {path}"
                ) from None

    def _restrict_sqlite_files(self) -> None:
        if os.name != "posix":
            return
        bases = {self.db_path, self.db_path.resolve()}
        for base in bases:
            for suffix in ("", "-wal", "-shm"):
                candidate = Path(f"{base}{suffix}")
                if candidate.exists():
                    os.chmod(candidate, 0o600)

    def _connect(self) -> sqlite3.Connection:
        self._create_private_if_missing(self.db_path)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except Exception:
            conn.close()
            raise
        self._restrict_sqlite_files()
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_checkpoints (
                    run_id TEXT PRIMARY KEY,
                    ein TEXT NOT NULL,
                    status TEXT NOT NULL,
                    current_node TEXT,
                    updated_at_utc TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 0,
                    state_json TEXT NOT NULL
                )
                """
            )
            cols = {
                row[1] for row in conn.execute("PRAGMA table_info(audit_checkpoints)").fetchall()
            }
            if "version" not in cols:
                conn.execute(
                    "ALTER TABLE audit_checkpoints ADD COLUMN version INTEGER NOT NULL DEFAULT 0"
                )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_checkpoint_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    step_count INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    saved_at_utc TEXT NOT NULL,
                    state_json TEXT NOT NULL
                )
                """
            )

    def save(self, state: AuditState, *, expected_version: int | None = None) -> None:
        now = utc_now_iso()
        next_version = (expected_version if expected_version is not None else state.version) + 1
        candidate = state.model_copy(update={"updated_at_utc": now, "version": next_version})
        payload = candidate.model_dump_json()

        conn = self._connect()
        try:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            if expected_version is not None:
                cursor = conn.execute(
                    """
                    UPDATE audit_checkpoints
                    SET ein = ?, status = ?, current_node = ?,
                        updated_at_utc = ?, version = ?, state_json = ?
                    WHERE run_id = ? AND version = ?
                    """,
                    (
                        candidate.ein,
                        candidate.status,
                        candidate.current_node,
                        candidate.updated_at_utc,
                        candidate.version,
                        payload,
                        candidate.run_id,
                        expected_version,
                    ),
                )
                if cursor.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise ValueError(
                        f"Concurrent modification conflict on run '{candidate.run_id}' "
                        f"(expected version {expected_version})."
                    )
            else:
                conn.execute(
                    """
                    INSERT INTO audit_checkpoints (
                        run_id, ein, status, current_node, updated_at_utc, version, state_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(run_id) DO UPDATE SET
                        ein = excluded.ein,
                        status = excluded.status,
                        current_node = excluded.current_node,
                        updated_at_utc = excluded.updated_at_utc,
                        version = excluded.version,
                        state_json = excluded.state_json
                    """,
                    (
                        candidate.run_id,
                        candidate.ein,
                        candidate.status,
                        candidate.current_node,
                        candidate.updated_at_utc,
                        candidate.version,
                        payload,
                    ),
                )
            conn.execute(
                """
                INSERT INTO audit_checkpoint_history (
                    run_id, step_count, status, saved_at_utc, state_json
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    candidate.run_id,
                    len(candidate.step_history),
                    candidate.status,
                    candidate.updated_at_utc,
                    payload,
                ),
            )
            conn.execute("COMMIT")
            state.updated_at_utc = candidate.updated_at_utc
            state.version = candidate.version
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def load(self, run_id: str) -> AuditState | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT state_json FROM audit_checkpoints WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        return AuditState.model_validate_json(row[0])

    def list_runs(self, *, limit: int = 50) -> list[AuditState]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT state_json
                FROM audit_checkpoints
                ORDER BY updated_at_utc DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [AuditState.model_validate_json(r[0]) for r in rows]

    def history_count(self, run_id: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM audit_checkpoint_history WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        return int(row[0]) if row else 0
