"""Persistent checkpoint storage for crash-safe multi-agent execution and HITL resume."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Protocol

from ledgertrace.agents.state import AuditState, utc_now_iso


class CheckpointStore(Protocol):
    """Abstract checkpoint store (implemented by SQLite locally and DynamoDB on AWS)."""

    def save(self, state: AuditState) -> None: ...

    def load(self, run_id: str) -> AuditState | None: ...

    def list_runs(self, *, limit: int = 50) -> list[AuditState]: ...


class SqliteCheckpointStore:
    """Atomic SQLite checkpoint store persisting full AuditState snapshots per run_id."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_private_file(self.db_path)
        self._init_schema()
        self._restrict_sqlite_files()

    @staticmethod
    def _ensure_private_file(path: Path) -> None:
        if os.name != "posix":
            return
        if not path.exists():
            fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
            os.close(fd)
        os.chmod(path, 0o600)

    def _restrict_sqlite_files(self) -> None:
        if os.name != "posix":
            return
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(f"{self.db_path}{suffix}")
            if candidate.exists():
                os.chmod(candidate, 0o600)

    def _connect(self) -> sqlite3.Connection:
        self._ensure_private_file(self.db_path)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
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
                    state_json TEXT NOT NULL
                )
                """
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

    def save(self, state: AuditState) -> None:
        state.updated_at_utc = utc_now_iso()
        payload = state.model_dump_json()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_checkpoints (
                    run_id, ein, status, current_node, updated_at_utc, state_json
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    ein = excluded.ein,
                    status = excluded.status,
                    current_node = excluded.current_node,
                    updated_at_utc = excluded.updated_at_utc,
                    state_json = excluded.state_json
                """,
                (
                    state.run_id,
                    state.ein,
                    state.status,
                    state.current_node,
                    state.updated_at_utc,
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
                    state.run_id,
                    len(state.step_history),
                    state.status,
                    state.updated_at_utc,
                    payload,
                ),
            )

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
