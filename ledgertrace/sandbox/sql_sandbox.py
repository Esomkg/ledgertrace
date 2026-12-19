"""Read-only DuckDB SQL sandbox with statement validation, external-IO blocking, and timeout."""

from __future__ import annotations

import re
import threading
import time
from pathlib import Path
from typing import Any

import duckdb

from ledgertrace.schemas import SqlSandboxResult

_ALLOWED_LEADING_KEYWORDS = {"SELECT", "WITH"}

_FORBIDDEN_SQL_KEYWORDS = {
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "REPLACE",
    "TRUNCATE",
    "ATTACH",
    "DETACH",
    "COPY",
    "PRAGMA",
    "SET",
    "RESET",
    "CALL",
    "LOAD",
    "INSTALL",
    "EXPORT",
    "IMPORT",
    "VACUUM",
    "CHECKPOINT",
    "GRANT",
    "REVOKE",
    "MERGE",
    "USE",
}

_FORBIDDEN_TABLE_FUNCTIONS = {
    "READ_CSV",
    "READ_CSV_AUTO",
    "READ_PARQUET",
    "READ_JSON",
    "READ_JSON_AUTO",
    "READ_TEXT",
    "READ_BLOB",
    "GLOB",
    "DUCKDB_SECRETS",
}


def _strip_sql_comments_and_strings(sql: str) -> tuple[str, bool]:
    """Strip SQL comments and replace quoted literals with spaces for safe token inspection.

    Returns `(sanitized_sql, has_multiple_statements)`.
    """
    out: list[str] = []
    i = 0
    n = len(sql)
    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append(" ")
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                out.append(" ")
                i += 2
            else:
                i += 1
            continue

        if in_single:
            if ch == "'" and nxt == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue

        if in_double:
            if ch == '"' and nxt == '"':
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "-" and nxt == "-":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "'":
            in_single = True
            out.append(" ")
            i += 1
            continue
        if ch == '"':
            in_double = True
            out.append(" ")
            i += 1
            continue

        out.append(ch)
        i += 1

    sanitized = "".join(out).strip()
    # Allow a single trailing semicolon, reject any interior semicolon
    stripped_trailing = sanitized[:-1].strip() if sanitized.endswith(";") else sanitized
    has_multi = ";" in stripped_trailing
    return stripped_trailing, has_multi


def validate_read_only_sql(sql: str) -> str | None:
    """Return a block reason if `sql` violates read-only sandbox rules, else None."""
    if not sql or not sql.strip():
        return "Empty SQL query is not allowed."

    sanitized, has_multi = _strip_sql_comments_and_strings(sql)
    if not sanitized:
        return "SQL query contains only comments or whitespace."
    if has_multi:
        return "Multi-statement SQL queries are blocked."

    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", sanitized)
    if not tokens:
        return "SQL query contains no recognizable SQL tokens."

    leading = tokens[0].upper()
    if leading not in _ALLOWED_LEADING_KEYWORDS:
        return f"Only SELECT/WITH read-only queries are allowed (got '{leading}')."

    upper_tokens = {t.upper() for t in tokens}
    forbidden_hit = sorted(upper_tokens & _FORBIDDEN_SQL_KEYWORDS)
    if forbidden_hit:
        return f"Forbidden SQL keyword(s) blocked: {', '.join(forbidden_hit)}."

    func_hit = sorted(upper_tokens & _FORBIDDEN_TABLE_FUNCTIONS)
    if func_hit:
        return f"External file/secret function(s) blocked: {', '.join(func_hit)}."

    return None


def _deduplicate_columns(raw_columns: list[str]) -> list[str]:
    """Ensure duplicate SQL output column names receive deterministic unique suffixes."""
    seen: set[str] = set()
    unique: list[str] = []
    for name in raw_columns:
        if name not in seen:
            seen.add(name)
            unique.append(name)
            continue
        suffix = 2
        while f"{name}_{suffix}" in seen:
            suffix += 1
        candidate = f"{name}_{suffix}"
        seen.add(candidate)
        unique.append(candidate)
    return unique


class SqlSandbox:
    """Executes read-only analytical SQL queries against a DuckDB database safely."""

    def __init__(
        self,
        db_path: Path,
        *,
        max_rows: int = 500,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.db_path = Path(db_path)
        self.max_rows = max_rows
        self.timeout_seconds = timeout_seconds

    def execute(self, sql: str) -> SqlSandboxResult:
        """Validate and run a single read-only SQL query with row cap and timeout."""
        start = time.perf_counter()
        blocked_reason = validate_read_only_sql(sql)
        if blocked_reason is not None:
            return SqlSandboxResult(
                ok=False,
                query=sql,
                duration_ms=round((time.perf_counter() - start) * 1000, 3),
                blocked_reason=blocked_reason,
                error=blocked_reason,
            )

        if not self.db_path.exists():
            msg = f"Ledger database not found at {self.db_path}"
            return SqlSandboxResult(
                ok=False,
                query=sql,
                duration_ms=round((time.perf_counter() - start) * 1000, 3),
                error=msg,
            )

        timed_out = False
        conn = duckdb.connect(str(self.db_path), read_only=True)
        try:
            conn.execute("SET enable_external_access = false")

            def _interrupt() -> None:
                nonlocal timed_out
                timed_out = True
                try:
                    conn.interrupt()
                except Exception:
                    pass

            timer = threading.Timer(self.timeout_seconds, _interrupt)
            timer.daemon = True
            timer.start()
            try:
                cursor = conn.execute(sql)
                columns = _deduplicate_columns([desc[0] for desc in (cursor.description or [])])
                fetched = cursor.fetchmany(self.max_rows + 1)
            finally:
                timer.cancel()

            truncated = len(fetched) > self.max_rows
            if truncated:
                fetched = fetched[: self.max_rows]

            rows: list[dict[str, Any]] = [
                dict(zip(columns, row, strict=False)) for row in fetched
            ]
            return SqlSandboxResult(
                ok=True,
                query=sql,
                columns=columns,
                rows=rows,
                row_count=len(rows),
                truncated=truncated,
                duration_ms=round((time.perf_counter() - start) * 1000, 3),
            )
        except Exception as exc:
            err_msg = (
                f"SQL query timed out after {self.timeout_seconds}s."
                if timed_out
                else str(exc)
            )
            return SqlSandboxResult(
                ok=False,
                query=sql,
                duration_ms=round((time.perf_counter() - start) * 1000, 3),
                error=err_msg,
            )
        finally:
            conn.close()
