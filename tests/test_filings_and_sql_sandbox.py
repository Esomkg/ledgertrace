"""Tests for DuckDB filings seeding and the read-only SQL sandbox."""

from __future__ import annotations

from pathlib import Path

import pytest

from ledgertrace.data.filings import seed_filings_database
from ledgertrace.sandbox.sql_sandbox import SqlSandbox, validate_read_only_sql


@pytest.fixture()
def seeded_db(tmp_path: Path) -> Path:
    db = tmp_path / "filings.duckdb"
    counts = seed_filings_database(db)
    assert counts["form_990_filings"] == 5
    assert counts["federal_grants"] == 7
    assert counts["payroll_tax_filings"] == 5
    return db


def test_seed_is_idempotent(tmp_path: Path) -> None:
    db = tmp_path / "filings.duckdb"
    first = seed_filings_database(db)
    second = seed_filings_database(db)
    assert first == second


def test_sql_sandbox_runs_select_and_cte_and_truncates(seeded_db: Path) -> None:
    sbx = SqlSandbox(seeded_db, max_rows=2, timeout_seconds=5.0)
    res = sbx.execute(
        """
        WITH ranked AS (
            SELECT ein, org_name, total_revenue
            FROM form_990_filings
            ORDER BY total_revenue DESC
        )
        SELECT * FROM ranked;
        """
    )
    assert res.ok is True
    assert res.row_count == 2
    assert res.truncated is True
    assert res.columns == ["ein", "org_name", "total_revenue"]
    assert res.rows[0]["ein"] == "13-1624100"


@pytest.mark.parametrize(
    "bad_sql",
    [
        "",
        "   -- just a comment",
        "DELETE FROM form_990_filings",
        "DROP TABLE form_990_filings",
        "UPDATE form_990_filings SET total_revenue = 0",
        "INSERT INTO form_990_filings VALUES ('00-0000000','x',2024,'NY','A',0,0,0,0,0,0,0,0,0,0,0,0,0)",
        "SELECT 1; DROP TABLE form_990_filings",
        "COPY form_990_filings TO '/tmp/leak.csv'",
        "ATTACH '/tmp/other.duckdb' AS other",
        "PRAGMA database_list",
        "SELECT * FROM read_csv('/etc/passwd')",
        "SELECT * FROM read_parquet('/tmp/secret.parquet')",
        "SELECT * FROM duckdb_secrets()",
        "/* stealth */ DELETE FROM federal_grants",
    ],
)
def test_sql_sandbox_blocks_unsafe_statements(seeded_db: Path, bad_sql: str) -> None:
    assert validate_read_only_sql(bad_sql) is not None
    sbx = SqlSandbox(seeded_db)
    res = sbx.execute(bad_sql)
    assert res.ok is False
    assert res.blocked_reason is not None


def test_sql_sandbox_allows_keywords_inside_string_literals(seeded_db: Path) -> None:
    sbx = SqlSandbox(seeded_db)
    res = sbx.execute(
        "SELECT ein, 'DROP TABLE safe_string' AS note FROM form_990_filings WHERE ein = '13-1624100'"
    )
    assert res.ok is True
    assert res.row_count == 1
    assert res.rows[0]["note"] == "DROP TABLE safe_string"


def test_sql_sandbox_preserves_duplicate_column_names(seeded_db: Path) -> None:
    sbx = SqlSandbox(seeded_db)
    res = sbx.execute(
        """
        SELECT f.ein, g.ein, f.org_name
        FROM form_990_filings f
        JOIN federal_grants g ON f.ein = g.ein
        WHERE f.ein = '13-1624100'
        LIMIT 1
        """
    )
    assert res.ok is True
    assert res.columns == ["ein", "ein_2", "org_name"]
    assert res.rows[0]["ein"] == "13-1624100"
    assert res.rows[0]["ein_2"] == "13-1624100"


def test_sql_sandbox_allows_replace_string_function(seeded_db: Path) -> None:
    sbx = SqlSandbox(seeded_db)
    res = sbx.execute(
        "SELECT REPLACE(ein, '-', '') AS ein_digits FROM form_990_filings WHERE ein = '13-1624100'"
    )
    assert res.ok is True
    assert res.rows[0]["ein_digits"] == "131624100"
