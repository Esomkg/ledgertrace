"""End-to-end CLI tests for LedgerTrace M1 commands."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from ledgertrace.cli import app

runner = CliRunner()


def test_cli_seed_sql_py_verify_end_to_end(tmp_path: Path) -> None:
    db = tmp_path / "cli_filings.duckdb"

    seed_res = runner.invoke(app, ["seed", "--db-path", str(db)])
    assert seed_res.exit_code == 0
    assert "form_990_filings: 5 rows" in seed_res.stdout

    sql_res = runner.invoke(
        app,
        [
            "sql",
            "SELECT ein, org_name FROM form_990_filings ORDER BY ein",
            "--db-path",
            str(db),
            "--json",
        ],
    )
    assert sql_res.exit_code == 0
    sql_payload = json.loads(sql_res.stdout)
    assert sql_payload["ok"] is True
    assert sql_payload["row_count"] == 5

    py_res = runner.invoke(
        app,
        [
            "py",
            "result = sum(context['nums'])",
            "--context",
            '{"nums": [10, 20, 30]}',
            "--json",
        ],
    )
    assert py_res.exit_code == 0
    py_payload = json.loads(py_res.stdout)
    assert py_payload["ok"] is True
    assert py_payload["result"] == 60

    verify_res = runner.invoke(
        app, ["verify", "--db-path", str(db), "--ein", "36-4419208", "--json"]
    )
    assert verify_res.exit_code == 0
    verify_payload = json.loads(verify_res.stdout)
    assert verify_payload["hitl_required"] is True
    assert verify_payload["failed_checks"] == 2


def test_cli_sql_respects_env_sql_max_rows(tmp_path: Path) -> None:
    db = tmp_path / "cli_env.duckdb"
    assert runner.invoke(app, ["seed", "--db-path", str(db)]).exit_code == 0

    sql_res = runner.invoke(
        app,
        [
            "sql",
            "SELECT ein FROM form_990_filings ORDER BY ein",
            "--db-path",
            str(db),
            "--json",
        ],
        env={"LEDGERTRACE_SQL_MAX_ROWS": "1"},
    )
    assert sql_res.exit_code == 0
    payload = json.loads(sql_res.stdout)
    assert payload["row_count"] == 1
    assert payload["truncated"] is True
