"""Tests for M2 stateful multi-agent audit DAG, crash recovery, checkpoints, and HITL pause/resume."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ledgertrace.agents.checkpoints import SqliteCheckpointStore
from ledgertrace.agents.graph import AuditGraph
from ledgertrace.agents.state import DAG_NODES
from ledgertrace.cli import app
from ledgertrace.data.filings import seed_filings_database
from ledgertrace.sandbox.sql_sandbox import SqlSandbox

runner = CliRunner()


@pytest.fixture()
def env_paths(tmp_path: Path) -> tuple[Path, Path]:
    db_path = tmp_path / "filings.duckdb"
    cp_path = tmp_path / "checkpoints.db"
    seed_filings_database(db_path)
    return db_path, cp_path


def test_clean_org_completes_full_dag_without_hitl_pause(env_paths: tuple[Path, Path]) -> None:
    db_path, cp_path = env_paths
    store = SqliteCheckpointStore(cp_path)
    graph = AuditGraph(db_path=db_path, checkpoint_store=store)

    state = graph.start_run(ein="13-1624100")
    assert state.status == "COMPLETED"
    assert state.hitl_required is False
    assert state.completed_nodes == list(DAG_NODES)
    assert state.final_report is not None
    assert "Civic Health Foundation" in state.final_report
    # 3 SQL queries + 1 Python sandbox + 1 deterministic verifier = 5 tool calls
    assert len(state.tool_calls) == 5
    assert store.history_count(state.run_id) >= len(DAG_NODES)


def test_anomalous_org_pauses_at_hitl_and_resumes_without_rerunning_prior_tools(
    env_paths: tuple[Path, Path],
) -> None:
    db_path, cp_path = env_paths
    store = SqliteCheckpointStore(cp_path)
    graph = AuditGraph(db_path=db_path, checkpoint_store=store)

    paused = graph.start_run(ein="36-4419208")
    assert paused.status == "PAUSED_HITL"
    assert paused.hitl_required is True
    assert paused.final_report is None
    assert paused.completed_nodes == [
        "planner",
        "sql_analyst",
        "python_analyst",
        "verifier",
        "critic",
    ]
    tool_calls_before_pause = len(paused.tool_calls)
    assert tool_calls_before_pause == 5

    # Resuming without a decision stays paused and executes zero new tools
    still_paused = graph.resume_run(paused.run_id)
    assert still_paused.status == "PAUSED_HITL"
    assert len(still_paused.tool_calls) == tool_calls_before_pause

    # Approving resumes straight through hitl_gate -> reporter without re-running tools
    completed = graph.record_hitl_decision(
        paused.run_id,
        decision="APPROVE",
        reviewer="lead-auditor@treasury.gov",
        notes="Confirmed HUD over-disbursement and $1.45M rollforward issue for referral.",
    )
    assert completed.status == "COMPLETED"
    assert completed.completed_nodes == list(DAG_NODES)
    assert len(completed.tool_calls) == tool_calls_before_pause
    assert completed.final_report is not None
    assert "APPROVE" in completed.final_report
    assert "lead-auditor@treasury.gov" in completed.final_report


def test_hitl_rejection_transitions_to_rejected_hitl(env_paths: tuple[Path, Path]) -> None:
    db_path, cp_path = env_paths
    store = SqliteCheckpointStore(cp_path)
    graph = AuditGraph(db_path=db_path, checkpoint_store=store)

    paused = graph.start_run(ein="75-2901144")
    assert paused.status == "PAUSED_HITL"

    rejected = graph.record_hitl_decision(
        paused.run_id,
        decision="REJECT",
        reviewer="compliance-officer",
        notes="Hold report pending amended Form 941 receipt.",
    )
    assert rejected.status == "REJECTED_HITL"
    assert rejected.final_report is not None
    assert "REJECT" in rejected.final_report


def test_crash_recovery_resumes_from_exact_failed_node_without_rerunning_prior_tools(
    env_paths: tuple[Path, Path],
) -> None:
    db_path, cp_path = env_paths
    store = SqliteCheckpointStore(cp_path)
    graph = AuditGraph(db_path=db_path, checkpoint_store=store)

    crashed = graph.start_run(ein="13-1624100", fail_at_node="verifier")
    assert crashed.status == "FAILED"
    assert crashed.current_node == "verifier"
    assert "Simulated crash" in (crashed.error or "")
    assert crashed.completed_nodes == ["planner", "sql_analyst", "python_analyst"]
    # 3 SQL + 1 Python already ran and were checkpointed
    assert len(crashed.tool_calls) == 4

    # Resume from persisted checkpoint: should NOT re-run sql_analyst or python_analyst
    recovered = graph.resume_run(crashed.run_id)
    assert recovered.status == "COMPLETED"
    assert recovered.completed_nodes == list(DAG_NODES)
    # Exactly 1 new tool call (deterministic_tax_verifier), total 5 (no duplicates!)
    assert len(recovered.tool_calls) == 5
    tool_names = [t.tool_name for t in recovered.tool_calls]
    assert tool_names.count("sql_sandbox") == 3
    assert tool_names.count("python_sandbox") == 1
    assert tool_names.count("deterministic_tax_verifier") == 1


def test_invalid_ein_format_rejected_before_sql_generation(env_paths: tuple[Path, Path]) -> None:
    db_path, cp_path = env_paths
    store = SqliteCheckpointStore(cp_path)
    graph = AuditGraph(db_path=db_path, checkpoint_store=store)

    with pytest.raises(ValueError, match="Invalid EIN format"):
        graph.start_run(ein="13-1624100' OR '1'='1")


def test_cli_audit_approve_and_runs_end_to_end(env_paths: tuple[Path, Path]) -> None:
    db_path, cp_path = env_paths

    audit_res = runner.invoke(
        app,
        [
            "audit",
            "--ein",
            "36-4419208",
            "--db-path",
            str(db_path),
            "--checkpoint-path",
            str(cp_path),
            "--json",
        ],
    )
    assert audit_res.exit_code == 0
    paused = json.loads(audit_res.stdout)
    assert paused["status"] == "PAUSED_HITL"
    run_id = paused["run_id"]

    approve_res = runner.invoke(
        app,
        [
            "approve",
            run_id,
            "--decision",
            "APPROVE",
            "--reviewer",
            "cli-reviewer",
            "--db-path",
            str(db_path),
            "--checkpoint-path",
            str(cp_path),
            "--json",
        ],
    )
    assert approve_res.exit_code == 0
    done = json.loads(approve_res.stdout)
    assert done["status"] == "COMPLETED"

    runs_res = runner.invoke(app, ["runs", "--checkpoint-path", str(cp_path), "--json"])
    assert runs_res.exit_code == 0
    listed = json.loads(runs_res.stdout)
    assert len(listed) == 1
    assert listed[0]["run_id"] == run_id


def test_checkpoint_db_created_with_owner_only_permissions(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX file mode check only applies on Unix")
    cp_path = tmp_path / "private_checkpoints.db"
    SqliteCheckpointStore(cp_path)
    mode = stat.S_IMODE(cp_path.stat().st_mode)
    assert mode == 0o600

    # Pointing SqliteCheckpointStore at a non-SQLite file must not alter its permissions
    other_file = tmp_path / "shared_ledger.duckdb"
    other_file.write_bytes(b"NOT_A_SQLITE_FILE")
    os.chmod(other_file, 0o644)
    with pytest.raises(sqlite3.DatabaseError):
        SqliteCheckpointStore(other_file)
    assert stat.S_IMODE(other_file.stat().st_mode) == 0o644

    # Dangling symlink must be rejected instead of creating a target with default umask
    dangling = tmp_path / "dangling_cp.db"
    dangling.symlink_to(tmp_path / "nonexistent_target.db")
    with pytest.raises(ValueError, match="dangling symlink"):
        SqliteCheckpointStore(dangling)

    # Valid symlink pointing to an existing checkpoint DB remains accessible
    valid_link = tmp_path / "valid_link_cp.db"
    valid_link.symlink_to(cp_path)
    linked_store = SqliteCheckpointStore(valid_link)
    assert linked_store.list_runs() == []


def test_resume_rejects_mismatched_ledger_db(tmp_path: Path) -> None:
    db_a = tmp_path / "ledger_a.duckdb"
    db_b = tmp_path / "ledger_b.duckdb"
    cp_path = tmp_path / "checkpoints.db"
    seed_filings_database(db_a)
    seed_filings_database(db_b)
    store = SqliteCheckpointStore(cp_path)

    crashed = AuditGraph(db_path=db_a, checkpoint_store=store).start_run(
        ein="13-1624100", fail_at_node="verifier"
    )
    assert crashed.status == "FAILED"

    with pytest.raises(ValueError, match="different ledger"):
        AuditGraph(db_path=db_b, checkpoint_store=store).resume_run(crashed.run_id)

    # Wrong-ledger approve must fail BEFORE persisting hitl_decision
    paused = AuditGraph(db_path=db_a, checkpoint_store=store).start_run(ein="36-4419208")
    assert paused.status == "PAUSED_HITL"
    with pytest.raises(ValueError, match="different ledger"):
        AuditGraph(db_path=db_b, checkpoint_store=store).record_hitl_decision(
            paused.run_id, decision="APPROVE", reviewer="wrong-ledger-reviewer", auto_resume=True
        )
    reloaded = store.load(paused.run_id)
    assert reloaded is not None
    assert reloaded.hitl_decision is None


def test_competing_hitl_reviews_cannot_overwrite_recorded_decision(
    env_paths: tuple[Path, Path],
) -> None:
    db_path, cp_path = env_paths
    store = SqliteCheckpointStore(cp_path)
    graph = AuditGraph(db_path=db_path, checkpoint_store=store)

    paused = graph.start_run(ein="36-4419208")
    assert paused.status == "PAUSED_HITL"

    # Simulate two reviewers loading the same paused snapshot concurrently
    stale_snapshot = store.load(paused.run_id)
    assert stale_snapshot is not None

    # Reviewer A records APPROVE (and finalizes)
    completed = graph.record_hitl_decision(
        paused.run_id,
        decision="APPROVE",
        reviewer="reviewer-a",
        auto_resume=True,
    )
    assert completed.status == "COMPLETED"

    # Stale CAS save from Reviewer B fails cleanly instead of overwriting Reviewer A
    with pytest.raises(ValueError, match="Concurrent modification conflict"):
        store.save(stale_snapshot, expected_version=stale_snapshot.version)

    # Second record_hitl_decision also rejected even if auto_resume=False on a new paused run
    paused_2 = graph.start_run(ein="75-2901144")
    graph.record_hitl_decision(
        paused_2.run_id, decision="APPROVE", reviewer="reviewer-a", auto_resume=False
    )
    with pytest.raises(ValueError, match="already has an HITL decision"):
        graph.record_hitl_decision(
            paused_2.run_id, decision="REJECT", reviewer="reviewer-b", auto_resume=False
        )


def test_final_checkpoint_save_failure_does_not_strand_audit_on_resume(
    env_paths: tuple[Path, Path],
) -> None:
    db_path, cp_path = env_paths
    inner = SqliteCheckpointStore(cp_path)
    failed_once = {"triggered": False}

    class FlakyFinalCheckpointStore:
        def save(self, state, *, expected_version=None):  # type: ignore[no-untyped-def]
            if state.status == "COMPLETED" and not failed_once["triggered"]:
                failed_once["triggered"] = True
                raise OSError("Simulated transient checkpoint disk failure")
            inner.save(state, expected_version=expected_version)

        def load(self, run_id: str):  # type: ignore[no-untyped-def]
            return inner.load(run_id)

        def list_runs(self, *, limit: int = 50):  # type: ignore[no-untyped-def]
            return inner.list_runs(limit=limit)

    graph = AuditGraph(db_path=db_path, checkpoint_store=FlakyFinalCheckpointStore())
    failed = graph.start_run(ein="13-1624100")
    assert failed.status == "FAILED"
    assert "reporter" not in failed.completed_nodes

    resumed = graph.resume_run(failed.run_id)
    assert resumed.status == "COMPLETED"
    assert resumed.completed_nodes == list(DAG_NODES)


def test_cli_audit_and_resume_exit_nonzero_on_failed_run(env_paths: tuple[Path, Path]) -> None:
    db_path, cp_path = env_paths

    failed_res = runner.invoke(
        app,
        [
            "audit",
            "--ein",
            "99-9999999",
            "--db-path",
            str(db_path),
            "--checkpoint-path",
            str(cp_path),
            "--json",
        ],
    )
    assert failed_res.exit_code == 1
    payload = json.loads(failed_res.stdout)
    assert payload["status"] == "FAILED"

    resume_res = runner.invoke(
        app,
        [
            "resume",
            payload["run_id"],
            "--db-path",
            str(db_path),
            "--checkpoint-path",
            str(cp_path),
            "--json",
        ],
    )
    assert resume_res.exit_code == 1


def test_truncated_sql_results_fail_audit_instead_of_reconciling_partial_data(
    env_paths: tuple[Path, Path],
) -> None:
    db_path, cp_path = env_paths
    store = SqliteCheckpointStore(cp_path)
    # 36-4419208 has 2 federal_grants rows, so max_rows=1 forces truncation
    graph = AuditGraph(
        db_path=db_path,
        checkpoint_store=store,
        sql_sandbox=SqlSandbox(db_path, max_rows=1),
    )

    state = graph.start_run(ein="36-4419208")
    assert state.status == "FAILED"
    assert state.current_node == "sql_analyst"
    assert "truncated" in (state.error or "").lower()






