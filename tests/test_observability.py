"""Tests for M5 OpenTelemetry tracing, CloudWatch EMF metrics, and automated failure clustering."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ledgertrace.agents.checkpoints import SqliteCheckpointStore
from ledgertrace.agents.graph import AuditGraph
from ledgertrace.agents.llm import DeterministicAuditLLM
from ledgertrace.agents.state import AuditPlan, AuditState
from ledgertrace.cli import app
from ledgertrace.data.filings import seed_filings_database
from ledgertrace.guardrails.policies import RuntimeCircuitBreaker
from ledgertrace.observability.clustering import (
    classify_failure,
    cluster_failures,
    extract_failures_from_eval_report,
    extract_failures_from_states,
    normalize_error_signature,
    render_triage_markdown,
)
from ledgertrace.observability.tracing import (
    AuditTracer,
    build_emf_audit_metric,
    load_spans_jsonl,
    summarize_traces,
)

runner = CliRunner()


@pytest.fixture()
def seeded_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "obs_filings.duckdb"
    seed_filings_database(db_path)
    return db_path


def test_otel_span_hierarchy_jsonl_export_and_summary(seeded_db: Path, tmp_path: Path) -> None:
    """Clean audit emits root -> node -> tool spans with shared trace_id and persists JSONL."""
    trace_dir = tmp_path / "traces"
    store = SqliteCheckpointStore(tmp_path / "cp.sqlite")
    tracer = AuditTracer(trace_dir=trace_dir, environment="test")
    try:
        graph = AuditGraph(db_path=seeded_db, checkpoint_store=store, tracer=tracer)
        state = graph.start_run(ein="13-1624100", run_id="audit-obs-clean")
    finally:
        tracer.shutdown()

    assert state.status == "COMPLETED"
    assert state.trace_id is not None and len(state.trace_id) == 32

    spans_file = trace_dir / "spans.jsonl"
    emf_file = trace_dir / "metrics_emf.jsonl"
    assert spans_file.exists()
    assert emf_file.exists()
    if os.name == "posix":
        assert stat.S_IMODE(spans_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(emf_file.stat().st_mode) == 0o600

    spans = load_spans_jsonl(spans_file)
    # 1 root + 7 DAG nodes + 5 tool calls (3 SQL + 1 Python + 1 Verifier) = 13 spans
    assert len(spans) == 13
    assert all(s.trace_id == state.trace_id for s in spans)

    root = next(s for s in spans if s.parent_span_id is None)
    assert root.name == "audit.start_run"
    assert root.status == "OK"
    assert root.attributes["audit.run_id"] == "audit-obs-clean"
    assert root.attributes["audit.status"] == "COMPLETED"

    span_by_id = {s.span_id: s for s in spans}
    node_spans = [s for s in spans if s.name.startswith("audit.node.")]
    tool_spans = [s for s in spans if s.name.startswith("audit.tool.")]
    assert len(node_spans) == 7
    assert len(tool_spans) == 5
    assert all(s.parent_span_id == root.span_id for s in node_spans)
    assert all(
        s.parent_span_id in span_by_id and span_by_id[s.parent_span_id].name.startswith("audit.node.")
        for s in tool_spans
    )

    summaries = summarize_traces(spans)
    assert len(summaries) == 1
    assert summaries[0].run_id == "audit-obs-clean"
    assert summaries[0].tool_calls == 5
    assert summaries[0].error_span_count == 0
    assert "verifier" in summaries[0].node_durations_ms


def test_otel_error_spans_and_guardrail_event(seeded_db: Path, tmp_path: Path) -> None:
    """Loop circuit breaker records ERROR status and guardrail.triggered span event."""

    class LoopingLLM(DeterministicAuditLLM):
        def plan_audit(self, *, ein: str, objective: str) -> AuditPlan:
            plan = super().plan_audit(ein=ein, objective=objective)
            same_query = plan.sql_queries[0]
            return plan.model_copy(update={"sql_queries": [same_query, same_query, same_query]})

    trace_dir = tmp_path / "traces_err"
    store = SqliteCheckpointStore(tmp_path / "cp_err.sqlite")
    tracer = AuditTracer(trace_dir=trace_dir)
    try:
        graph = AuditGraph(
            db_path=seeded_db,
            checkpoint_store=store,
            llm=LoopingLLM(),
            circuit_breaker=RuntimeCircuitBreaker(max_identical_tool_calls=2),
            tracer=tracer,
        )
        state = graph.start_run(ein="13-1624100", run_id="audit-loop-err")
    finally:
        tracer.shutdown()

    assert state.status == "FAILED"
    spans = load_spans_jsonl(trace_dir / "spans.jsonl")
    sql_node = next(s for s in spans if s.name == "audit.node.sql_analyst")
    assert sql_node.status == "ERROR"
    assert any(ev.name == "guardrail.triggered" for ev in sql_node.events)

    summaries = summarize_traces(spans)
    assert summaries[0].error_span_count >= 2


def test_hitl_pause_and_resume_links_traces_and_emits_emf(
    seeded_db: Path, tmp_path: Path
) -> None:
    """Pausing at HITL and resuming updates trace_id to the continuation trace and links previous_trace_id."""
    trace_dir = tmp_path / "traces_hitl"
    store = SqliteCheckpointStore(tmp_path / "cp_hitl.sqlite")
    tracer = AuditTracer(trace_dir=trace_dir, environment="staging")
    try:
        graph = AuditGraph(db_path=seeded_db, checkpoint_store=store, tracer=tracer)
        paused = graph.start_run(ein="36-4419208", run_id="audit-hitl-obs")
        assert paused.status == "PAUSED_HITL"
        orig_trace_id = paused.trace_id
        assert orig_trace_id is not None

        resumed = graph.record_hitl_decision(
            paused.run_id,
            decision="APPROVE",
            reviewer="auditor@example.org",
            auto_resume=True,
        )
        assert resumed.status == "COMPLETED"
        assert resumed.trace_id is not None
        assert resumed.trace_id != orig_trace_id
    finally:
        tracer.shutdown()

    spans = load_spans_jsonl(trace_dir / "spans.jsonl")
    resume_root = next(s for s in spans if s.name == "audit.resume_run")
    assert resume_root.trace_id == resumed.trace_id
    assert resume_root.attributes["audit.previous_trace_id"] == orig_trace_id

    emf_lines = (trace_dir / "metrics_emf.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(emf_lines) == 2
    first_emf = json.loads(emf_lines[0])
    second_emf = json.loads(emf_lines[1])
    assert first_emf["Environment"] == "staging"
    assert first_emf["AuditHitlPaused"] == 1
    assert second_emf["Status"] == "COMPLETED"
    assert second_emf["AuditHitlPaused"] == 0
    assert "_aws" in first_emf
    assert first_emf["_aws"]["CloudWatchMetrics"][0]["Namespace"] == "LedgerTrace/AgentOps"


def test_unwritable_telemetry_dir_does_not_abort_audit(seeded_db: Path, tmp_path: Path) -> None:
    """Telemetry write failures are best-effort and must not abort a completed audit."""
    blocker_file = tmp_path / "not_a_dir"
    blocker_file.write_text("x", encoding="utf-8")
    store = SqliteCheckpointStore(tmp_path / "cp_ro.sqlite")
    tracer = AuditTracer(trace_dir=blocker_file)
    try:
        graph = AuditGraph(db_path=seeded_db, checkpoint_store=store, tracer=tracer)
        state = graph.start_run(ein="13-1624100", run_id="audit-ro-telemetry")
    finally:
        tracer.shutdown()
    assert state.status == "COMPLETED"


def test_default_graph_tracer_does_not_retain_spans_in_memory(
    seeded_db: Path, tmp_path: Path
) -> None:
    store = SqliteCheckpointStore(tmp_path / "cp_mem.sqlite")
    graph = AuditGraph(db_path=seeded_db, checkpoint_store=store)
    state = graph.start_run(ein="13-1624100", run_id="audit-no-mem")
    assert state.status == "COMPLETED"
    assert graph.tracer.exported_spans() == []
    assert graph.tracer.emf_records() == []


def test_emf_metric_schema_on_failed_state() -> None:
    state = AuditState(
        run_id="audit-emf-1",
        ein="13-1624100",
        objective="Test",
        status="FAILED",
        trace_id="a" * 32,
        guardrail_events=["loop_breaker:MAX_IDENTICAL_TOOL_CALLS@sql_analyst"],
        pii_redactions={"ssn": 2},
        budget_snapshot={"total_tokens": 900, "estimated_cost_usd": 0.0045},
    )
    emf = build_emf_audit_metric(state, duration_ms=42.5, environment="prod")
    assert emf["Environment"] == "prod"
    assert emf["Status"] == "FAILED"
    assert emf["AuditFailed"] == 1
    assert emf["AuditTokens"] == 900
    assert emf["AuditEstimatedCostUsd"] == 0.0045
    assert emf["GuardrailEvents"] == 1
    assert emf["PiiRedactions"] == 2


def test_failure_taxonomy_normalization_and_clustering(seeded_db: Path, tmp_path: Path) -> None:
    """Related failures across different EINs/run IDs cluster together while distinct causes separate."""
    sig_a = normalize_error_signature(
        "RuntimeError: SQL query 0 failed on EIN 13-1624100 at /tmp/a/db.duckdb (run audit-1234abcd)"
    )
    sig_b = normalize_error_signature(
        "RuntimeError: SQL query 2 failed on EIN 52-0891402 at /var/data/db.duckdb (run audit-9999ffff)"
    )
    assert sig_a == sig_b

    assert classify_failure("Prompt injection blocked", guardrail_events=["prompt_injection:PI01"]) == "PROMPT_INJECTION_BLOCKED"
    assert classify_failure("Tool not authorized to invoke", guardrail_events=["rbac:RBAC01"]) == "RBAC_POLICY_VIOLATION"
    assert classify_failure("Identical tool call limit exceeded", guardrail_events=["loop_breaker:LB01"]) == "LOOP_CIRCUIT_BREAKER"
    assert classify_failure("Token budget exceeded", guardrail_events=["budget_breaker:BB01"]) == "BUDGET_EXCEEDED"
    assert classify_failure("ValueError: Invalid EIN format") == "INVALID_INPUT"
    assert (
        classify_failure(
            "ValueError: No Form 990 filing found for EIN '99-9999999'",
            failed_node="verifier",
        )
        == "VERIFIER_OR_DATA_ERROR"
    )

    store = SqliteCheckpointStore(tmp_path / "cp_cluster.sqlite")
    graph = AuditGraph(db_path=seeded_db, checkpoint_store=store)
    # 1 clean run, 2 identical simulated crashes at verifier, 1 SQL sandbox failure
    graph.start_run(ein="13-1624100", run_id="audit-ok-1")
    graph.start_run(ein="13-1624100", run_id="audit-crash-1", fail_at_node="verifier")
    graph.start_run(ein="52-0891402", run_id="audit-crash-2", fail_at_node="verifier")

    class BadSqlLLM(DeterministicAuditLLM):
        def plan_audit(self, *, ein: str, objective: str) -> AuditPlan:
            plan = super().plan_audit(ein=ein, objective=objective)
            return plan.model_copy(update={"sql_queries": ["SELECT * FROM nonexistent_table"]})

    bad_graph = AuditGraph(db_path=seeded_db, checkpoint_store=store, llm=BadSqlLLM())
    bad_graph.start_run(ein="13-1624100", run_id="audit-sql-fail-1")

    runs = store.list_runs(limit=50)
    instances = extract_failures_from_states(runs)
    report = cluster_failures(instances, total_runs=len(runs), source="checkpoints:test")

    assert report.total_runs_analyzed == 4
    assert report.failed_runs == 3
    assert report.failure_rate_pct == 75.0
    assert len(report.clusters) == 2

    top_cluster = report.clusters[0]
    assert top_cluster.category == "TRANSIENT_NODE_CRASH"
    assert top_cluster.failed_node == "verifier"
    assert top_cluster.count == 2
    assert set(top_cluster.sample_run_ids) == {"audit-crash-1", "audit-crash-2"}

    second_cluster = report.clusters[1]
    assert second_cluster.category == "SQL_SANDBOX_ERROR"
    assert second_cluster.tool_name == "sql_sandbox"
    assert second_cluster.count == 1

    md = render_triage_markdown(report)
    assert "# LedgerTrace Automated Failure Triage Report" in md
    assert top_cluster.cluster_id in md
    assert "TRANSIENT_NODE_CRASH" in md


def test_extract_failures_from_eval_report() -> None:
    payload = {
        "cases": [
            {"case_id": "ok-1", "ein": "13-1624100", "passed": True, "failure_reasons": []},
            {
                "case_id": "bad-1",
                "ein": "13-1624100",
                "passed": False,
                "failure_reasons": ["tool F1 below threshold: 0.50"],
            },
            {
                "case_id": "bad-2",
                "ein": "52-0891402",
                "passed": False,
                "failure_reasons": ["tool F1 below threshold: 0.40"],
            },
        ]
    }
    instances, total = extract_failures_from_eval_report(payload)
    report = cluster_failures(instances, total_runs=total, source="eval_report:test.json")
    assert report.total_runs_analyzed == 3
    assert report.failed_runs == 2
    assert len(report.clusters) == 1
    assert report.clusters[0].category == "EVAL_REGRESSION"
    assert report.clusters[0].count == 2


def test_cli_traces_and_triage_commands(seeded_db: Path, tmp_path: Path) -> None:
    """CLI `audit --trace-dir`, `traces`, and `triage` work end-to-end and guard input paths."""
    cp_path = tmp_path / "cli_cp.sqlite"
    trace_dir = tmp_path / "cli_traces"

    audit_res = runner.invoke(
        app,
        [
            "audit",
            "--ein",
            "13-1624100",
            "--db-path",
            str(seeded_db),
            "--checkpoint-path",
            str(cp_path),
            "--trace-dir",
            str(trace_dir),
            "--json",
        ],
    )
    assert audit_res.exit_code == 0, audit_res.output
    audit_payload = json.loads(audit_res.stdout)
    assert audit_payload["trace_id"] is not None

    traces_res = runner.invoke(
        app,
        [
            "traces",
            "--trace-dir",
            str(trace_dir),
            "--run-id",
            audit_payload["run_id"],
            "--json",
        ],
    )
    assert traces_res.exit_code == 0, traces_res.output
    summaries = json.loads(traces_res.stdout)
    assert len(summaries) == 1
    assert summaries[0]["trace_id"] == audit_payload["trace_id"]
    assert summaries[0]["tool_calls"] == 5

    # Seed one failed run in the same checkpoint DB, then triage via CLI
    store = SqliteCheckpointStore(cp_path)
    AuditGraph(db_path=seeded_db, checkpoint_store=store).start_run(
        ein="52-0891402",
        run_id="audit-cli-crash",
        fail_at_node="critic",
    )

    out_json = tmp_path / "triage.json"
    out_md = tmp_path / "triage.md"
    triage_res = runner.invoke(
        app,
        [
            "triage",
            "--checkpoint-path",
            str(cp_path),
            "--output-json",
            str(out_json),
            "--output-md",
            str(out_md),
            "--json",
        ],
    )
    assert triage_res.exit_code == 0, triage_res.output
    triage_payload = json.loads(triage_res.stdout)
    assert triage_payload["failed_runs"] == 1
    assert triage_payload["clusters"][0]["category"] == "TRANSIENT_NODE_CRASH"
    assert out_json.exists() and out_md.exists()

    # Path collision against input checkpoint DB must be rejected
    bad_res = runner.invoke(
        app,
        [
            "triage",
            "--checkpoint-path",
            str(cp_path),
            "--output-json",
            str(cp_path),
        ],
    )
    assert bad_res.exit_code != 0

    # HITL approve CLI exports continuation spans when --trace-dir is provided
    hitl_trace_dir = tmp_path / "cli_hitl_traces"
    pause_res = runner.invoke(
        app,
        [
            "audit",
            "--ein",
            "36-4419208",
            "--db-path",
            str(seeded_db),
            "--checkpoint-path",
            str(cp_path),
            "--trace-dir",
            str(hitl_trace_dir),
            "--json",
        ],
    )
    assert pause_res.exit_code == 0, pause_res.output
    paused_id = json.loads(pause_res.stdout)["run_id"]
    approve_res = runner.invoke(
        app,
        [
            "approve",
            paused_id,
            "--decision",
            "APPROVE",
            "--reviewer",
            "auditor",
            "--db-path",
            str(seeded_db),
            "--checkpoint-path",
            str(cp_path),
            "--trace-dir",
            str(hitl_trace_dir),
            "--json",
        ],
    )
    assert approve_res.exit_code == 0, approve_res.output
    hitl_spans = load_spans_jsonl(hitl_trace_dir / "spans.jsonl")
    assert any(s.name == "audit.resume_run" for s in hitl_spans)

    # Cassette path colliding with telemetry export file must be rejected
    collision_res = runner.invoke(
        app,
        [
            "audit",
            "--ein",
            "13-1624100",
            "--db-path",
            str(seeded_db),
            "--checkpoint-path",
            str(cp_path),
            "--trace-dir",
            str(hitl_trace_dir),
            "--record",
            str(hitl_trace_dir / "spans.jsonl"),
        ],
    )
    assert collision_res.exit_code != 0
