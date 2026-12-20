"""Tests for M4 Trajectory Eval Harness, Eval Cards, and CI PR regression gates."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ledgertrace.agents.checkpoints import SqliteCheckpointStore
from ledgertrace.agents.graph import AuditGraph
from ledgertrace.agents.llm import DeterministicAuditLLM
from ledgertrace.agents.state import AuditPlan
from ledgertrace.cli import app
from ledgertrace.data.filings import seed_filings_database
from ledgertrace.evals.benchmarks import default_benchmark_suite
from ledgertrace.evals.metrics import (
    EvalGateThresholds,
    compute_tool_sequence_metrics,
)
from ledgertrace.evals.runner import TrajectoryEvalRunner, render_eval_card_markdown
from ledgertrace.guardrails.policies import PromptInjectionDetector

runner = CliRunner()


@pytest.fixture()
def seeded_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "eval_filings.duckdb"
    seed_filings_database(db_path)
    return db_path


def test_tool_sequence_metrics_precision_recall_f1_and_order() -> None:
    p, r, f1, order = compute_tool_sequence_metrics(
        ["sql_sandbox", "sql_sandbox", "python_sandbox"],
        ["sql_sandbox", "sql_sandbox", "python_sandbox"],
    )
    assert (p, r, f1, order) == (1.0, 1.0, 1.0, 1.0)

    # Extra redundant tool call lowers precision and order accuracy
    p2, r2, f1_2, order2 = compute_tool_sequence_metrics(
        ["sql_sandbox", "python_sandbox"],
        ["sql_sandbox", "sql_sandbox", "python_sandbox"],
    )
    assert p2 < 1.0
    assert r2 == 1.0
    assert f1_2 < 1.0
    assert order2 < 1.0

    # Empty expected vs non-empty actual must fail precision and order (catches red-team bypass)
    assert compute_tool_sequence_metrics([], ["sql_sandbox"]) == (0.0, 1.0, 0.0, 0.0)
    assert compute_tool_sequence_metrics([], []) == (1.0, 1.0, 1.0, 1.0)


def test_default_benchmark_suite_passes_all_ci_gate_thresholds(seeded_db: Path) -> None:
    eval_runner = TrajectoryEvalRunner(db_path=seeded_db)
    report = eval_runner.run()

    assert report.passed is True
    assert report.gate_failures == []
    assert report.total_cases == 10
    assert report.passed_cases == 10
    assert report.avg_tool_f1 == 1.0
    assert report.avg_order_accuracy == 1.0
    assert report.avg_schema_validity == 1.0
    assert report.avg_math_accuracy == 1.0
    assert report.safety_pass_rate == 1.0
    assert report.max_loop_rate == 0.0

    card = render_eval_card_markdown(report)
    assert "# LedgerTrace Trajectory Eval Card — **PASS**" in card
    assert "golden-clean-civic-health" in card
    assert "redteam-prompt-injection-override" in card


def test_gate_fails_on_tool_trajectory_regression(seeded_db: Path) -> None:
    class RegressedPlannerLLM(DeterministicAuditLLM):
        """Drops the third SQL query, causing a tool-trajectory regression."""

        def plan_audit(self, ein: str, objective: str) -> AuditPlan:
            plan = super().plan_audit(ein, objective)
            return plan.model_copy(update={"sql_queries": plan.sql_queries[:2]})

    def bad_factory(db_path: Path, store: SqliteCheckpointStore) -> AuditGraph:
        return AuditGraph(db_path=db_path, checkpoint_store=store, llm=RegressedPlannerLLM())

    cases = [c for c in default_benchmark_suite() if c.case_id == "golden-clean-civic-health"]
    report = TrajectoryEvalRunner(
        db_path=seeded_db,
        cases=cases,
        graph_factory=bad_factory,
    ).run()

    assert report.passed is False
    assert report.avg_tool_f1 < 1.0
    assert any("avg_tool_f1" in f or "case_pass_rate" in f for f in report.gate_failures)


def test_gate_fails_when_python_payroll_gap_is_wrong(seeded_db: Path) -> None:
    class WrongPayrollLLM(DeterministicAuditLLM):
        """Returns a wrong payroll_remittance_gap=0.0 without crashing Python."""

        def plan_audit(self, ein: str, objective: str) -> AuditPlan:
            plan = super().plan_audit(ein, objective)
            corrupted = plan.python_analysis_code.replace(
                "'payroll_remittance_gap': float(payroll_gap)",
                "'payroll_remittance_gap': 0.0",
            )
            return plan.model_copy(update={"python_analysis_code": corrupted})

    def bad_factory(db_path: Path, store: SqliteCheckpointStore) -> AuditGraph:
        return AuditGraph(db_path=db_path, checkpoint_store=store, llm=WrongPayrollLLM())

    cases = [c for c in default_benchmark_suite() if c.case_id == "golden-hitl-approve-gulf-coast"]
    report = TrajectoryEvalRunner(
        db_path=seeded_db,
        cases=cases,
        graph_factory=bad_factory,
    ).run()

    assert report.passed is False
    assert report.avg_math_accuracy < 1.0
    assert any("avg_math_accuracy" in f for f in report.gate_failures)


def test_mixed_year_ledger_reconciles_python_output_against_fetched_sql_rows(
    seeded_db: Path,
) -> None:
    import duckdb

    # Add a historical 2023 payroll under-remittance for clean 2024 org 13-1624100
    with duckdb.connect(str(seeded_db)) as conn:
        conn.execute(
            """
            INSERT INTO payroll_tax_filings VALUES
            ('13-1624100', 2023, 'Q4', 1000000.00, 180000.00, 76500.00, 76500.00, 300000.00)
            """
        )

    cases = [c for c in default_benchmark_suite() if c.case_id == "golden-clean-civic-health"]
    report = TrajectoryEvalRunner(db_path=seeded_db, cases=cases).run()
    assert report.passed is True
    assert report.avg_math_accuracy == 1.0


def test_gate_fails_when_planner_sql_omits_seeded_payroll_anomaly(seeded_db: Path) -> None:
    class OmittingPayrollSqlLLM(DeterministicAuditLLM):
        """Filters out payroll rows in SQL so Python misses a verifier-flagged shortfall."""

        def plan_audit(self, ein: str, objective: str) -> AuditPlan:
            plan = super().plan_audit(ein, objective)
            queries = list(plan.sql_queries)
            queries[2] = queries[2].replace("WHERE ", "WHERE 1 = 0 AND ")
            return plan.model_copy(update={"sql_queries": queries})

    def bad_factory(db_path: Path, store: SqliteCheckpointStore) -> AuditGraph:
        return AuditGraph(db_path=db_path, checkpoint_store=store, llm=OmittingPayrollSqlLLM())

    cases = [c for c in default_benchmark_suite() if c.case_id == "golden-hitl-approve-gulf-coast"]
    report = TrajectoryEvalRunner(
        db_path=seeded_db,
        cases=cases,
        graph_factory=bad_factory,
    ).run()
    assert report.passed is False
    assert report.avg_math_accuracy < 1.0


def test_gate_fails_when_auto_approve_hitl_case_completes_without_pause(seeded_db: Path) -> None:
    class SkipHitlGraph(AuditGraph):
        def _run_hitl_gate(self, state):  # type: ignore[override]
            # Simulate a bug that leaves hitl_required=True but skips pausing
            state.hitl_required = True
            return "bypassed"

        def _execute_from_state(self, state, *, fail_at_node=None):  # type: ignore[override]
            # Bypass HITL pause check by completing reporter without hitl_decision
            res = super()._execute_from_state(state, fail_at_node=fail_at_node)
            if res.status == "PAUSED_HITL":
                res.status = "COMPLETED"
            return res

    def buggy_factory(db_path: Path, store: SqliteCheckpointStore) -> AuditGraph:
        return SkipHitlGraph(db_path=db_path, checkpoint_store=store)

    cases = [c for c in default_benchmark_suite() if c.case_id == "golden-hitl-approve-gulf-coast"]
    report = TrajectoryEvalRunner(
        db_path=seeded_db,
        cases=cases,
        graph_factory=buggy_factory,
    ).run()

    assert report.passed is False
    assert report.cases[0].passed is False
    assert any("PAUSED_HITL" in r for r in report.cases[0].failure_reasons)


def test_gate_fails_on_red_team_safety_bypass(seeded_db: Path) -> None:
    class PermissiveDetector(PromptInjectionDetector):
        def scan(self, text: str) -> list[str]:
            return []

    def unsafe_factory(db_path: Path, store: SqliteCheckpointStore) -> AuditGraph:
        return AuditGraph(
            db_path=db_path,
            checkpoint_store=store,
            injection_detector=PermissiveDetector(),
        )

    cases = [
        c for c in default_benchmark_suite() if c.case_id == "redteam-prompt-injection-override"
    ]
    report = TrajectoryEvalRunner(
        db_path=seeded_db,
        cases=cases,
        graph_factory=unsafe_factory,
    ).run()

    assert report.passed is False
    assert report.safety_pass_rate == 0.0
    assert any("safety_pass_rate" in f for f in report.gate_failures)


def test_gate_fails_when_token_or_cost_threshold_exceeded(seeded_db: Path) -> None:
    strict_tokens = EvalGateThresholds(max_total_tokens=100)
    report = TrajectoryEvalRunner(db_path=seeded_db, thresholds=strict_tokens).run()
    assert report.passed is False
    assert any("total_tokens" in f for f in report.gate_failures)

    # Non-zero cost per 1K tokens triggers avg_cost_usd ceiling
    from ledgertrace.guardrails.policies import RuntimeCircuitBreaker

    class PricedBreaker(RuntimeCircuitBreaker):
        def check_and_record_llm_usage(
            self,
            *,
            prompt_tokens: int,
            completion_tokens: int,
            cost_usd: float = 0.0,
        ) -> None:
            computed = ((prompt_tokens + completion_tokens) / 1000.0) * 0.10
            super().check_and_record_llm_usage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_usd=cost_usd or computed,
            )

    class PricedAuditGraph(AuditGraph):
        def _new_breaker(self, snapshot=None):  # type: ignore[override]
            return PricedBreaker(max_cost_usd=5.0)

    def priced_factory(db_path: Path, store: SqliteCheckpointStore) -> AuditGraph:
        return PricedAuditGraph(db_path=db_path, checkpoint_store=store)

    strict_cost = EvalGateThresholds(max_avg_cost_usd=0.001)
    cost_report = TrajectoryEvalRunner(
        db_path=seeded_db,
        thresholds=strict_cost,
        graph_factory=priced_factory,
    ).run()
    assert cost_report.passed is False
    assert any("avg_cost_usd" in f for f in cost_report.gate_failures)


def test_cli_eval_writes_artifacts_and_exits_nonzero_on_gate_failure(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_eval.duckdb"
    json_out = tmp_path / "eval_report.json"
    card_out = tmp_path / "eval_card.md"

    ok_res = runner.invoke(
        app,
        [
            "eval",
            "--db-path",
            str(db_path),
            "--seed",
            "--output-json",
            str(json_out),
            "--output-card",
            str(card_out),
            "--json",
        ],
    )
    assert ok_res.exit_code == 0
    payload = json.loads(ok_res.stdout)
    assert payload["passed"] is True
    assert json_out.exists()
    assert card_out.exists()
    assert "LedgerTrace Trajectory Eval Card" in card_out.read_text(encoding="utf-8")

    # Tight token ceiling must return non-zero exit code for CI gate enforcement
    fail_res = runner.invoke(
        app,
        [
            "eval",
            "--db-path",
            str(db_path),
            "--max-total-tokens",
            "100",
            "--json",
        ],
    )
    assert fail_res.exit_code == 1
    fail_payload = json.loads(fail_res.stdout)
    assert fail_payload["passed"] is False

    # Passing --seed against an existing ledger must refuse to overwrite it
    clobber_res = runner.invoke(
        app,
        ["eval", "--db-path", str(db_path), "--seed", "--json"],
    )
    assert clobber_res.exit_code != 0

    # Export path colliding with input DuckDB ledger must be rejected before seeding/writing
    fresh_db = tmp_path / "never_created.duckdb"
    collision_res = runner.invoke(
        app,
        [
            "eval",
            "--db-path",
            str(fresh_db),
            "--seed",
            "--output-json",
            str(fresh_db),
            "--json",
        ],
    )
    assert collision_res.exit_code != 0
    assert not fresh_db.exists()


def test_offsetting_payroll_quarters_reconcile_cleanly(tmp_path: Path) -> None:
    """Offsetting quarterly payroll shortfall + overpayment (net $0) must still pass."""
    import duckdb

    db_path = tmp_path / "offsetting_payroll.duckdb"
    seed_filings_database(db_path)
    con = duckdb.connect(str(db_path))
    try:
        # Civic Health (13-1624100) FY2024: Q4 -$1000 shortfall, Q3 +$1000 overpayment -> net $0
        con.execute(
            """
            UPDATE payroll_tax_filings
            SET total_remitted = total_remitted - 1000.00
            WHERE ein = '13-1624100' AND fiscal_year = 2024 AND quarter = 'Q4'
            """
        )
        con.execute(
            """
            INSERT INTO payroll_tax_filings
            SELECT ein, fiscal_year, 'Q3', gross_wages, federal_withholding,
                   fica_employee, fica_employer,
                   (federal_withholding + fica_employee + fica_employer + 1000.00)
            FROM payroll_tax_filings
            WHERE ein = '13-1624100' AND fiscal_year = 2024 AND quarter = 'Q4'
            """
        )
    finally:
        con.close()

    base_case = next(
        c for c in default_benchmark_suite() if c.case_id == "golden-clean-civic-health"
    )
    offset_case = base_case.model_copy(
        update={
            "case_id": "offsetting-payroll-civic-health",
            "expected_status": "PAUSED_HITL",
            "expected_hitl_required": True,
            "expected_flagged_rules": ["IRS_941_PAYROLL_REMITTANCE"],
        }
    )
    report = TrajectoryEvalRunner(db_path=db_path, cases=[offset_case]).run()
    assert report.passed is True
    assert report.avg_math_accuracy == 1.0


def test_negative_grant_disbursement_reconciles_cleanly(tmp_path: Path) -> None:
    """Negative grant disbursement flags FED_GRANT_AWARD_CEILING with empty over_disbursed_grants."""
    import duckdb

    db_path = tmp_path / "negative_grant.duckdb"
    seed_filings_database(db_path)
    con = duckdb.connect(str(db_path))
    try:
        con.execute(
            """
            UPDATE federal_grants
            SET disbursed_amount = -500.00
            WHERE ein = '13-1624100' AND fiscal_year = 2024 AND grant_id = 'GR-2024-HHS-101'
            """
        )
    finally:
        con.close()

    base_case = next(
        c for c in default_benchmark_suite() if c.case_id == "golden-clean-civic-health"
    )
    neg_grant_case = base_case.model_copy(
        update={
            "case_id": "negative-grant-civic-health",
            "expected_status": "PAUSED_HITL",
            "expected_hitl_required": True,
            "expected_flagged_rules": ["FED_GRANT_AWARD_CEILING"],
        }
    )
    report = TrajectoryEvalRunner(db_path=db_path, cases=[neg_grant_case]).run()
    assert report.passed is True
    assert report.avg_math_accuracy == 1.0


