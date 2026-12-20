"""Stateful multi-agent audit DAG with persistent checkpoints, crash recovery, and HITL pause/resume."""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ledgertrace.agents.checkpoints import CheckpointStore
from ledgertrace.agents.llm import AuditLLMProvider, DeterministicAuditLLM, validate_ein_format
from ledgertrace.agents.state import (
    DAG_NODES,
    AuditState,
    HitlDecision,
    NodeName,
    NodeStepRecord,
    ToolCallRecord,
)
from ledgertrace.sandbox.python_sandbox import PythonSandbox
from ledgertrace.sandbox.sql_sandbox import SqlSandbox
from ledgertrace.verifiers.tax_rules import run_deterministic_audit

NodeHandler = Callable[[AuditState], str]


class AuditGraph:
    """Executes the checkpointed multi-agent financial/tax audit workflow."""

    def __init__(
        self,
        *,
        db_path: Path,
        checkpoint_store: CheckpointStore,
        llm: AuditLLMProvider | None = None,
        sql_sandbox: SqlSandbox | None = None,
        python_sandbox: PythonSandbox | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.checkpoint_store = checkpoint_store
        self.llm: AuditLLMProvider = llm or DeterministicAuditLLM()
        self.sql_sandbox = sql_sandbox or SqlSandbox(self.db_path)
        self.python_sandbox = python_sandbox or PythonSandbox()

        self._handlers: dict[NodeName, NodeHandler] = {
            "planner": self._run_planner,
            "sql_analyst": self._run_sql_analyst,
            "python_analyst": self._run_python_analyst,
            "verifier": self._run_verifier,
            "critic": self._run_critic,
            "hitl_gate": self._run_hitl_gate,
            "reporter": self._run_reporter,
        }

    def start_run(
        self,
        *,
        ein: str,
        objective: str = "Full IRS Form 990, federal grant, and payroll tax compliance audit",
        run_id: str | None = None,
        fail_at_node: NodeName | None = None,
    ) -> AuditState:
        """Create a new audit run, checkpoint initial state, and execute until completion or pause."""
        validated_ein = validate_ein_format(ein)
        state = AuditState(
            run_id=run_id or f"audit-{uuid.uuid4().hex[:12]}",
            ein=validated_ein,
            objective=objective,
            ledger_db_path=str(self.db_path.resolve()),
            status="RUNNING",
        )
        self.checkpoint_store.save(state)
        return self._execute_from_state(state, fail_at_node=fail_at_node)

    def resume_run(
        self,
        run_id: str,
        *,
        fail_at_node: NodeName | None = None,
    ) -> AuditState:
        """Resume a crashed or HITL-approved run from its last persisted checkpoint."""
        state = self.checkpoint_store.load(run_id)
        if state is None:
            raise KeyError(f"Audit run '{run_id}' not found in checkpoint store.")

        if state.status in {"COMPLETED", "REJECTED_HITL"}:
            return state

        if state.status == "PAUSED_HITL" and state.hitl_decision is None:
            return state

        self._validate_ledger_match(state)

        state.status = "RUNNING"
        state.error = None
        self.checkpoint_store.save(state)
        return self._execute_from_state(state, fail_at_node=fail_at_node)

    def _validate_ledger_match(self, state: AuditState) -> None:
        if (
            state.ledger_db_path is not None
            and Path(state.ledger_db_path).resolve() != self.db_path.resolve()
        ):
            raise ValueError(
                f"Audit run '{state.run_id}' was started against ledger '{state.ledger_db_path}', "
                f"cannot resume against different ledger '{self.db_path.resolve()}'."
            )

    def record_hitl_decision(
        self,
        run_id: str,
        *,
        decision: str,
        reviewer: str,
        notes: str = "",
        auto_resume: bool = True,
    ) -> AuditState:
        """Record a human APPROVE/REJECT decision on a paused run and optionally resume it."""
        normalized = decision.strip().upper()
        if normalized not in {"APPROVE", "REJECT"}:
            raise ValueError("HITL decision must be 'APPROVE' or 'REJECT'.")

        state = self.checkpoint_store.load(run_id)
        if state is None:
            raise KeyError(f"Audit run '{run_id}' not found in checkpoint store.")
        if state.status != "PAUSED_HITL":
            raise ValueError(
                f"Audit run '{run_id}' is in status '{state.status}', not 'PAUSED_HITL'."
            )
        if state.hitl_decision is not None:
            raise ValueError(
                f"Audit run '{run_id}' already has an HITL decision recorded "
                f"by '{state.hitl_decision.reviewer}'."
            )
        if auto_resume:
            self._validate_ledger_match(state)

        expected_version = state.version
        state.hitl_decision = HitlDecision(
            decision=normalized,  # type: ignore[arg-type]
            reviewer=reviewer,
            notes=notes,
        )
        self.checkpoint_store.save(state, expected_version=expected_version)

        if auto_resume:
            return self.resume_run(run_id)
        return state

    def _execute_from_state(
        self,
        state: AuditState,
        *,
        fail_at_node: NodeName | None = None,
    ) -> AuditState:
        for node in DAG_NODES:
            if node in state.completed_nodes:
                continue

            state.current_node = node
            step_start = time.perf_counter()
            marked_complete = False

            try:
                if fail_at_node == node:
                    raise RuntimeError(f"Simulated crash injected at node '{node}'.")

                summary = self._handlers[node](state)
                duration_ms = round((time.perf_counter() - step_start) * 1000, 3)

                if node == "hitl_gate" and state.hitl_required and state.hitl_decision is None:
                    state.status = "PAUSED_HITL"
                    state.step_history.append(
                        NodeStepRecord(
                            step_index=len(state.step_history),
                            node=node,
                            status="PAUSED_HITL",
                            duration_ms=duration_ms,
                            summary=summary,
                        )
                    )
                    self.checkpoint_store.save(state)
                    return state

                state.completed_nodes.append(node)
                marked_complete = True
                state.step_history.append(
                    NodeStepRecord(
                        step_index=len(state.step_history),
                        node=node,
                        status="COMPLETED",
                        duration_ms=duration_ms,
                        summary=summary,
                    )
                )
                if node == "reporter":
                    if (
                        state.hitl_decision is not None
                        and state.hitl_decision.decision == "REJECT"
                    ):
                        state.status = "REJECTED_HITL"
                    else:
                        state.status = "COMPLETED"
                    state.current_node = None

                self.checkpoint_store.save(state)
            except Exception as exc:
                if marked_complete and node in state.completed_nodes:
                    state.completed_nodes.remove(node)
                duration_ms = round((time.perf_counter() - step_start) * 1000, 3)
                state.status = "FAILED"
                state.current_node = node
                state.error = f"{type(exc).__name__}: {exc}"
                state.step_history.append(
                    NodeStepRecord(
                        step_index=len(state.step_history),
                        node=node,
                        status="FAILED",
                        duration_ms=duration_ms,
                        error=state.error,
                    )
                )
                self.checkpoint_store.save(state)
                return state

        if all(n in state.completed_nodes for n in DAG_NODES) and state.status == "RUNNING":
            state.status = (
                "REJECTED_HITL"
                if state.hitl_decision is not None and state.hitl_decision.decision == "REJECT"
                else "COMPLETED"
            )
            state.current_node = None
            self.checkpoint_store.save(state)

        return state

    def _run_planner(self, state: AuditState) -> str:
        plan = self.llm.plan_audit(ein=state.ein, objective=state.objective)
        state.plan = plan
        return f"Planned {len(plan.sql_queries)} SQL queries and 1 Python reconciliation script."

    def _run_sql_analyst(self, state: AuditState) -> str:
        if state.plan is None:
            raise RuntimeError("Planner must run before sql_analyst.")
        results = []
        total_rows = 0
        for idx, query in enumerate(state.plan.sql_queries):
            res = self.sql_sandbox.execute(query)
            results.append(res)
            total_rows += res.row_count
            truncation_error = (
                f"SQL query {idx} result was truncated at {res.row_count} rows; "
                "refusing incomplete audit data."
                if res.truncated
                else None
            )
            state.tool_calls.append(
                ToolCallRecord(
                    node="sql_analyst",
                    tool_name="sql_sandbox",
                    tool_input={"query_index": idx, "sql": query},
                    ok=res.ok and not res.truncated,
                    duration_ms=res.duration_ms,
                    error=res.error or truncation_error,
                    output_summary={
                        "row_count": res.row_count,
                        "columns": res.columns,
                        "truncated": res.truncated,
                    },
                )
            )
            if not res.ok:
                raise RuntimeError(f"SQL query {idx} failed: {res.error}")
            if truncation_error is not None:
                raise RuntimeError(truncation_error)
        state.sql_results = results
        return f"Executed {len(results)} read-only SQL queries ({total_rows} total rows)."

    def _run_python_analyst(self, state: AuditState) -> str:
        if state.plan is None:
            raise RuntimeError("Planner must run before python_analyst.")
        context: dict[str, Any] = {
            "form_990_filings": state.sql_results[0].rows if len(state.sql_results) > 0 else [],
            "federal_grants": state.sql_results[1].rows if len(state.sql_results) > 1 else [],
            "payroll_tax_filings": state.sql_results[2].rows if len(state.sql_results) > 2 else [],
        }
        res = self.python_sandbox.execute(state.plan.python_analysis_code, context=context)
        state.python_result = res
        state.tool_calls.append(
            ToolCallRecord(
                node="python_analyst",
                tool_name="python_sandbox",
                tool_input={"code_chars": len(state.plan.python_analysis_code)},
                ok=res.ok,
                duration_ms=res.duration_ms,
                error=res.error,
                output_summary={"result": res.result},
            )
        )
        if not res.ok:
            raise RuntimeError(f"Python sandbox analysis failed: {res.error}")
        return f"Python sandbox reconciliation completed: {res.result}"

    def _run_verifier(self, state: AuditState) -> str:
        start = time.perf_counter()
        report = run_deterministic_audit(self.db_path, ein=state.ein)
        duration_ms = round((time.perf_counter() - start) * 1000, 3)
        state.verification_report = report
        state.tool_calls.append(
            ToolCallRecord(
                node="verifier",
                tool_name="deterministic_tax_verifier",
                tool_input={"ein": state.ein},
                ok=True,
                duration_ms=duration_ms,
                output_summary={
                    "total_checks": report.total_checks,
                    "failed_checks": report.failed_checks,
                    "hitl_required": report.hitl_required,
                },
            )
        )
        return (
            f"Verified {report.passed_checks}/{report.total_checks} rules "
            f"(hitl_required={report.hitl_required})."
        )

    def _run_critic(self, state: AuditState) -> str:
        assessment = self.llm.critique_audit(state)
        state.critic_assessment = assessment
        state.hitl_required = assessment.hitl_required
        state.hitl_reason = assessment.summary if assessment.hitl_required else None
        return assessment.summary

    def _run_hitl_gate(self, state: AuditState) -> str:
        if not state.hitl_required:
            return "No high/critical findings; bypassed HITL pause."
        if state.hitl_decision is None:
            return f"Paused awaiting human approval: {state.hitl_reason}"
        return (
            f"HITL decision recorded: {state.hitl_decision.decision} "
            f"by {state.hitl_decision.reviewer}."
        )

    def _run_reporter(self, state: AuditState) -> str:
        state.final_report = self.llm.synthesize_report(state)
        return f"Synthesized final audit report ({len(state.final_report)} chars)."
