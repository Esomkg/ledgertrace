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
from ledgertrace.guardrails.policies import (
    BudgetSnapshot,
    GuardrailViolation,
    PiiRedactor,
    PromptInjectionDetector,
    RuntimeCircuitBreaker,
    ToolRbacPolicy,
)
from ledgertrace.observability.tracing import AuditTracer
from ledgertrace.replay.cassette import (
    CassetteRecorder,
    CassetteReplayer,
    TraceCassette,
    verify_replay_equivalence,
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
        rbac_policy: ToolRbacPolicy | None = None,
        pii_redactor: PiiRedactor | None = None,
        injection_detector: PromptInjectionDetector | None = None,
        circuit_breaker: RuntimeCircuitBreaker | None = None,
        recorder: CassetteRecorder | None = None,
        replayer: CassetteReplayer | None = None,
        tracer: AuditTracer | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.checkpoint_store = checkpoint_store
        self.replayer = replayer
        self.recorder = recorder
        self.tracer = tracer or AuditTracer(retain_in_memory=False)
        self.llm: AuditLLMProvider = (
            replayer if replayer is not None else (llm or DeterministicAuditLLM())
        )
        self.sql_sandbox = sql_sandbox or SqlSandbox(self.db_path)
        self.python_sandbox = python_sandbox or PythonSandbox()
        self.rbac_policy = rbac_policy or ToolRbacPolicy()
        self.pii_redactor = pii_redactor or PiiRedactor()
        self.injection_detector = injection_detector or PromptInjectionDetector()
        self._breaker_template = circuit_breaker or RuntimeCircuitBreaker()
        self._active_breaker: RuntimeCircuitBreaker = self._new_breaker()

        self._handlers: dict[NodeName, NodeHandler] = {
            "planner": self._run_planner,
            "sql_analyst": self._run_sql_analyst,
            "python_analyst": self._run_python_analyst,
            "verifier": self._run_verifier,
            "critic": self._run_critic,
            "hitl_gate": self._run_hitl_gate,
            "reporter": self._run_reporter,
        }

    def _new_breaker(self, saved_snapshot: dict[str, Any] | None = None) -> RuntimeCircuitBreaker:
        breaker = RuntimeCircuitBreaker(
            max_tool_calls=self._breaker_template.max_tool_calls,
            max_identical_tool_calls=self._breaker_template.max_identical_tool_calls,
            max_tokens=self._breaker_template.max_tokens,
            max_cost_usd=self._breaker_template.max_cost_usd,
        )
        if saved_snapshot:
            breaker.snapshot = BudgetSnapshot.model_validate(saved_snapshot)
        return breaker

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
        self.injection_detector.assert_safe(objective, field_name="objective")
        redacted_objective, redactions = self.pii_redactor.redact_text(objective)
        self._active_breaker = self._new_breaker()
        resolved_run_id = run_id or f"audit-{uuid.uuid4().hex[:12]}"
        run_start = time.perf_counter()
        with self.tracer.start_audit_span(
            run_id=resolved_run_id,
            ein=validated_ein,
            operation="start_run",
        ) as (root_span, trace_id):
            state = AuditState(
                run_id=resolved_run_id,
                ein=validated_ein,
                objective=redacted_objective,
                ledger_db_path=str(self.db_path.resolve()),
                pii_redactions=redactions,
                trace_id=trace_id,
                status="RUNNING",
            )
            self.checkpoint_store.save(state)
            result = self._execute_from_state(state, fail_at_node=fail_at_node)
            self.tracer.finalize_audit_span(root_span, result)
            self.tracer.record_emf(
                result,
                duration_ms=round((time.perf_counter() - run_start) * 1000, 3),
            )
            return result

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
        self._active_breaker = self._new_breaker(state.budget_snapshot)

        run_start = time.perf_counter()
        with self.tracer.start_audit_span(
            run_id=state.run_id,
            ein=state.ein,
            operation="resume_run",
        ) as (root_span, trace_id):
            if state.trace_id is not None:
                root_span.set_attribute("audit.previous_trace_id", state.trace_id)
            state.trace_id = trace_id
            state.status = "RUNNING"
            state.error = None
            self.checkpoint_store.save(state)
            result = self._execute_from_state(state, fail_at_node=fail_at_node)
            self.tracer.finalize_audit_span(root_span, result)
            self.tracer.record_emf(
                result,
                duration_ms=round((time.perf_counter() - run_start) * 1000, 3),
            )
            return result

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
        decided_at_utc: str | None = None,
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
        if notes:
            self.injection_detector.assert_safe(notes, field_name="hitl_notes")
            notes, note_redactions = self.pii_redactor.redact_text(notes)
            for k, v in note_redactions.items():
                state.pii_redactions[k] = state.pii_redactions.get(k, 0) + v

        expected_version = state.version
        decision_kwargs: dict[str, Any] = {
            "decision": normalized,
            "reviewer": reviewer,
            "notes": notes,
        }
        if decided_at_utc is not None:
            decision_kwargs["decided_at_utc"] = decided_at_utc
        state.hitl_decision = HitlDecision(**decision_kwargs)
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

            with self.tracer.start_node_span(run_id=state.run_id, node=node) as node_span:
                try:
                    if fail_at_node == node:
                        raise RuntimeError(f"Simulated crash injected at node '{node}'.")

                    summary = self._handlers[node](state)
                    duration_ms = round((time.perf_counter() - step_start) * 1000, 3)
                    node_span.set_attribute("audit.node.duration_ms", duration_ms)

                    if node == "hitl_gate" and state.hitl_required and state.hitl_decision is None:
                        state.status = "PAUSED_HITL"
                        node_span.set_attribute("audit.node.status", "PAUSED_HITL")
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
                    node_span.set_attribute("audit.node.status", "COMPLETED")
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
                    node_span.set_attribute("audit.node.status", "FAILED")
                    node_span.set_attribute("audit.node.duration_ms", duration_ms)
                    if isinstance(exc, GuardrailViolation):
                        event_tag = f"{exc.category}:{exc.rule_id}@{node}"
                        state.guardrail_events.append(event_tag)
                        node_span.add_event(
                            "guardrail.triggered",
                            {
                                "guardrail.category": exc.category,
                                "guardrail.rule_id": exc.rule_id,
                                "audit.node": node,
                            },
                        )
                    self.tracer.mark_span_error(node_span, exc)
                    state.budget_snapshot = self._active_breaker.snapshot.model_dump()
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
        self._active_breaker.check_and_record_llm_usage(
            prompt_tokens=max(1, len(state.objective) // 4),
            completion_tokens=max(1, len(plan.model_dump_json()) // 4),
            cost_usd=0.0,
        )
        state.budget_snapshot = self._active_breaker.snapshot.model_dump()
        if self.recorder is not None:
            self.recorder.record(
                kind="llm",
                node="planner",
                operation="plan_audit",
                input_payload={"ein": state.ein, "objective": state.objective},
                output_payload=plan.model_dump(),
            )
        state.plan = plan
        return f"Planned {len(plan.sql_queries)} SQL queries and 1 Python reconciliation script."

    def _run_sql_analyst(self, state: AuditState) -> str:
        if state.plan is None:
            raise RuntimeError("Planner must run before sql_analyst.")
        results = []
        total_rows = 0
        for idx, query in enumerate(state.plan.sql_queries):
            self.rbac_policy.authorize(node="sql_analyst", tool_name="sql_sandbox")
            self._active_breaker.check_and_record_tool_call(
                node="sql_analyst",
                tool_name="sql_sandbox",
                tool_input={"sql": query},
            )
            state.budget_snapshot = self._active_breaker.snapshot.model_dump()
            with self.tracer.start_tool_span(
                run_id=state.run_id,
                node="sql_analyst",
                tool_name="sql_sandbox",
            ) as tool_span:
                tool_span.set_attribute("sql.query_index", idx)
                if self.replayer is not None:
                    res = self.replayer.replay_sql(query_index=idx, sql=query)
                else:
                    res = self.sql_sandbox.execute(query)
                tool_span.set_attribute("tool.ok", res.ok and not res.truncated)
                tool_span.set_attribute("tool.duration_ms", res.duration_ms)
                tool_span.set_attribute("sql.row_count", res.row_count)
                tool_span.set_attribute("sql.truncated", res.truncated)
                if not res.ok:
                    self.tracer.mark_span_error(
                        tool_span, RuntimeError(res.error or "SQL sandbox failed")
                    )
            if self.recorder is not None:
                self.recorder.record(
                    kind="tool",
                    node="sql_analyst",
                    operation="sql_sandbox",
                    input_payload={"query_index": idx, "sql": query},
                    output_payload=res.model_dump(),
                )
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
        self.rbac_policy.authorize(node="python_analyst", tool_name="python_sandbox")
        context: dict[str, Any] = {
            "form_990_filings": state.sql_results[0].rows if len(state.sql_results) > 0 else [],
            "federal_grants": state.sql_results[1].rows if len(state.sql_results) > 1 else [],
            "payroll_tax_filings": state.sql_results[2].rows if len(state.sql_results) > 2 else [],
        }
        self._active_breaker.check_and_record_tool_call(
            node="python_analyst",
            tool_name="python_sandbox",
            tool_input={"code": state.plan.python_analysis_code, "context": context},
        )
        state.budget_snapshot = self._active_breaker.snapshot.model_dump()
        with self.tracer.start_tool_span(
            run_id=state.run_id,
            node="python_analyst",
            tool_name="python_sandbox",
        ) as tool_span:
            if self.replayer is not None:
                res = self.replayer.replay_python(
                    code=state.plan.python_analysis_code,
                    context=context,
                )
            else:
                res = self.python_sandbox.execute(state.plan.python_analysis_code, context=context)
            tool_span.set_attribute("tool.ok", res.ok)
            tool_span.set_attribute("tool.duration_ms", res.duration_ms)
            if not res.ok:
                self.tracer.mark_span_error(
                    tool_span, RuntimeError(res.error or "Python sandbox failed")
                )
        if self.recorder is not None:
            self.recorder.record(
                kind="tool",
                node="python_analyst",
                operation="python_sandbox",
                input_payload={"code": state.plan.python_analysis_code, "context": context},
                output_payload=res.model_dump(),
            )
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
        self.rbac_policy.authorize(node="verifier", tool_name="deterministic_tax_verifier")
        self._active_breaker.check_and_record_tool_call(
            node="verifier",
            tool_name="deterministic_tax_verifier",
            tool_input={"ein": state.ein},
        )
        state.budget_snapshot = self._active_breaker.snapshot.model_dump()
        start = time.perf_counter()
        with self.tracer.start_tool_span(
            run_id=state.run_id,
            node="verifier",
            tool_name="deterministic_tax_verifier",
        ) as tool_span:
            if self.replayer is not None:
                report = self.replayer.replay_verifier(ein=state.ein)
            else:
                try:
                    report = run_deterministic_audit(self.db_path, ein=state.ein)
                except ValueError as exc:
                    self.tracer.mark_span_error(tool_span, exc)
                    if self.recorder is not None:
                        self.recorder.record(
                            kind="tool",
                            node="verifier",
                            operation="deterministic_tax_verifier",
                            input_payload={"ein": state.ein},
                            output_payload={"__error__": str(exc)},
                        )
                    raise
            duration_ms = round((time.perf_counter() - start) * 1000, 3)
            tool_span.set_attribute("tool.ok", True)
            tool_span.set_attribute("tool.duration_ms", duration_ms)
            tool_span.set_attribute("verifier.failed_checks", report.failed_checks)
            tool_span.set_attribute("verifier.hitl_required", report.hitl_required)
        if self.recorder is not None:
            self.recorder.record(
                kind="tool",
                node="verifier",
                operation="deterministic_tax_verifier",
                input_payload={"ein": state.ein},
                output_payload=report.model_dump(),
            )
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
        self._active_breaker.check_and_record_llm_usage(
            prompt_tokens=120,
            completion_tokens=max(1, len(assessment.model_dump_json()) // 4),
            cost_usd=0.0,
        )
        state.budget_snapshot = self._active_breaker.snapshot.model_dump()
        if self.recorder is not None:
            self.recorder.record(
                kind="llm",
                node="critic",
                operation="critique_audit",
                input_payload={
                    "ein": state.ein,
                    "python_result": state.python_result.result if state.python_result else None,
                    "verification_failed_checks": (
                        state.verification_report.failed_checks
                        if state.verification_report
                        else None
                    ),
                },
                output_payload=assessment.model_dump(),
            )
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
        report = self.llm.synthesize_report(state)
        self._active_breaker.check_and_record_llm_usage(
            prompt_tokens=180,
            completion_tokens=max(1, len(report) // 4),
            cost_usd=0.0,
        )
        state.budget_snapshot = self._active_breaker.snapshot.model_dump()
        if self.recorder is not None:
            self.recorder.record(
                kind="llm",
                node="reporter",
                operation="synthesize_report",
                input_payload={
                    "ein": state.ein,
                    "objective": state.objective,
                    "hitl_decision": (
                        state.hitl_decision.decision if state.hitl_decision is not None else None
                    ),
                },
                output_payload={"report": report},
            )
        state.final_report = report
        return f"Synthesized final audit report ({len(state.final_report)} chars)."

    @classmethod
    def replay_cassette(
        cls,
        cassette_path: Path,
        *,
        checkpoint_store: CheckpointStore,
    ) -> tuple[AuditState, dict[str, Any]]:
        """Replay a recorded TraceCassette offline with zero live DB, subprocess, or LLM calls."""
        cassette = TraceCassette.load(cassette_path)
        replayer = CassetteReplayer(cassette)
        graph = cls(
            db_path=Path("/dev/null"),
            checkpoint_store=checkpoint_store,
            replayer=replayer,
        )
        state = graph.start_run(
            ein=cassette.ein,
            objective=cassette.objective,
            run_id=f"replay-{cassette.run_id}-{uuid.uuid4().hex[:6]}",
        )
        if state.status == "PAUSED_HITL" and cassette.hitl_decision is not None:
            recorded_ts = cassette.hitl_decision.get("decided_at_utc")
            state = graph.record_hitl_decision(
                state.run_id,
                decision=str(cassette.hitl_decision["decision"]),
                reviewer=str(cassette.hitl_decision["reviewer"]),
                notes=str(cassette.hitl_decision.get("notes", "")),
                auto_resume=True,
                decided_at_utc=str(recorded_ts) if recorded_ts is not None else None,
            )
        equivalence = verify_replay_equivalence(cassette, state, replayer)
        return state, equivalence
