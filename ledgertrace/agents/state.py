"""Typed state models for the LedgerTrace multi-agent audit DAG."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from ledgertrace.schemas import AuditVerificationReport, PythonSandboxResult, SqlSandboxResult

AuditStatus = Literal[
    "PENDING",
    "RUNNING",
    "PAUSED_HITL",
    "COMPLETED",
    "REJECTED_HITL",
    "FAILED",
]

NodeName = Literal[
    "planner",
    "sql_analyst",
    "python_analyst",
    "verifier",
    "critic",
    "hitl_gate",
    "reporter",
]

DAG_NODES: tuple[NodeName, ...] = (
    "planner",
    "sql_analyst",
    "python_analyst",
    "verifier",
    "critic",
    "hitl_gate",
    "reporter",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ToolCallRecord(BaseModel):
    """Structured record of a single tool invocation made by an agent node."""

    node: NodeName
    tool_name: str
    tool_input: dict[str, Any] = Field(default_factory=dict)
    ok: bool
    duration_ms: float = 0.0
    error: str | None = None
    output_summary: dict[str, Any] = Field(default_factory=dict)
    timestamp_utc: str = Field(default_factory=utc_now_iso)


class NodeStepRecord(BaseModel):
    """Audit trail entry for a completed or failed DAG node."""

    step_index: int
    node: NodeName
    status: Literal["COMPLETED", "PAUSED_HITL", "FAILED"]
    duration_ms: float = 0.0
    summary: str = ""
    error: str | None = None
    timestamp_utc: str = Field(default_factory=utc_now_iso)


class HitlDecision(BaseModel):
    """Human-in-the-loop approval or rejection recorded for a paused audit."""

    decision: Literal["APPROVE", "REJECT"]
    reviewer: str
    notes: str = ""
    decided_at_utc: str = Field(default_factory=utc_now_iso)


class AuditPlan(BaseModel):
    """Structured audit plan produced by the Planner node."""

    objective: str
    ein: str
    sql_queries: list[str] = Field(default_factory=list)
    python_analysis_code: str = ""
    rationale: str = ""


class CriticAssessment(BaseModel):
    """Cross-check verdict produced by the Critic node."""

    consistent: bool
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    hitl_required: bool
    summary: str
    flagged_rules: list[str] = Field(default_factory=list)


class AuditState(BaseModel):
    """Complete checkpointable state for a multi-agent financial/tax audit run."""

    run_id: str
    ein: str
    objective: str
    ledger_db_path: str | None = None
    status: AuditStatus = "PENDING"
    current_node: NodeName | None = None
    completed_nodes: list[NodeName] = Field(default_factory=list)
    step_history: list[NodeStepRecord] = Field(default_factory=list)
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)

    plan: AuditPlan | None = None
    sql_results: list[SqlSandboxResult] = Field(default_factory=list)
    python_result: PythonSandboxResult | None = None
    verification_report: AuditVerificationReport | None = None
    critic_assessment: CriticAssessment | None = None

    hitl_required: bool = False
    hitl_reason: str | None = None
    hitl_decision: HitlDecision | None = None

    final_report: str | None = None
    error: str | None = None
    pii_redactions: dict[str, int] = Field(default_factory=dict)
    guardrail_events: list[str] = Field(default_factory=list)
    budget_snapshot: dict[str, Any] = Field(default_factory=dict)
    trace_id: str | None = None
    version: int = 0

    created_at_utc: str = Field(default_factory=utc_now_iso)
    updated_at_utc: str = Field(default_factory=utc_now_iso)
