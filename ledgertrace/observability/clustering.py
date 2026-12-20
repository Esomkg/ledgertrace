"""Deterministic failure taxonomy and root-cause clustering for AgentOps triage."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

from ledgertrace.agents.state import AuditState, utc_now_iso

FailureCategory = Literal[
    "PROMPT_INJECTION_BLOCKED",
    "RBAC_POLICY_VIOLATION",
    "LOOP_CIRCUIT_BREAKER",
    "BUDGET_EXCEEDED",
    "SQL_SANDBOX_ERROR",
    "PYTHON_SANDBOX_ERROR",
    "VERIFIER_OR_DATA_ERROR",
    "CHECKPOINT_OR_STATE_ERROR",
    "INVALID_INPUT",
    "TRANSIENT_NODE_CRASH",
    "EVAL_REGRESSION",
    "UNKNOWN_FAILURE",
]

RECOMMENDED_ACTIONS: dict[FailureCategory, str] = {
    "PROMPT_INJECTION_BLOCKED": (
        "Confirm expected red-team block; if false positive on legitimate audit text, "
        "tighten PromptInjectionDetector patterns and add a golden regression case."
    ),
    "RBAC_POLICY_VIOLATION": (
        "Verify node-to-tool allowlist in ToolRbacPolicy and ensure Planner/Analyst prompts "
        "do not request unauthorized tools."
    ),
    "LOOP_CIRCUIT_BREAKER": (
        "Inspect repeated identical tool arguments in the trace; add state-progress checks "
        "or adjust planner retry logic before raising max_identical_tool_calls."
    ),
    "BUDGET_EXCEEDED": (
        "Profile per-node token/tool usage in the OTel trace; trim SQL/prompt payloads "
        "or route routine nodes to a lower-cost model."
    ),
    "SQL_SANDBOX_ERROR": (
        "Check read-only SQL allowlist, row truncation limits, and DuckDB schema columns "
        "for the failing query."
    ),
    "PYTHON_SANDBOX_ERROR": (
        "Review AST allowlist, memory/CPU rlimits, and generated reconciliation script "
        "inputs for null/missing SQL rows."
    ),
    "VERIFIER_OR_DATA_ERROR": (
        "Verify DuckDB filing ledger completeness and deterministic tax-rule verifier "
        "expectations for the target EIN and fiscal year."
    ),
    "CHECKPOINT_OR_STATE_ERROR": (
        "Inspect SQLite/DynamoDB checkpoint version conflicts, pinned ledger path mismatches, "
        "and node ordering invariants."
    ),
    "INVALID_INPUT": (
        "Validate caller EIN format (XX-XXXXXXX) and CLI/API arguments before invoking AuditGraph."
    ),
    "TRANSIENT_NODE_CRASH": (
        "Resume the audit run from its last persisted checkpoint via `ledgertrace resume` "
        "and inspect the failing node span."
    ),
    "EVAL_REGRESSION": (
        "Compare failing trajectory metrics against golden expectations in the Eval Card "
        "before merging."
    ),
    "UNKNOWN_FAILURE": (
        "Inspect the raw exception and OpenTelemetry span trace for the sample run IDs."
    ),
}

_EIN_RE = re.compile(r"\b\d{2}-\d{7}\b")
_RUN_ID_RE = re.compile(r"\b(?:audit-[0-9a-f]{6,32}|eval-[a-z0-9_-]+)\b", re.IGNORECASE)
_ISO_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?")
_HEX_RE = re.compile(r"\b[0-9a-f]{16,64}\b", re.IGNORECASE)
_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+){2,}")
_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_TOKEN_RE = re.compile(r"[a-z0-9_<>]+")


class FailureInstance(BaseModel):
    """Normalized record of one failing audit run or eval case."""

    run_id: str
    trace_id: str | None = None
    ein: str | None = None
    failed_node: str | None = None
    tool_name: str | None = None
    category: FailureCategory
    error_message: str
    normalized_signature: str
    guardrail_events: list[str] = Field(default_factory=list)


class FailureCluster(BaseModel):
    """Actionable cluster of related agent/tool failures sharing a root cause."""

    cluster_id: str
    category: FailureCategory
    failed_node: str | None = None
    tool_name: str | None = None
    canonical_signature: str
    count: int
    share_pct: float
    sample_run_ids: list[str] = Field(default_factory=list)
    sample_trace_ids: list[str] = Field(default_factory=list)
    sample_error: str
    recommended_action: str


class FailureTriageReport(BaseModel):
    """Structured root-cause clustering report for incident triage and CI diagnostics."""

    generated_at_utc: str = Field(default_factory=utc_now_iso)
    source: str = "checkpoints"
    total_runs_analyzed: int = 0
    failed_runs: int = 0
    failure_rate_pct: float = 0.0
    category_counts: dict[str, int] = Field(default_factory=dict)
    clusters: list[FailureCluster] = Field(default_factory=list)


def normalize_error_signature(error: str) -> str:
    """Strip volatile identifiers (EINs, run IDs, paths, numbers) to form a clusterable signature."""
    sig = error.strip()
    sig = _ISO_TS_RE.sub("<TS>", sig)
    sig = _EIN_RE.sub("<EIN>", sig)
    sig = _RUN_ID_RE.sub("<RUN_ID>", sig)
    sig = _PATH_RE.sub("<PATH>", sig)
    sig = _HEX_RE.sub("<HEX>", sig)
    sig = _NUM_RE.sub("<NUM>", sig)
    sig = re.sub(r"\s+", " ", sig).lower().strip()
    return sig[:240]


def _jaccard_similarity(sig_a: str, sig_b: str) -> float:
    tokens_a = set(_TOKEN_RE.findall(sig_a))
    tokens_b = set(_TOKEN_RE.findall(sig_b))
    if not tokens_a and not tokens_b:
        return 1.0
    if not tokens_a or not tokens_b:
        return 0.0
    return len(tokens_a & tokens_b) / len(tokens_a | tokens_b)


def classify_failure(
    error: str,
    *,
    failed_node: str | None = None,
    tool_name: str | None = None,
    guardrail_events: Sequence[str] = (),
) -> FailureCategory:
    """Classify an agent or tool error into a deterministic AgentOps failure taxonomy."""
    events_lower = " ".join(guardrail_events).lower()
    err_lower = error.lower()

    if "prompt_injection" in events_lower or "prompt injection" in err_lower:
        return "PROMPT_INJECTION_BLOCKED"
    if "rbac" in events_lower or "not authorized to invoke" in err_lower:
        return "RBAC_POLICY_VIOLATION"
    if "loop" in events_lower or "identical tool call" in err_lower or "loop detected" in err_lower:
        return "LOOP_CIRCUIT_BREAKER"
    if (
        "budget" in events_lower
        or "token budget" in err_lower
        or "cost budget" in err_lower
        or "max_tool_calls" in err_lower
        or "tool call limit" in err_lower
    ):
        return "BUDGET_EXCEEDED"
    if "invalid ein" in err_lower or "ein format" in err_lower:
        return "INVALID_INPUT"
    if (
        "checkpoint" in err_lower
        or "optimistic lock" in err_lower
        or "ledger_db_path" in err_lower
        or "must run before" in err_lower
    ):
        return "CHECKPOINT_OR_STATE_ERROR"
    if (
        tool_name == "sql_sandbox"
        or failed_node == "sql_analyst"
        or "sql query" in err_lower
        or "sql sandbox" in err_lower
    ):
        if "simulated crash" not in err_lower:
            return "SQL_SANDBOX_ERROR"
    if (
        tool_name == "python_sandbox"
        or failed_node == "python_analyst"
        or "python sandbox" in err_lower
        or "ast" in err_lower
    ):
        if "simulated crash" not in err_lower:
            return "PYTHON_SANDBOX_ERROR"
    if (
        tool_name == "deterministic_tax_verifier"
        or failed_node == "verifier"
        or "no form 990 filing found" in err_lower
    ):
        if "simulated crash" not in err_lower:
            return "VERIFIER_OR_DATA_ERROR"
    if "valueerror" in err_lower:
        return "INVALID_INPUT"
    if "simulated crash" in err_lower or "timeout" in err_lower or "connection" in err_lower:
        return "TRANSIENT_NODE_CRASH"
    return "UNKNOWN_FAILURE"


def extract_failures_from_states(states: Sequence[AuditState]) -> list[FailureInstance]:
    """Extract normalized FailureInstances from persisted AuditState checkpoints."""
    instances: list[FailureInstance] = []
    for state in states:
        if state.status != "FAILED" and not state.error:
            continue

        failed_node: str | None = state.current_node
        if failed_node is None:
            failed_step = next(
                (step for step in reversed(state.step_history) if step.status == "FAILED"),
                None,
            )
            if failed_step is not None:
                failed_node = failed_step.node

        failed_tool = next(
            (tc.tool_name for tc in reversed(state.tool_calls) if not tc.ok),
            None,
        )
        err_msg = state.error or "Unknown audit failure"
        category = classify_failure(
            err_msg,
            failed_node=failed_node,
            tool_name=failed_tool,
            guardrail_events=state.guardrail_events,
        )
        instances.append(
            FailureInstance(
                run_id=state.run_id,
                trace_id=state.trace_id,
                ein=state.ein,
                failed_node=failed_node,
                tool_name=failed_tool,
                category=category,
                error_message=err_msg,
                normalized_signature=normalize_error_signature(err_msg),
                guardrail_events=list(state.guardrail_events),
            )
        )
    return instances


def extract_failures_from_eval_report(
    report_data: dict[str, Any],
) -> tuple[list[FailureInstance], int]:
    """Extract FailureInstances from a serialized EvalSuiteReport JSON payload."""
    cases = report_data.get("cases", [])
    instances: list[FailureInstance] = []
    for case in cases:
        if case.get("passed", True):
            continue
        reasons = case.get("failure_reasons") or ["Eval case failed"]
        err_msg = "; ".join(str(r) for r in reasons)
        category: FailureCategory = "EVAL_REGRESSION"
        inferred = classify_failure(err_msg)
        if inferred != "UNKNOWN_FAILURE":
            category = inferred
        instances.append(
            FailureInstance(
                run_id=f"eval-{case.get('case_id', 'unknown')}",
                ein=case.get("ein"),
                failed_node=None,
                tool_name=None,
                category=category,
                error_message=err_msg,
                normalized_signature=normalize_error_signature(err_msg),
            )
        )
    return instances, len(cases)


def cluster_failures(
    instances: Sequence[FailureInstance],
    *,
    total_runs: int,
    source: str = "checkpoints",
    similarity_threshold: float = 0.6,
) -> FailureTriageReport:
    """Cluster normalized failures by taxonomy, location, and Jaccard signature similarity."""
    failed_runs = len(instances)
    failure_rate = round((failed_runs / total_runs) * 100.0, 2) if total_runs > 0 else 0.0
    category_counts = dict(sorted(Counter(inst.category for inst in instances).items()))

    groups: list[list[FailureInstance]] = []
    for inst in instances:
        matched_group: list[FailureInstance] | None = None
        for group in groups:
            rep = group[0]
            if (
                rep.category == inst.category
                and rep.failed_node == inst.failed_node
                and rep.tool_name == inst.tool_name
                and _jaccard_similarity(rep.normalized_signature, inst.normalized_signature)
                >= similarity_threshold
            ):
                matched_group = group
                break
        if matched_group is not None:
            matched_group.append(inst)
        else:
            groups.append([inst])

    clusters: list[FailureCluster] = []
    for group in groups:
        rep = group[0]
        raw_key = f"{rep.category}|{rep.failed_node or ''}|{rep.tool_name or ''}|{rep.normalized_signature}"
        cluster_id = "fc-" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:10]
        share_pct = round((len(group) / failed_runs) * 100.0, 2) if failed_runs > 0 else 0.0
        sample_traces = [item.trace_id for item in group if item.trace_id][:5]
        clusters.append(
            FailureCluster(
                cluster_id=cluster_id,
                category=rep.category,
                failed_node=rep.failed_node,
                tool_name=rep.tool_name,
                canonical_signature=rep.normalized_signature,
                count=len(group),
                share_pct=share_pct,
                sample_run_ids=[item.run_id for item in group[:5]],
                sample_trace_ids=sample_traces,
                sample_error=rep.error_message,
                recommended_action=RECOMMENDED_ACTIONS[rep.category],
            )
        )

    clusters.sort(key=lambda c: (-c.count, c.cluster_id))
    return FailureTriageReport(
        source=source,
        total_runs_analyzed=total_runs,
        failed_runs=failed_runs,
        failure_rate_pct=failure_rate,
        category_counts=category_counts,
        clusters=clusters,
    )


def render_triage_markdown(report: FailureTriageReport) -> str:
    """Render a FailureTriageReport as Markdown for incident runbooks or CI summaries."""
    lines = [
        "# LedgerTrace Automated Failure Triage Report",
        "",
        f"- **Source:** `{report.source}`",
        f"- **Generated (UTC):** `{report.generated_at_utc}`",
        f"- **Runs Analyzed:** `{report.total_runs_analyzed}`",
        f"- **Failed Runs:** `{report.failed_runs}` (`{report.failure_rate_pct:.2f}%`)",
        f"- **Distinct Root-Cause Clusters:** `{len(report.clusters)}`",
        "",
    ]

    if not report.clusters:
        lines.append("No failed runs detected — all analyzed executions are healthy.")
        lines.append("")
        return "\n".join(lines)

    lines.extend(
        [
            "## Failure Clusters",
            "",
            "| Cluster ID | Category | Node | Tool | Count | Share | Sample Runs |",
            "| --- | --- | --- | --- | ---: | ---: | --- |",
        ]
    )
    for cluster in report.clusters:
        runs = ", ".join(f"`{r}`" for r in cluster.sample_run_ids[:3])
        lines.append(
            f"| `{cluster.cluster_id}` | `{cluster.category}` | "
            f"`{cluster.failed_node or '-'}` | `{cluster.tool_name or '-'}` | "
            f"{cluster.count} | {cluster.share_pct:.1f}% | {runs} |"
        )

    lines.extend(["", "## Recommended Remediation", ""])
    for cluster in report.clusters:
        lines.append(f"### `{cluster.cluster_id}` — `{cluster.category}` ({cluster.count} run(s))")
        lines.append(f"- **Signature:** `{cluster.canonical_signature}`")
        lines.append(f"- **Sample Error:** `{cluster.sample_error}`")
        lines.append(f"- **Recommended Action:** {cluster.recommended_action}")
        lines.append("")

    return "\n".join(lines)
