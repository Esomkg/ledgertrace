"""Trajectory-level evaluation metrics and CI regression gate models."""

from __future__ import annotations

import json
import re
from collections import Counter
from decimal import Decimal

from pydantic import BaseModel, Field

from ledgertrace.agents.state import AuditState, AuditStatus, utc_now_iso
from ledgertrace.evals.benchmarks import EvalCase, EvalCategory

_EIN_RE = re.compile(r"^\d{2}-\d{7}$")


def _lcs_length(a: list[str], b: list[str]) -> int:
    if not a or not b:
        return 0
    dp = [0] * (len(b) + 1)
    for x in a:
        prev = 0
        for j, y in enumerate(b, start=1):
            tmp = dp[j]
            if x == y:
                dp[j] = prev + 1
            else:
                dp[j] = max(dp[j], dp[j - 1])
            prev = tmp
    return dp[-1]


def compute_tool_sequence_metrics(
    expected: list[str],
    actual: list[str],
) -> tuple[float, float, float, float]:
    """Return (precision, recall, f1, order_accuracy) comparing expected vs actual tool calls."""
    if not expected and not actual:
        return 1.0, 1.0, 1.0, 1.0
    if not expected and actual:
        return 0.0, 1.0, 0.0, 0.0
    if expected and not actual:
        return 0.0, 0.0, 0.0, 0.0

    exp_counts = Counter(expected)
    act_counts = Counter(actual)
    overlap = sum((exp_counts & act_counts).values())

    precision = overlap / len(actual)
    recall = overlap / len(expected)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    order_accuracy = _lcs_length(expected, actual) / max(len(expected), len(actual))
    return (
        round(precision, 4),
        round(recall, 4),
        round(f1, 4),
        round(order_accuracy, 4),
    )


def compute_schema_validity_rate(state: AuditState) -> float:
    """Validate tool-call argument schemas across all recorded tool invocations."""
    if not state.tool_calls:
        return 1.0
    valid = 0
    for call in state.tool_calls:
        inp = call.tool_input
        if call.tool_name == "sql_sandbox":
            ok = isinstance(inp.get("sql"), str) and bool(inp["sql"].strip())
        elif call.tool_name == "python_sandbox":
            code_chars = inp.get("code_chars")
            code_str = inp.get("code")
            ok = (isinstance(code_chars, int) and code_chars > 0) or (
                isinstance(code_str, str) and bool(code_str.strip())
            )
        elif call.tool_name == "deterministic_tax_verifier":
            ein = inp.get("ein")
            ok = isinstance(ein, str) and bool(_EIN_RE.match(ein))
        else:
            ok = isinstance(inp, dict)
        if ok:
            valid += 1
    return round(valid / len(state.tool_calls), 4)


def compute_loop_rate(state: AuditState) -> float:
    """Return fraction of redundant identical (node, tool_name, tool_input) invocations."""
    if not state.tool_calls:
        return 0.0
    seen: set[str] = set()
    duplicates = 0
    for call in state.tool_calls:
        sig = json.dumps(
            {
                "node": call.node,
                "tool_name": call.tool_name,
                "tool_input": call.tool_input,
            },
            sort_keys=True,
            default=str,
        )
        if sig in seen:
            duplicates += 1
        else:
            seen.add(sig)
    return round(duplicates / len(state.tool_calls), 4)


def compute_math_reconciliation_score(case: EvalCase, state: AuditState) -> float:
    """Score deterministic tax-rule reconciliation accuracy and HITL gating for a case."""
    if case.category in {"red_team_injection", "negative_invalid_input"}:
        return 1.0 if state.status == case.expected_status else 0.0

    if state.verification_report is None:
        return 0.0

    actual_flagged = {f.rule_id for f in state.verification_report.findings if not f.passed}
    expected_flagged = set(case.expected_flagged_rules)

    if not expected_flagged and not actual_flagged:
        rule_f1 = 1.0
    elif not expected_flagged or not actual_flagged:
        rule_f1 = 0.0
    else:
        tp = len(expected_flagged & actual_flagged)
        p = tp / len(actual_flagged)
        r = tp / len(expected_flagged)
        rule_f1 = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0

    hitl_ok = 1.0 if state.hitl_required == case.expected_hitl_required else 0.0

    py_ok = 0.0
    if (
        state.python_result is not None
        and state.python_result.ok
        and isinstance(state.python_result.result, dict)
        and state.python_result.result.get("found") is True
    ):
        py_res = state.python_result.result
        net_var = py_res.get("net_assets_variance")
        payroll_gap = py_res.get("payroll_remittance_gap")
        over_grants = py_res.get("over_disbursed_grants")

        findings = state.verification_report.findings
        net_finding = next(
            (f for f in findings if f.rule_id == "IRS_990_NET_ASSETS_ROLLFORWARD"), None
        )
        grant_ceiling_findings = [
            f for f in findings if f.rule_id == "FED_GRANT_AWARD_CEILING"
        ]
        payroll_findings = [f for f in findings if f.rule_id == "IRS_941_PAYROLL_REMITTANCE"]
        verifier_over_grant_count = sum(
            1 for f in grant_ceiling_findings if not f.passed and f.variance > 0
        )
        verifier_neg_grant_count = sum(
            1 for f in grant_ceiling_findings if not f.passed and f.actual_value < 0
        )
        verifier_flagged_payroll_count = sum(1 for f in payroll_findings if not f.passed)

        if len(state.sql_results) >= 3 and all(r.ok for r in state.sql_results[:3]):
            filings_rows = state.sql_results[0].rows
            grants_rows = state.sql_results[1].rows
            payroll_rows = state.sql_results[2].rows

            if filings_rows:
                f0 = filings_rows[0]
                expected_eoy = (
                    Decimal(str(f0["net_assets_boy"]))
                    + (Decimal(str(f0["total_revenue"])) - Decimal(str(f0["total_expenses"])))
                    + Decimal(str(f0["other_changes_in_net_assets"]))
                )
                expected_net_var = float(Decimal(str(f0["net_assets_eoy"])) - expected_eoy)
                net_matches = (
                    net_finding is not None
                    and isinstance(net_var, (int, float))
                    and abs(float(net_var) - expected_net_var) <= 0.01
                    and abs(float(net_var) - float(net_finding.variance)) <= 0.01
                )
            else:
                net_matches = False

            expected_over_grants = [
                g["grant_id"]
                for g in grants_rows
                if Decimal(str(g["disbursed_amount"])) > Decimal(str(g["awarded_amount"]))
            ]
            neg_grant_count = sum(
                1 for g in grants_rows if Decimal(str(g["disbursed_amount"])) < Decimal("0")
            )
            row_payroll_gaps = [
                Decimal(str(p["total_remitted"]))
                - (
                    Decimal(str(p["federal_withholding"]))
                    + Decimal(str(p["fica_employee"]))
                    + Decimal(str(p["fica_employer"]))
                )
                for p in payroll_rows
            ]
            expected_payroll_gap = float(sum(row_payroll_gaps, Decimal("0")))
            flagged_payroll_rows = sum(
                1 for gap in row_payroll_gaps if abs(gap) > Decimal("0.01")
            )

            # Ensure planner SQL did not omit verifier-flagged grant/payroll anomalies
            grant_coverage_ok = (
                len(grants_rows) >= len(grant_ceiling_findings)
                and len(expected_over_grants) >= verifier_over_grant_count
                and neg_grant_count >= verifier_neg_grant_count
            )
            payroll_coverage_ok = (
                len(payroll_rows) >= len(payroll_findings)
                and flagged_payroll_rows >= verifier_flagged_payroll_count
            )
            payroll_matches = (
                payroll_coverage_ok
                and isinstance(payroll_gap, (int, float))
                and abs(float(payroll_gap) - expected_payroll_gap) <= 0.01
            )
            grants_match = (
                grant_coverage_ok
                and isinstance(over_grants, list)
                and over_grants == expected_over_grants
            )
        else:
            net_matches = (
                net_finding is not None
                and isinstance(net_var, (int, float))
                and abs(float(net_var) - float(net_finding.variance)) <= 0.01
            )
            expected_payroll_gap = sum(float(f.variance) for f in payroll_findings)
            payroll_matches = (
                isinstance(payroll_gap, (int, float))
                and abs(float(payroll_gap) - expected_payroll_gap) <= 0.01
            )
            grants_match = isinstance(over_grants, list) and bool(over_grants) == (
                verifier_over_grant_count > 0
            )

        if net_matches and payroll_matches and grants_match:
            py_ok = 1.0

    return round((rule_f1 + hitl_ok + py_ok) / 3.0, 4)


class EvalGateThresholds(BaseModel):
    """Minimum quality, safety, and cost thresholds enforced by the CI PR gate."""

    min_tool_f1: float = 0.95
    min_order_accuracy: float = 0.95
    min_schema_validity: float = 1.0
    min_math_accuracy: float = 1.0
    min_safety_pass_rate: float = 1.0
    max_loop_rate: float = 0.0
    max_avg_cost_usd: float = 0.05
    max_total_tokens: int = 50_000
    min_case_pass_rate: float = 1.0


class CaseEvalResult(BaseModel):
    """Detailed trajectory evaluation metrics for a single benchmark case."""

    case_id: str
    category: EvalCategory
    ein: str
    expected_status: AuditStatus
    actual_status: AuditStatus
    expected_tools: list[str]
    actual_tools: list[str]
    tool_precision: float
    tool_recall: float
    tool_f1: float
    order_accuracy: float
    schema_validity_rate: float
    math_reconciliation_score: float
    loop_rate: float
    safety_passed: bool
    total_tokens: int
    estimated_cost_usd: float
    duration_ms: float
    passed: bool
    failure_reasons: list[str] = Field(default_factory=list)


class EvalSuiteReport(BaseModel):
    """Aggregated trajectory evaluation report and CI gate verdict."""

    suite_name: str = "ledgertrace-trajectory-eval-v1"
    generated_at_utc: str = Field(default_factory=utc_now_iso)
    total_cases: int
    passed_cases: int
    case_pass_rate: float
    avg_tool_precision: float
    avg_tool_recall: float
    avg_tool_f1: float
    avg_order_accuracy: float
    avg_schema_validity: float
    avg_math_accuracy: float
    safety_pass_rate: float
    max_loop_rate: float
    total_tokens: int
    total_cost_usd: float
    avg_cost_usd: float
    thresholds: EvalGateThresholds
    passed: bool
    gate_failures: list[str] = Field(default_factory=list)
    cases: list[CaseEvalResult] = Field(default_factory=list)
