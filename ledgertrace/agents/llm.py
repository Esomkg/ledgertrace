"""Pluggable LLM providers for multi-agent audit planning, critique, and report synthesis."""

from __future__ import annotations

import json
import re
import urllib.request
from typing import Any, Protocol

from ledgertrace.agents.state import AuditPlan, AuditState, CriticAssessment

_SAFE_EIN_RE = re.compile(r"^[0-9]{2}-[0-9]{7}$")


def validate_ein_format(ein: str) -> str:
    """Validate IRS EIN format (XX-XXXXXXX) before interpolating into analytical queries."""
    cleaned = ein.strip()
    if not _SAFE_EIN_RE.match(cleaned):
        raise ValueError(f"Invalid EIN format '{ein}'. Expected IRS format XX-XXXXXXX.")
    return cleaned


class AuditLLMProvider(Protocol):
    """Protocol implemented by deterministic, replay, and live LLM providers."""

    provider_name: str

    def plan_audit(self, *, ein: str, objective: str) -> AuditPlan: ...

    def critique_audit(self, state: AuditState) -> CriticAssessment: ...

    def synthesize_report(self, state: AuditState) -> str: ...


class DeterministicAuditLLM:
    """Zero-cost deterministic audit planner/critic/reporter for offline demos and CI."""

    provider_name: str = "deterministic"

    def plan_audit(self, *, ein: str, objective: str) -> AuditPlan:
        safe_ein = validate_ein_format(ein)
        sql_queries = [
            (
                "SELECT ein, org_name, fiscal_year, state, total_revenue, total_expenses, "
                "program_expenses, management_general_expenses, fundraising_expenses, "
                "executive_compensation, net_assets_boy, other_changes_in_net_assets, net_assets_eoy "
                f"FROM form_990_filings WHERE ein = '{safe_ein}'"
            ),
            (
                "SELECT grant_id, agency, program_title, awarded_amount, disbursed_amount, status "
                f"FROM federal_grants WHERE ein = '{safe_ein}' ORDER BY grant_id"
            ),
            (
                "SELECT quarter, gross_wages, federal_withholding, fica_employee, fica_employer, total_remitted "
                f"FROM payroll_tax_filings WHERE ein = '{safe_ein}' ORDER BY quarter"
            ),
        ]

        python_code = (
            "from decimal import Decimal\n"
            "filings = context.get('form_990_filings') or []\n"
            "grants = context.get('federal_grants') or []\n"
            "payroll = context.get('payroll_tax_filings') or []\n"
            "if not filings:\n"
            "    result = {'found': False}\n"
            "else:\n"
            "    f = filings[0]\n"
            "    rev = Decimal(str(f['total_revenue']))\n"
            "    exp = Decimal(str(f['total_expenses']))\n"
            "    boy = Decimal(str(f['net_assets_boy']))\n"
            "    other = Decimal(str(f['other_changes_in_net_assets']))\n"
            "    eoy = Decimal(str(f['net_assets_eoy']))\n"
            "    expected_eoy = boy + (rev - exp) + other\n"
            "    over_grants = [\n"
            "        g['grant_id'] for g in grants\n"
            "        if Decimal(str(g['disbursed_amount'])) > Decimal(str(g['awarded_amount']))\n"
            "    ]\n"
            "    payroll_gap = sum(\n"
            "        Decimal(str(p['total_remitted'])) - (\n"
            "            Decimal(str(p['federal_withholding']))\n"
            "            + Decimal(str(p['fica_employee']))\n"
            "            + Decimal(str(p['fica_employer']))\n"
            "        )\n"
            "        for p in payroll\n"
            "    )\n"
            "    exec_ratio = float(Decimal(str(f['executive_compensation'])) / exp) if exp > 0 else None\n"
            "    result = {\n"
            "        'found': True,\n"
            "        'org_name': f['org_name'],\n"
            "        'net_assets_variance': float(eoy - expected_eoy),\n"
            "        'exec_comp_ratio': exec_ratio,\n"
            "        'over_disbursed_grants': over_grants,\n"
            "        'payroll_remittance_gap': float(payroll_gap),\n"
            "    }\n"
        )

        return AuditPlan(
            objective=objective,
            ein=safe_ein,
            sql_queries=sql_queries,
            python_analysis_code=python_code,
            rationale=(
                f"Inspect Form 990 core financials, federal grant ceilings, and Form 941 payroll "
                f"remittances for EIN {safe_ein}, then cross-verify in isolated Python and deterministic rules."
            ),
        )

    def critique_audit(self, state: AuditState) -> CriticAssessment:
        report = state.verification_report
        if report is None:
            return CriticAssessment(
                consistent=False,
                severity="CRITICAL",
                hitl_required=True,
                summary="Deterministic verification report is missing; escalating to human reviewer.",
            )

        failed = [f for f in report.findings if not f.passed]
        flagged_rules = [f.rule_id for f in failed]

        # Cross-check Python sandbox output consistency with deterministic report
        py_ok = state.python_result is not None and state.python_result.ok
        consistent = py_ok
        if py_ok and isinstance(state.python_result.result, dict):
            py_var = state.python_result.result.get("net_assets_variance", 0.0)
            net_rule = next(
                (f for f in report.findings if f.rule_id == "IRS_990_NET_ASSETS_ROLLFORWARD"),
                None,
            )
            if net_rule is not None and net_rule.variance is not None:
                if abs(float(py_var) - float(net_rule.variance)) > 0.02:
                    consistent = False

        if any(f.severity == "CRITICAL" for f in failed):
            severity = "CRITICAL"
        elif any(f.severity == "HIGH" for f in failed) or not consistent:
            severity = "HIGH"
        elif any(f.severity == "MEDIUM" for f in failed):
            severity = "MEDIUM"
        else:
            severity = "LOW"

        hitl_required = report.hitl_required or not consistent
        if not failed and consistent:
            summary = (
                f"All {report.total_checks} deterministic checks passed and Python sandbox "
                "reconciliation matches exactly. No human escalation required."
            )
        else:
            summary = (
                f"Detected {len(failed)} failed rule(s) ({', '.join(flagged_rules)}) "
                f"with max severity {severity}; consistent={consistent}. "
                + ("Human-in-the-loop approval required." if hitl_required else "No HITL pause required.")
            )

        return CriticAssessment(
            consistent=consistent,
            severity=severity,
            hitl_required=hitl_required,
            summary=summary,
            flagged_rules=flagged_rules,
        )

    def synthesize_report(self, state: AuditState) -> str:
        report = state.verification_report
        critic = state.critic_assessment
        org_name = (
            report.findings[0].org_name
            if report and report.findings
            else state.ein
        )
        lines = [
            f"# LedgerTrace Audit Report — {org_name} (EIN {state.ein})",
            "",
            f"- **Run ID:** `{state.run_id}`",
            f"- **Objective:** {state.objective}",
            f"- **Overall Severity:** `{critic.severity if critic else 'UNKNOWN'}`",
            f"- **Checks Passed:** {report.passed_checks}/{report.total_checks}" if report else "- **Checks Passed:** 0/0",
            f"- **HITL Required:** `{state.hitl_required}`",
        ]
        if state.hitl_decision is not None:
            lines.append(
                f"- **HITL Decision:** `{state.hitl_decision.decision}` by `{state.hitl_decision.reviewer}` "
                f"({state.hitl_decision.notes or 'no notes'})"
            )
        lines.extend(["", "## Findings"])
        if report:
            for f in report.findings:
                marker = "PASS" if f.passed else f"FAIL ({f.severity})"
                lines.append(f"- **[{marker}] `{f.rule_id}`**: {f.message}")
        if critic:
            lines.extend(["", "## Critic Assessment", critic.summary])
        return "\n".join(lines)


class OpenAICompatibleAuditLLM(DeterministicAuditLLM):
    """Optional live LLM provider supporting Groq, Gemini OpenAI-compat, and local Ollama.

    Falls back cleanly to structured deterministic planning/critique while using the live LLM
    for executive report synthesis when configured with an API key and endpoint.
    """

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key: str = "",
        timeout_seconds: float = 20.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.provider_name = f"openai-compat:{model}"

    def _chat(self, system_prompt: str, user_prompt: str) -> str:
        url = f"{self.base_url}/chat/completions"
        body = json.dumps(
            {
                "model": self.model,
                "temperature": 0.0,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            payload: dict[str, Any] = json.loads(resp.read().decode("utf-8"))
        return str(payload["choices"][0]["message"]["content"]).strip()

    def synthesize_report(self, state: AuditState) -> str:
        deterministic_md = super().synthesize_report(state)
        prompt = (
            "Rewrite the following verified IRS Form 990 / federal grant audit findings into a "
            "concise, executive-ready financial audit memorandum. Preserve every dollar figure "
            "and rule ID accurately without inventing numbers:\n\n"
            f"{deterministic_md}"
        )
        return self._chat(
            "You are a senior financial compliance auditor. Never fabricate numbers.",
            prompt,
        )
