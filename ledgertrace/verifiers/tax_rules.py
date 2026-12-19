"""Deterministic IRS Form 990, federal grant, and payroll tax compliance verifiers."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any

import duckdb

from ledgertrace.schemas import AuditVerificationReport, VerificationFinding

MONEY_TOLERANCE = Decimal("0.01")
EXEC_COMP_RATIO_LIMIT = Decimal("0.15")
OVERHEAD_RATIO_LIMIT = Decimal("0.35")


def _d(val: Any) -> Decimal:
    return Decimal(str(val)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def verify_net_assets_rollforward(filing: dict[str, Any]) -> VerificationFinding:
    """IRS Form 990 Part I / Part XI: BOY net assets + surplus/deficit + other changes == EOY net assets."""
    boy = _d(filing["net_assets_boy"])
    surplus = _d(filing["total_revenue"]) - _d(filing["total_expenses"])
    other = _d(filing["other_changes_in_net_assets"])
    expected_eoy = boy + surplus + other
    actual_eoy = _d(filing["net_assets_eoy"])
    variance = actual_eoy - expected_eoy
    passed = abs(variance) <= MONEY_TOLERANCE

    return VerificationFinding(
        rule_id="IRS_990_NET_ASSETS_ROLLFORWARD",
        rule_name="Form 990 Net Assets Rollforward Reconciliation",
        ein=filing["ein"],
        org_name=filing["org_name"],
        fiscal_year=int(filing["fiscal_year"]),
        passed=passed,
        severity="PASS" if passed else "CRITICAL",
        expected_value=float(expected_eoy),
        actual_value=float(actual_eoy),
        variance=float(variance),
        message=(
            "Net assets rollforward reconciles exactly."
            if passed
            else f"Net assets EOY variance of ${variance:,.2f} (expected ${expected_eoy:,.2f}, reported ${actual_eoy:,.2f})."
        ),
        requires_hitl=not passed,
    )


def verify_revenue_identity(filing: dict[str, Any]) -> VerificationFinding:
    """IRS Form 990 Part VIII: sum of revenue components must equal total_revenue."""
    expected = (
        _d(filing["contributions_grants"])
        + _d(filing["program_service_revenue"])
        + _d(filing["investment_income"])
        + _d(filing["other_revenue"])
    )
    actual = _d(filing["total_revenue"])
    variance = actual - expected
    passed = abs(variance) <= MONEY_TOLERANCE

    return VerificationFinding(
        rule_id="IRS_990_REVENUE_IDENTITY",
        rule_name="Form 990 Part VIII Revenue Breakdown Identity",
        ein=filing["ein"],
        org_name=filing["org_name"],
        fiscal_year=int(filing["fiscal_year"]),
        passed=passed,
        severity="PASS" if passed else "HIGH",
        expected_value=float(expected),
        actual_value=float(actual),
        variance=float(variance),
        message=(
            "Revenue breakdown sums to total revenue."
            if passed
            else f"Total revenue variance of ${variance:,.2f} vs component sum."
        ),
        requires_hitl=not passed,
    )


def verify_functional_expenses(filing: dict[str, Any]) -> list[VerificationFinding]:
    """IRS Form 990 Part IX: functional expense sum identity and overhead ratio check."""
    prog = _d(filing["program_expenses"])
    mgmt = _d(filing["management_general_expenses"])
    fund = _d(filing["fundraising_expenses"])
    expected_total = prog + mgmt + fund
    actual_total = _d(filing["total_expenses"])
    variance = actual_total - expected_total
    sum_passed = abs(variance) <= MONEY_TOLERANCE

    findings = [
        VerificationFinding(
            rule_id="IRS_990_EXPENSE_IDENTITY",
            rule_name="Form 990 Part IX Functional Expense Identity",
            ein=filing["ein"],
            org_name=filing["org_name"],
            fiscal_year=int(filing["fiscal_year"]),
            passed=sum_passed,
            severity="PASS" if sum_passed else "HIGH",
            expected_value=float(expected_total),
            actual_value=float(actual_total),
            variance=float(variance),
            message=(
                "Functional expenses sum to total expenses."
                if sum_passed
                else f"Total expense variance of ${variance:,.2f} vs functional breakdown."
            ),
            requires_hitl=not sum_passed,
        )
    ]

    if actual_total > 0:
        exact_overhead_ratio = (mgmt + fund) / actual_total
        overhead_ok = (mgmt + fund) <= OVERHEAD_RATIO_LIMIT * actual_total
        overhead_display = exact_overhead_ratio.quantize(
            Decimal("0.0001"), rounding=ROUND_HALF_UP
        )
        findings.append(
            VerificationFinding(
                rule_id="IRS_990_OVERHEAD_RATIO",
                rule_name="Nonprofit Overhead Expense Ratio Check (<= 35%)",
                ein=filing["ein"],
                org_name=filing["org_name"],
                fiscal_year=int(filing["fiscal_year"]),
                passed=overhead_ok,
                severity="PASS" if overhead_ok else "MEDIUM",
                expected_value=float(OVERHEAD_RATIO_LIMIT),
                actual_value=float(exact_overhead_ratio),
                variance=float(exact_overhead_ratio - OVERHEAD_RATIO_LIMIT),
                message=(
                    f"Overhead ratio is {overhead_display:.2%}, within 35.00% threshold."
                    if overhead_ok
                    else f"Overhead ratio is {exact_overhead_ratio:.4%}, exceeding 35.00% threshold."
                ),
                requires_hitl=False,
            )
        )

    return findings


def verify_executive_compensation_ratio(filing: dict[str, Any]) -> VerificationFinding:
    """Flag excessive executive compensation exceeding 15% of total expenses."""
    exec_comp = _d(filing["executive_compensation"])
    total_exp = _d(filing["total_expenses"])

    if total_exp <= 0:
        passed = exec_comp <= 0
        return VerificationFinding(
            rule_id="IRS_990_EXEC_COMP_RATIO",
            rule_name="Executive Compensation Reasonableness Check (<= 15%)",
            ein=filing["ein"],
            org_name=filing["org_name"],
            fiscal_year=int(filing["fiscal_year"]),
            passed=passed,
            severity="PASS" if passed else "HIGH",
            expected_value=float(EXEC_COMP_RATIO_LIMIT),
            actual_value=0.0 if passed else None,
            variance=None,
            message=(
                "No executive compensation or expenses reported."
                if passed
                else f"Positive executive compensation (${exec_comp:,.2f}) reported with non-positive total expenses (${total_exp:,.2f})."
            ),
            requires_hitl=not passed,
        )

    exact_ratio = exec_comp / total_exp
    passed = exec_comp <= EXEC_COMP_RATIO_LIMIT * total_exp
    display_ratio = exact_ratio.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)

    return VerificationFinding(
        rule_id="IRS_990_EXEC_COMP_RATIO",
        rule_name="Executive Compensation Reasonableness Check (<= 15%)",
        ein=filing["ein"],
        org_name=filing["org_name"],
        fiscal_year=int(filing["fiscal_year"]),
        passed=passed,
        severity="PASS" if passed else "HIGH",
        expected_value=float(EXEC_COMP_RATIO_LIMIT),
        actual_value=float(exact_ratio),
        variance=float(exact_ratio - EXEC_COMP_RATIO_LIMIT),
        message=(
            f"Executive compensation ratio is {display_ratio:.2%}, within 15.00% threshold."
            if passed
            else f"Executive compensation ratio is {exact_ratio:.4%} (${exec_comp:,.2f} / ${total_exp:,.2f}), exceeding 15.00% threshold."
        ),
        requires_hitl=not passed,
    )


def verify_federal_grants(
    filing: dict[str, Any],
    grants: list[dict[str, Any]],
) -> list[VerificationFinding]:
    """Verify federal grant award ceilings and contributions reconciliation."""
    findings: list[VerificationFinding] = []
    total_disbursed = Decimal("0.00")

    for grant in grants:
        awarded = _d(grant["awarded_amount"])
        disbursed = _d(grant["disbursed_amount"])
        total_disbursed += disbursed
        over = disbursed - awarded
        passed = Decimal("0.00") <= disbursed <= awarded
        findings.append(
            VerificationFinding(
                rule_id="FED_GRANT_AWARD_CEILING",
                rule_name=f"Federal Grant Award Ceiling ({grant['grant_id']})",
                ein=filing["ein"],
                org_name=filing["org_name"],
                fiscal_year=int(filing["fiscal_year"]),
                passed=passed,
                severity="PASS" if passed else "CRITICAL",
                expected_value=float(awarded),
                actual_value=float(disbursed),
                variance=float(over),
                message=(
                    f"Grant {grant['grant_id']} ({grant['agency']}) disbursed ${disbursed:,.2f} within ${awarded:,.2f} award."
                    if passed
                    else f"Grant {grant['grant_id']} ({grant['agency']}) over-disbursed by ${over:,.2f} (disbursed ${disbursed:,.2f} vs awarded ${awarded:,.2f})."
                ),
                requires_hitl=not passed,
            )
        )

    reported_contrib = _d(filing["contributions_grants"])
    reconciled = total_disbursed <= reported_contrib + MONEY_TOLERANCE
    findings.append(
        VerificationFinding(
            rule_id="FED_GRANT_CONTRIB_COVERAGE",
            rule_name="Federal Grants vs Form 990 Contributions Coverage",
            ein=filing["ein"],
            org_name=filing["org_name"],
            fiscal_year=int(filing["fiscal_year"]),
            passed=reconciled,
            severity="PASS" if reconciled else "CRITICAL",
            expected_value=float(total_disbursed),
            actual_value=float(reported_contrib),
            variance=float(reported_contrib - total_disbursed),
            message=(
                f"Reported contributions/grants (${reported_contrib:,.2f}) cover federal disbursements (${total_disbursed:,.2f})."
                if reconciled
                else f"Federal disbursements (${total_disbursed:,.2f}) exceed reported Form 990 contributions (${reported_contrib:,.2f})."
            ),
            requires_hitl=not reconciled,
        )
    )
    return findings


def verify_payroll_tax_filings(
    filing: dict[str, Any],
    payroll_rows: list[dict[str, Any]],
) -> list[VerificationFinding]:
    """Verify IRS Form 941 payroll tax remittance equals federal withholding + employee/employer FICA."""
    findings: list[VerificationFinding] = []
    for row in payroll_rows:
        expected_remit = (
            _d(row["federal_withholding"])
            + _d(row["fica_employee"])
            + _d(row["fica_employer"])
        )
        actual_remit = _d(row["total_remitted"])
        variance = actual_remit - expected_remit
        passed = abs(variance) <= MONEY_TOLERANCE
        findings.append(
            VerificationFinding(
                rule_id="IRS_941_PAYROLL_REMITTANCE",
                rule_name=f"Form 941 Payroll Tax Remittance ({row['quarter']})",
                ein=filing["ein"],
                org_name=filing["org_name"],
                fiscal_year=int(filing["fiscal_year"]),
                passed=passed,
                severity="PASS" if passed else "CRITICAL",
                expected_value=float(expected_remit),
                actual_value=float(actual_remit),
                variance=float(variance),
                message=(
                    f"{row['quarter']} payroll taxes remitted in full (${actual_remit:,.2f})."
                    if passed
                    else f"{row['quarter']} payroll tax variance of ${variance:,.2f} (expected ${expected_remit:,.2f}, remitted ${actual_remit:,.2f})."
                ),
                requires_hitl=not passed,
            )
        )
    return findings


def run_deterministic_audit(
    db_path: Path,
    *,
    ein: str | None = None,
) -> AuditVerificationReport:
    """Execute all deterministic Form 990, federal grant, and payroll tax verifiers."""
    with duckdb.connect(str(db_path), read_only=True) as conn:
        if ein:
            filing_cursor = conn.execute(
                "SELECT * FROM form_990_filings WHERE ein = ? ORDER BY ein, fiscal_year",
                [ein],
            )
        else:
            filing_cursor = conn.execute(
                "SELECT * FROM form_990_filings ORDER BY ein, fiscal_year"
            )
        filing_cols = [d[0] for d in filing_cursor.description]
        filings = [dict(zip(filing_cols, r, strict=False)) for r in filing_cursor.fetchall()]

        if ein and not filings:
            raise ValueError(f"No Form 990 filing found for EIN '{ein}'.")

        findings: list[VerificationFinding] = []
        for filing in filings:
            f_ein = filing["ein"]
            f_year = filing["fiscal_year"]

            grant_cur = conn.execute(
                "SELECT * FROM federal_grants WHERE ein = ? AND fiscal_year = ? ORDER BY grant_id",
                [f_ein, f_year],
            )
            grant_cols = [d[0] for d in grant_cur.description]
            grants = [dict(zip(grant_cols, r, strict=False)) for r in grant_cur.fetchall()]

            pay_cur = conn.execute(
                "SELECT * FROM payroll_tax_filings WHERE ein = ? AND fiscal_year = ? ORDER BY quarter",
                [f_ein, f_year],
            )
            pay_cols = [d[0] for d in pay_cur.description]
            payroll_rows = [dict(zip(pay_cols, r, strict=False)) for r in pay_cur.fetchall()]

            findings.append(verify_net_assets_rollforward(filing))
            findings.append(verify_revenue_identity(filing))
            findings.extend(verify_functional_expenses(filing))
            findings.append(verify_executive_compensation_ratio(filing))
            findings.extend(verify_federal_grants(filing, grants))
            findings.extend(verify_payroll_tax_filings(filing, payroll_rows))

    passed_checks = sum(1 for f in findings if f.passed)
    failed_checks = len(findings) - passed_checks
    hitl_required = any(f.requires_hitl for f in findings)

    return AuditVerificationReport(
        ein=ein,
        total_checks=len(findings),
        passed_checks=passed_checks,
        failed_checks=failed_checks,
        hitl_required=hitl_required,
        findings=findings,
    )
