"""Tests for deterministic IRS Form 990, federal grant, and Form 941 payroll verifiers."""

from __future__ import annotations

from pathlib import Path

import pytest

from ledgertrace.data.filings import seed_filings_database
from ledgertrace.verifiers.tax_rules import run_deterministic_audit


@pytest.fixture()
def seeded_db(tmp_path: Path) -> Path:
    db = tmp_path / "filings.duckdb"
    seed_filings_database(db)
    return db


@pytest.mark.parametrize("clean_ein", ["13-1624100", "52-0891402", "94-3108875"])
def test_clean_organizations_pass_all_deterministic_checks(
    seeded_db: Path, clean_ein: str
) -> None:
    report = run_deterministic_audit(seeded_db, ein=clean_ein)
    assert report.failed_checks == 0
    assert report.hitl_required is False
    assert report.passed_checks == report.total_checks
    assert report.total_checks >= 7


def test_midwest_housing_catches_net_assets_and_grant_overdisbursement(seeded_db: Path) -> None:
    report = run_deterministic_audit(seeded_db, ein="36-4419208")
    assert report.hitl_required is True
    failed = {f.rule_id: f for f in report.findings if not f.passed}

    assert "IRS_990_NET_ASSETS_ROLLFORWARD" in failed
    assert failed["IRS_990_NET_ASSETS_ROLLFORWARD"].severity == "CRITICAL"
    assert failed["IRS_990_NET_ASSETS_ROLLFORWARD"].variance == pytest.approx(1_450_000.00)

    assert "FED_GRANT_AWARD_CEILING" in failed
    assert failed["FED_GRANT_AWARD_CEILING"].severity == "CRITICAL"
    assert failed["FED_GRANT_AWARD_CEILING"].variance == pytest.approx(350_000.00)


def test_gulf_coast_catches_exec_comp_overhead_and_payroll_underremittance(seeded_db: Path) -> None:
    report = run_deterministic_audit(seeded_db, ein="75-2901144")
    assert report.hitl_required is True
    failed = {f.rule_id: f for f in report.findings if not f.passed}

    assert "IRS_990_EXEC_COMP_RATIO" in failed
    assert failed["IRS_990_EXEC_COMP_RATIO"].severity == "HIGH"
    assert failed["IRS_990_EXEC_COMP_RATIO"].requires_hitl is True

    assert "IRS_990_OVERHEAD_RATIO" in failed
    assert failed["IRS_990_OVERHEAD_RATIO"].severity == "MEDIUM"

    assert "IRS_941_PAYROLL_REMITTANCE" in failed
    assert failed["IRS_941_PAYROLL_REMITTANCE"].severity == "CRITICAL"
    assert failed["IRS_941_PAYROLL_REMITTANCE"].variance == pytest.approx(-185_000.00)


def test_unknown_ein_raises_value_error(seeded_db: Path) -> None:
    with pytest.raises(ValueError, match="No Form 990 filing found"):
        run_deterministic_audit(seeded_db, ein="99-9999999")
