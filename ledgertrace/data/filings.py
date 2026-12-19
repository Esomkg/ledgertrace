"""Seed and load realistic IRS Form 990, federal grant, and payroll tax ledgers into DuckDB."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import duckdb

FORM_990_SEED_ROWS: list[tuple[Any, ...]] = [
    # Clean org 1: Civic Health Foundation (NY)
    (
        "13-1624100",
        "Civic Health Foundation",
        2024,
        "NY",
        "E20",
        8_400_000.00,   # contributions_grants
        3_250_000.00,   # program_service_revenue
        410_000.00,     # investment_income
        90_000.00,      # other_revenue
        12_150_000.00,  # total_revenue (exact sum)
        9_350_000.00,   # program_expenses (82.0%)
        1_420_000.00,   # management_general_expenses
        630_000.00,     # fundraising_expenses
        11_400_000.00,  # total_expenses (exact sum)
        680_000.00,     # executive_compensation (5.96%)
        14_200_000.00,  # net_assets_boy
        125_000.00,     # other_changes_in_net_assets
        15_075_000.00,  # net_assets_eoy (14.2M + 750k + 125k = 15.075M)
    ),
    # Clean org 2: National Clean Water Institute (DC)
    (
        "52-0891402",
        "National Clean Water Institute",
        2024,
        "DC",
        "C32",
        6_100_000.00,
        1_900_000.00,
        215_000.00,
        35_000.00,
        8_250_000.00,
        6_400_000.00,
        1_050_000.00,
        450_000.00,
        7_900_000.00,
        520_000.00,
        9_600_000.00,
        -40_000.00,
        9_910_000.00,
    ),
    # Clean org 3: Pacific STEM Education Trust (CA)
    (
        "94-3108875",
        "Pacific STEM Education Trust",
        2024,
        "CA",
        "B82",
        4_750_000.00,
        2_150_000.00,
        320_000.00,
        80_000.00,
        7_300_000.00,
        5_620_000.00,
        880_000.00,
        400_000.00,
        6_900_000.00,
        490_000.00,
        11_100_000.00,
        0.00,
        11_500_000.00,
    ),
    # Anomalous org 4: Midwest Housing & Renewal Alliance (IL)
    # Planted anomalies:
    # - Net assets EOY overstated by $1,450,000.00 (expected 8,250,000.00, reported 9,700,000.00)
    # - Over-disbursed HUD federal grant (+$350,000 over award cap)
    (
        "36-4419208",
        "Midwest Housing & Renewal Alliance",
        2024,
        "IL",
        "L20",
        5_800_000.00,
        1_400_000.00,
        120_000.00,
        80_000.00,
        7_400_000.00,
        5_550_000.00,
        1_100_000.00,
        500_000.00,
        7_150_000.00,
        610_000.00,
        8_000_000.00,
        0.00,
        9_700_000.00,   # Overstated by $1,450,000.00
    ),
    # Anomalous org 5: Gulf Coast Workforce Initiative (TX)
    # Planted anomalies:
    # - Executive compensation ratio = 1,960,000 / 8,750,000 = 22.4% (> 15% IRS reasonableness flag)
    # - Overhead ratio = (2,350,000 + 1,250,000) / 8,750,000 = 41.14% (> 35% threshold)
    # - Q4 payroll tax under-remittance ($185,000 shortfall)
    (
        "75-2901144",
        "Gulf Coast Workforce Initiative",
        2024,
        "TX",
        "J20",
        6_500_000.00,
        2_400_000.00,
        150_000.00,
        100_000.00,
        9_150_000.00,
        5_150_000.00,
        2_350_000.00,
        1_250_000.00,
        8_750_000.00,
        1_960_000.00,   # 22.4% executive compensation ratio
        6_200_000.00,
        0.00,
        6_600_000.00,
    ),
]

FEDERAL_GRANTS_SEED_ROWS: list[tuple[Any, ...]] = [
    ("GR-2024-HHS-101", "13-1624100", 2024, "HHS", "Community Primary Care Expansion", 4_500_000.00, 4_200_000.00, "ACTIVE"),
    ("GR-2024-CDC-204", "13-1624100", 2024, "CDC", "Preventive Screening Network", 2_000_000.00, 1_950_000.00, "ACTIVE"),
    ("GR-2024-EPA-309", "52-0891402", 2024, "EPA", "Watershed Remediation Program", 3_800_000.00, 3_600_000.00, "ACTIVE"),
    ("GR-2024-NSF-415", "94-3108875", 2024, "NSF", "Rural STEM Teacher Fellowships", 2_750_000.00, 2_750_000.00, "CLOSED"),
    ("GR-2024-HUD-882", "36-4419208", 2024, "HUD", "Affordable Housing Rehabilitation", 2_000_000.00, 2_350_000.00, "FLAGGED"),
    ("GR-2024-HUD-883", "36-4419208", 2024, "HUD", "Emergency Rental Assistance", 1_500_000.00, 1_450_000.00, "ACTIVE"),
    ("GR-2024-DOL-512", "75-2901144", 2024, "DOL", "Apprenticeship & Retraining Grant", 3_900_000.00, 3_800_000.00, "ACTIVE"),
]

PAYROLL_TAX_SEED_ROWS: list[tuple[Any, ...]] = [
    ("13-1624100", 2024, "Q4", 1_500_000.00, 270_000.00, 114_750.00, 114_750.00, 499_500.00),
    ("52-0891402", 2024, "Q4", 1_000_000.00, 180_000.00, 76_500.00, 76_500.00, 333_000.00),
    ("94-3108875", 2024, "Q4", 850_000.00, 153_000.00, 65_025.00, 65_025.00, 283_050.00),
    ("36-4419208", 2024, "Q4", 900_000.00, 162_000.00, 68_850.00, 68_850.00, 299_700.00),
    # Planted $185,000 payroll tax under-remittance (expected 599,400.00, remitted 414,400.00)
    ("75-2901144", 2024, "Q4", 1_800_000.00, 324_000.00, 137_700.00, 137_700.00, 414_400.00),
]


def seed_filings_database(db_path: Path) -> dict[str, int]:
    """Create or replace the DuckDB financial/tax filing ledger tables atomically."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with duckdb.connect(str(db_path)) as conn:
        conn.execute("BEGIN TRANSACTION")
        try:
            conn.execute(
                """
                CREATE OR REPLACE TABLE form_990_filings (
                    ein VARCHAR PRIMARY KEY,
                    org_name VARCHAR NOT NULL,
                    fiscal_year INTEGER NOT NULL,
                    state VARCHAR NOT NULL,
                    ntee_code VARCHAR NOT NULL,
                    contributions_grants DOUBLE NOT NULL,
                    program_service_revenue DOUBLE NOT NULL,
                    investment_income DOUBLE NOT NULL,
                    other_revenue DOUBLE NOT NULL,
                    total_revenue DOUBLE NOT NULL,
                    program_expenses DOUBLE NOT NULL,
                    management_general_expenses DOUBLE NOT NULL,
                    fundraising_expenses DOUBLE NOT NULL,
                    total_expenses DOUBLE NOT NULL,
                    executive_compensation DOUBLE NOT NULL,
                    net_assets_boy DOUBLE NOT NULL,
                    other_changes_in_net_assets DOUBLE NOT NULL,
                    net_assets_eoy DOUBLE NOT NULL
                )
                """
            )
            conn.executemany(
                """
                INSERT INTO form_990_filings VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                FORM_990_SEED_ROWS,
            )

            conn.execute(
                """
                CREATE OR REPLACE TABLE federal_grants (
                    grant_id VARCHAR PRIMARY KEY,
                    ein VARCHAR NOT NULL,
                    fiscal_year INTEGER NOT NULL,
                    agency VARCHAR NOT NULL,
                    program_title VARCHAR NOT NULL,
                    awarded_amount DOUBLE NOT NULL,
                    disbursed_amount DOUBLE NOT NULL,
                    status VARCHAR NOT NULL
                )
                """
            )
            conn.executemany(
                "INSERT INTO federal_grants VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                FEDERAL_GRANTS_SEED_ROWS,
            )

            conn.execute(
                """
                CREATE OR REPLACE TABLE payroll_tax_filings (
                    ein VARCHAR NOT NULL,
                    fiscal_year INTEGER NOT NULL,
                    quarter VARCHAR NOT NULL,
                    gross_wages DOUBLE NOT NULL,
                    federal_withholding DOUBLE NOT NULL,
                    fica_employee DOUBLE NOT NULL,
                    fica_employer DOUBLE NOT NULL,
                    total_remitted DOUBLE NOT NULL,
                    PRIMARY KEY (ein, fiscal_year, quarter)
                )
                """
            )
            conn.executemany(
                "INSERT INTO payroll_tax_filings VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                PAYROLL_TAX_SEED_ROWS,
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    return {
        "form_990_filings": len(FORM_990_SEED_ROWS),
        "federal_grants": len(FEDERAL_GRANTS_SEED_ROWS),
        "payroll_tax_filings": len(PAYROLL_TAX_SEED_ROWS),
    }
