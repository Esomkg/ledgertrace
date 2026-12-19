"""Typed schemas for financial filings, sandbox results, and deterministic verifiers."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class SqlSandboxResult(BaseModel):
    """Structured output from a read-only DuckDB SQL query."""

    ok: bool
    query: str
    columns: list[str] = Field(default_factory=list)
    rows: list[dict[str, Any]] = Field(default_factory=list)
    row_count: int = 0
    truncated: bool = False
    duration_ms: float = 0.0
    error: str | None = None
    blocked_reason: str | None = None


class PythonSandboxResult(BaseModel):
    """Structured output from an isolated Python sandbox execution."""

    ok: bool
    stdout: str = ""
    stderr: str = ""
    result: Any = None
    duration_ms: float = 0.0
    timed_out: bool = False
    error: str | None = None
    blocked_reason: str | None = None


Severity = Literal["PASS", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


class VerificationFinding(BaseModel):
    """Single deterministic financial/tax compliance rule check result."""

    rule_id: str
    rule_name: str
    ein: str
    org_name: str
    fiscal_year: int
    passed: bool
    severity: Severity
    expected_value: float | None = None
    actual_value: float | None = None
    variance: float | None = None
    message: str
    requires_hitl: bool = False


class AuditVerificationReport(BaseModel):
    """Aggregated deterministic verification report across one or more filings."""

    ein: str | None = None
    total_checks: int
    passed_checks: int
    failed_checks: int
    hitl_required: bool
    findings: list[VerificationFinding] = Field(default_factory=list)
