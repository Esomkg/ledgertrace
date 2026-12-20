"""Trajectory evaluation harness, benchmarks, and PR regression gate for LedgerTrace."""

from ledgertrace.evals.benchmarks import EvalCase, default_benchmark_suite
from ledgertrace.evals.metrics import (
    CaseEvalResult,
    EvalGateThresholds,
    EvalSuiteReport,
    compute_loop_rate,
    compute_schema_validity_rate,
    compute_tool_sequence_metrics,
)
from ledgertrace.evals.runner import TrajectoryEvalRunner, render_eval_card_markdown

__all__ = [
    "CaseEvalResult",
    "EvalCase",
    "EvalGateThresholds",
    "EvalSuiteReport",
    "TrajectoryEvalRunner",
    "compute_loop_rate",
    "compute_schema_validity_rate",
    "compute_tool_sequence_metrics",
    "default_benchmark_suite",
    "render_eval_card_markdown",
]
