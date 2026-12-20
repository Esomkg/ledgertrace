"""OpenTelemetry tracing, CloudWatch EMF metrics, and automated failure clustering."""

from ledgertrace.observability.clustering import (
    FailureCategory,
    FailureCluster,
    FailureInstance,
    FailureTriageReport,
    classify_failure,
    cluster_failures,
    extract_failures_from_eval_report,
    extract_failures_from_states,
    normalize_error_signature,
    render_triage_markdown,
)
from ledgertrace.observability.tracing import (
    AuditTracer,
    JsonlSpanExporter,
    SpanEventRecord,
    SpanRecord,
    TraceSummary,
    build_emf_audit_metric,
    load_spans_jsonl,
    summarize_traces,
)

__all__ = [
    "AuditTracer",
    "FailureCategory",
    "FailureCluster",
    "FailureInstance",
    "FailureTriageReport",
    "JsonlSpanExporter",
    "SpanEventRecord",
    "SpanRecord",
    "TraceSummary",
    "build_emf_audit_metric",
    "classify_failure",
    "cluster_failures",
    "extract_failures_from_eval_report",
    "extract_failures_from_states",
    "load_spans_jsonl",
    "normalize_error_signature",
    "render_triage_markdown",
    "summarize_traces",
]
