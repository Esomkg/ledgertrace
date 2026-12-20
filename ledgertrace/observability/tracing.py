"""OpenTelemetry tracing, JSONL span export, and AWS CloudWatch EMF metrics for LedgerTrace."""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.trace import Span, Status, StatusCode, format_span_id, format_trace_id
from pydantic import BaseModel, Field

from ledgertrace.agents.state import AuditState

logger = logging.getLogger(__name__)


def _sanitize_attr_value(value: Any) -> Any:
    """Convert OpenTelemetry attribute values into JSON-serializable primitives."""
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [_sanitize_attr_value(item) for item in value]
    return str(value)


class SpanEventRecord(BaseModel):
    """Serializable representation of an OpenTelemetry span event."""

    name: str
    timestamp_ns: int
    attributes: dict[str, Any] = Field(default_factory=dict)


class SpanRecord(BaseModel):
    """Serializable OpenTelemetry span exported for local/S3 archival and inspection."""

    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    name: str
    status: str = "UNSET"
    status_description: str | None = None
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    attributes: dict[str, Any] = Field(default_factory=dict)
    events: list[SpanEventRecord] = Field(default_factory=list)
    resource: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def from_readable_span(cls, span: ReadableSpan) -> SpanRecord:
        ctx = span.get_span_context()
        parent = span.parent
        start_ns = int(span.start_time or 0)
        end_ns = int(span.end_time or start_ns)
        duration_ms = round(max(0, end_ns - start_ns) / 1_000_000.0, 3)

        attrs = {
            str(k): _sanitize_attr_value(v) for k, v in (span.attributes or {}).items()
        }
        events = [
            SpanEventRecord(
                name=ev.name,
                timestamp_ns=int(ev.timestamp),
                attributes={
                    str(k): _sanitize_attr_value(v) for k, v in (ev.attributes or {}).items()
                },
            )
            for ev in (span.events or ())
        ]
        res_attrs = (
            {str(k): _sanitize_attr_value(v) for k, v in span.resource.attributes.items()}
            if span.resource is not None
            else {}
        )
        return cls(
            trace_id=format_trace_id(ctx.trace_id),
            span_id=format_span_id(ctx.span_id),
            parent_span_id=format_span_id(parent.span_id) if parent is not None else None,
            name=span.name,
            status=span.status.status_code.name,
            status_description=span.status.description or None,
            start_time_ns=start_ns,
            end_time_ns=end_ns,
            duration_ms=duration_ms,
            attributes=attrs,
            events=events,
            resource=res_attrs,
        )


class TraceSummary(BaseModel):
    """Aggregated view of one OpenTelemetry trace across root, node, and tool spans."""

    trace_id: str
    run_id: str | None = None
    ein: str | None = None
    status: str = "UNKNOWN"
    span_count: int = 0
    error_span_count: int = 0
    total_duration_ms: float = 0.0
    node_durations_ms: dict[str, float] = Field(default_factory=dict)
    tool_calls: int = 0


def _append_private_lines(path: Path, lines: Sequence[str]) -> None:
    """Append lines to a file created and maintained with owner-only (0600) permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    fh = None
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, "a", encoding="utf-8")
    except BaseException:
        if fh is None:
            os.close(fd)
        raise
    with fh:
        for line in lines:
            fh.write(line + "\n")
        fh.flush()


class JsonlSpanExporter(SpanExporter):
    """OpenTelemetry SpanExporter that optionally stores spans in memory and/or appends to JSONL."""

    def __init__(
        self,
        output_path: Path | None = None,
        *,
        retain_in_memory: bool = True,
    ) -> None:
        self.output_path = Path(output_path) if output_path is not None else None
        self.retain_in_memory = retain_in_memory
        self._lock = threading.Lock()
        self._records: list[SpanRecord] = []

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        if not self.retain_in_memory and self.output_path is None:
            return SpanExportResult.SUCCESS
        records = [SpanRecord.from_readable_span(span) for span in spans]
        with self._lock:
            if self.retain_in_memory:
                self._records.extend(records)
            if self.output_path is not None:
                try:
                    _append_private_lines(
                        self.output_path,
                        [record.model_dump_json() for record in records],
                    )
                except OSError as exc:
                    logger.warning("Failed to export OTel spans to %s: %s", self.output_path, exc)
                    return SpanExportResult.FAILURE
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        return None

    def force_flush(self, timeout_millis: int = 30_000) -> bool:
        return True

    def records(self) -> list[SpanRecord]:
        with self._lock:
            return list(self._records)


def load_spans_jsonl(path: Path) -> list[SpanRecord]:
    """Load exported OpenTelemetry SpanRecords from a JSONL file."""
    if not path.exists():
        return []
    records: list[SpanRecord] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            records.append(SpanRecord.model_validate_json(stripped))
    return records


def summarize_traces(spans: Sequence[SpanRecord]) -> list[TraceSummary]:
    """Aggregate individual spans into per-trace execution summaries."""
    grouped: dict[str, list[SpanRecord]] = {}
    for span in spans:
        grouped.setdefault(span.trace_id, []).append(span)

    summaries: list[TraceSummary] = []
    for trace_id, group in grouped.items():
        root = next((s for s in group if s.parent_span_id is None), group[0])
        run_id = root.attributes.get("audit.run_id")
        ein = root.attributes.get("audit.ein")
        status = str(root.attributes.get("audit.status", root.status))
        node_durations: dict[str, float] = {}
        tool_calls = 0
        error_spans = 0

        for span in group:
            if span.status == "ERROR":
                error_spans += 1
            if span.name.startswith("audit.node."):
                node_name = str(span.attributes.get("audit.node", span.name.removeprefix("audit.node.")))
                node_durations[node_name] = round(
                    node_durations.get(node_name, 0.0) + span.duration_ms, 3
                )
            elif span.name.startswith("audit.tool."):
                tool_calls += 1

        summaries.append(
            TraceSummary(
                trace_id=trace_id,
                run_id=str(run_id) if run_id is not None else None,
                ein=str(ein) if ein is not None else None,
                status=status,
                span_count=len(group),
                error_span_count=error_spans,
                total_duration_ms=root.duration_ms,
                node_durations_ms=node_durations,
                tool_calls=tool_calls,
            )
        )
    return summaries


def build_emf_audit_metric(
    state: AuditState,
    *,
    duration_ms: float,
    environment: str = "dev",
    namespace: str = "LedgerTrace/AgentOps",
) -> dict[str, Any]:
    """Build an AWS CloudWatch Embedded Metric Format (EMF) payload for an audit run."""
    budget = state.budget_snapshot or {}
    total_tokens = int(budget.get("total_tokens", 0) or 0)
    estimated_cost = float(budget.get("estimated_cost_usd", 0.0) or 0.0)
    pii_count = sum(state.pii_redactions.values())

    return {
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [
                {
                    "Namespace": namespace,
                    "Dimensions": [["Environment", "Status"]],
                    "Metrics": [
                        {"Name": "AuditDurationMs", "Unit": "Milliseconds"},
                        {"Name": "AuditTokens", "Unit": "Count"},
                        {"Name": "AuditEstimatedCostUsd", "Unit": "None"},
                        {"Name": "AuditToolCalls", "Unit": "Count"},
                        {"Name": "AuditFailed", "Unit": "Count"},
                        {"Name": "AuditHitlPaused", "Unit": "Count"},
                        {"Name": "GuardrailEvents", "Unit": "Count"},
                        {"Name": "PiiRedactions", "Unit": "Count"},
                    ],
                }
            ],
        },
        "Environment": environment,
        "Status": state.status,
        "RunId": state.run_id,
        "TraceId": state.trace_id or "",
        "Ein": state.ein,
        "AuditDurationMs": round(max(0.0, duration_ms), 3),
        "AuditTokens": total_tokens,
        "AuditEstimatedCostUsd": round(estimated_cost, 6),
        "AuditToolCalls": len(state.tool_calls),
        "AuditFailed": 1 if state.status == "FAILED" else 0,
        "AuditHitlPaused": 1 if state.status == "PAUSED_HITL" else 0,
        "GuardrailEvents": len(state.guardrail_events),
        "PiiRedactions": pii_count,
    }


class AuditTracer:
    """Isolated OpenTelemetry tracer + CloudWatch EMF recorder for AuditGraph runs."""

    def __init__(
        self,
        *,
        trace_dir: Path | None = None,
        service_name: str = "ledgertrace",
        environment: str = "dev",
        emit_emf_to_stdout: bool = False,
        retain_in_memory: bool = True,
    ) -> None:
        self.trace_dir = Path(trace_dir) if trace_dir is not None else None
        self.service_name = service_name
        self.environment = environment
        self.emit_emf_to_stdout = emit_emf_to_stdout
        self.retain_in_memory = retain_in_memory

        spans_path = (self.trace_dir / "spans.jsonl") if self.trace_dir is not None else None
        self.emf_path = (self.trace_dir / "metrics_emf.jsonl") if self.trace_dir is not None else None
        self.exporter = JsonlSpanExporter(
            output_path=spans_path,
            retain_in_memory=retain_in_memory,
        )

        resource = Resource.create(
            {
                "service.name": service_name,
                "service.version": "0.1.0",
                "deployment.environment": environment,
            }
        )
        self._provider = TracerProvider(resource=resource, shutdown_on_exit=False)
        self._provider.add_span_processor(SimpleSpanProcessor(self.exporter))
        self._tracer = self._provider.get_tracer("ledgertrace.agents.graph", "0.1.0")
        self._emf_records: list[dict[str, Any]] = []
        self._emf_lock = threading.Lock()

    @contextmanager
    def start_audit_span(
        self,
        *,
        run_id: str,
        ein: str,
        operation: str = "start_run",
    ) -> Iterator[tuple[Span, str]]:
        """Start a root OpenTelemetry span for an audit execution lifecycle."""
        with self._tracer.start_as_current_span(f"audit.{operation}") as span:
            trace_id_hex = format_trace_id(span.get_span_context().trace_id)
            span.set_attribute("audit.run_id", run_id)
            span.set_attribute("audit.ein", ein)
            span.set_attribute("audit.operation", operation)
            yield span, trace_id_hex

    @contextmanager
    def start_node_span(self, *, run_id: str, node: str) -> Iterator[Span]:
        """Start a child span for a single DAG node execution."""
        with self._tracer.start_as_current_span(f"audit.node.{node}") as span:
            span.set_attribute("audit.run_id", run_id)
            span.set_attribute("audit.node", node)
            yield span

    @contextmanager
    def start_tool_span(self, *, run_id: str, node: str, tool_name: str) -> Iterator[Span]:
        """Start a grandchild span for a sandboxed tool or verifier invocation."""
        with self._tracer.start_as_current_span(f"audit.tool.{tool_name}") as span:
            span.set_attribute("audit.run_id", run_id)
            span.set_attribute("audit.node", node)
            span.set_attribute("tool.name", tool_name)
            yield span

    @staticmethod
    def mark_span_error(span: Span, exc: Exception) -> None:
        """Record an exception and mark a span with OpenTelemetry ERROR status."""
        span.record_exception(exc)
        span.set_status(Status(StatusCode.ERROR, f"{type(exc).__name__}: {exc}"))

    @staticmethod
    def finalize_audit_span(span: Span, state: AuditState) -> None:
        """Attach final audit state metrics and status to the root span."""
        budget = state.budget_snapshot or {}
        span.set_attribute("audit.status", state.status)
        span.set_attribute("audit.hitl_required", state.hitl_required)
        span.set_attribute("audit.tool_calls", len(state.tool_calls))
        span.set_attribute("audit.total_tokens", int(budget.get("total_tokens", 0) or 0))
        span.set_attribute(
            "audit.estimated_cost_usd",
            float(budget.get("estimated_cost_usd", 0.0) or 0.0),
        )
        span.set_attribute("audit.guardrail_events", len(state.guardrail_events))
        span.set_attribute("audit.pii_redactions", sum(state.pii_redactions.values()))
        if state.status == "FAILED":
            span.set_status(Status(StatusCode.ERROR, state.error or "Audit failed"))
        else:
            span.set_status(Status(StatusCode.OK))

    def record_emf(self, state: AuditState, *, duration_ms: float) -> dict[str, Any]:
        """Build, store, and optionally persist/emit an AWS CloudWatch EMF metric record."""
        payload = build_emf_audit_metric(
            state,
            duration_ms=duration_ms,
            environment=self.environment,
        )
        with self._emf_lock:
            if self.retain_in_memory:
                self._emf_records.append(payload)
            if self.emf_path is not None:
                try:
                    _append_private_lines(self.emf_path, [json.dumps(payload)])
                except OSError as exc:
                    logger.warning("Failed to write CloudWatch EMF metric to %s: %s", self.emf_path, exc)
        if self.emit_emf_to_stdout:
            print(json.dumps(payload), file=sys.stdout, flush=True)
        return payload

    def exported_spans(self) -> list[SpanRecord]:
        return self.exporter.records()

    def emf_records(self) -> list[dict[str, Any]]:
        with self._emf_lock:
            return list(self._emf_records)

    def shutdown(self) -> None:
        self._provider.shutdown()


def current_trace_id_hex() -> str | None:
    """Return the active OpenTelemetry trace ID as a 32-char hex string, if valid."""
    ctx = trace.get_current_span().get_span_context()
    if ctx is not None and ctx.is_valid:
        return format_trace_id(ctx.trace_id)
    return None
