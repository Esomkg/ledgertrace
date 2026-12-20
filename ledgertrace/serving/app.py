"""FastAPI control plane for stateful multi-agent audits, HITL approvals, traces, and triage."""

from __future__ import annotations

import hmac
import logging
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from ledgertrace.agents.checkpoints import CheckpointStore, SqliteCheckpointStore
from ledgertrace.agents.dynamo_checkpoints import DynamoDbCheckpointStore
from ledgertrace.agents.graph import AuditGraph
from ledgertrace.agents.state import AuditState
from ledgertrace.config import LedgerTraceSettings
from ledgertrace.data.filings import seed_filings_database
from ledgertrace.evals.metrics import EvalSuiteReport
from ledgertrace.evals.runner import TrajectoryEvalRunner
from ledgertrace.guardrails.policies import GuardrailViolation
from ledgertrace.observability.clustering import (
    FailureTriageReport,
    cluster_failures,
    extract_failures_from_states,
)
from ledgertrace.observability.tracing import (
    AuditTracer,
    SpanRecord,
    TraceSummary,
    load_spans_jsonl,
    summarize_traces,
)
from ledgertrace.sandbox.python_sandbox import PythonSandbox
from ledgertrace.sandbox.sql_sandbox import SqlSandbox

logger = logging.getLogger(__name__)
_UI_INDEX_PATH = Path(__file__).resolve().parent / "ui" / "index.html"


class StartAuditRequest(BaseModel):
    """Payload to start a new stateful multi-agent financial/tax audit."""

    ein: str = Field(..., description="Target organization EIN (XX-XXXXXXX).")
    objective: str = Field(
        default="Full IRS Form 990, federal grant, and payroll tax compliance audit",
        description="Audit objective prompt.",
    )
    run_id: str | None = Field(default=None, description="Optional caller-supplied run ID.")


class HitlDecisionRequest(BaseModel):
    """Payload for Human-in-the-Loop approval or rejection of a paused audit."""

    decision: Literal["APPROVE", "REJECT"]
    reviewer: str = Field(..., min_length=1, max_length=120)
    notes: str = Field(default="", max_length=2000)


class HealthResponse(BaseModel):
    """Service health and configuration summary."""

    status: Literal["ok"] = "ok"
    service: str = "ledgertrace"
    environment: str
    checkpoint_backend: str
    ledger_ready: bool
    filing_count: int


def build_checkpoint_store(settings: LedgerTraceSettings) -> CheckpointStore:
    """Construct the configured checkpoint backend (SQLite locally, DynamoDB on AWS)."""
    if settings.checkpoint_backend == "dynamodb":
        if not settings.dynamodb_table_name:
            raise ValueError(
                "LEDGERTRACE_DYNAMODB_TABLE_NAME is required when checkpoint_backend='dynamodb'."
            )
        return DynamoDbCheckpointStore(
            settings.dynamodb_table_name,
            region_name=settings.aws_region,
        )
    return SqliteCheckpointStore(settings.resolved_checkpoint_path())


def ensure_seeded_ledger(db_path: Path) -> Path:
    """Seed the DuckDB filings database on first startup if it does not yet exist."""
    if not db_path.exists():
        db_path.parent.mkdir(parents=True, exist_ok=True)
        seed_filings_database(db_path)
    return db_path


def _archive_run_traces_to_s3(
    settings: LedgerTraceSettings,
    *,
    run_id: str,
    trace_id: str | None,
    spans: list[SpanRecord],
    s3_client: Any | None = None,
) -> None:
    """Best-effort upload of per-invocation spans to S3 keyed by (run_id, trace_id)."""
    if not settings.trace_s3_bucket or not spans:
        return
    try:
        client = s3_client
        if client is None:
            import boto3

            client = boto3.client("s3", region_name=settings.aws_region)
        trace_suffix = trace_id or spans[0].trace_id
        key = f"traces/{settings.environment}/{run_id}/{trace_suffix}_spans.jsonl"
        body = "\n".join(span.model_dump_json() for span in spans) + "\n"
        client.put_object(
            Bucket=settings.trace_s3_bucket,
            Key=key,
            Body=body.encode("utf-8"),
            ContentType="application/x-ndjson",
        )
    except Exception as exc:  # pragma: no cover - best-effort cloud archival
        logger.warning("Best-effort S3 trace archival failed for %s: %s", run_id, exc)


def _load_s3_spans(
    settings: LedgerTraceSettings,
    *,
    run_id: str | None = None,
    s3_client: Any | None = None,
) -> list[SpanRecord]:
    """Best-effort read of archived per-run SpanRecords from S3."""
    if not settings.trace_s3_bucket:
        return []
    try:
        client = s3_client
        if client is None:
            import boto3

            client = boto3.client("s3", region_name=settings.aws_region)
        prefix = f"traces/{settings.environment}/"
        if run_id is not None:
            prefix = f"{prefix}{run_id}/"

        records: list[SpanRecord] = []
        continuation_token: str | None = None
        while True:
            kwargs: dict[str, Any] = {"Bucket": settings.trace_s3_bucket, "Prefix": prefix}
            if continuation_token is not None:
                kwargs["ContinuationToken"] = continuation_token
            resp = client.list_objects_v2(**kwargs)
            for obj in resp.get("Contents", []):
                key = str(obj.get("Key", ""))
                if not key.endswith("_spans.jsonl"):
                    continue
                body = client.get_object(Bucket=settings.trace_s3_bucket, Key=key)["Body"].read()
                text = body.decode("utf-8") if isinstance(body, (bytes, bytearray)) else str(body)
                for line in text.split("\n"):
                    stripped = line.strip()
                    if stripped:
                        records.append(SpanRecord.model_validate_json(stripped))
            if not resp.get("IsTruncated"):
                break
            continuation_token = resp.get("NextContinuationToken")
        return records
    except Exception as exc:  # pragma: no cover - best-effort cloud read
        logger.warning("Best-effort S3 trace read failed: %s", exc)
        return []


def create_app(
    *,
    settings: LedgerTraceSettings | None = None,
    checkpoint_store: CheckpointStore | None = None,
    s3_client: Any | None = None,
) -> FastAPI:
    """Create a configured LedgerTrace FastAPI control-plane application."""
    cfg = settings or LedgerTraceSettings()
    db_path = ensure_seeded_ledger(cfg.resolved_db_path())
    trace_dir = cfg.resolved_trace_dir()
    store = checkpoint_store or build_checkpoint_store(cfg)

    api = FastAPI(
        title="LedgerTrace AgentOps API",
        description=(
            "Production AgentOps control plane for stateful financial/tax-compliance audits, "
            "Human-in-the-Loop approvals, OpenTelemetry tracing, and failure triage."
        ),
        version="0.1.0",
    )

    def _make_graph() -> tuple[AuditGraph, AuditTracer]:
        tracer = AuditTracer(
            trace_dir=trace_dir,
            environment=cfg.environment,
            emit_emf_to_stdout=(cfg.checkpoint_backend == "dynamodb"),
            retain_in_memory=bool(cfg.trace_s3_bucket),
        )
        graph = AuditGraph(
            db_path=db_path,
            checkpoint_store=store,
            sql_sandbox=SqlSandbox(
                db_path,
                max_rows=cfg.sql_max_rows,
                timeout_seconds=cfg.sql_timeout_seconds,
            ),
            python_sandbox=PythonSandbox(
                timeout_seconds=cfg.python_timeout_seconds,
                max_cpu_seconds=cfg.python_max_cpu_seconds,
                max_memory_mb=cfg.python_max_memory_mb,
                max_output_bytes=cfg.python_max_output_bytes,
            ),
            tracer=tracer,
        )
        return graph, tracer

    def _require_api_key(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
        if cfg.api_key:
            if not x_api_key or not hmac.compare_digest(
                x_api_key.encode("utf-8"),
                cfg.api_key.encode("utf-8"),
            ):
                raise HTTPException(status_code=401, detail="Missing or invalid X-API-Key header.")

    auth_deps = [Depends(_require_api_key)]

    @api.get("/", response_class=HTMLResponse, include_in_schema=False)
    def ui_index() -> HTMLResponse:
        if not _UI_INDEX_PATH.exists():
            raise HTTPException(status_code=404, detail="Trajectory Inspector UI not found.")
        return HTMLResponse(
            content=_UI_INDEX_PATH.read_text(encoding="utf-8"),
            headers={"Cache-Control": "no-store"},
        )

    @api.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        sbx = SqlSandbox(db_path, max_rows=10, timeout_seconds=cfg.sql_timeout_seconds)
        res = sbx.execute("SELECT COUNT(*) AS cnt FROM form_990_filings")
        count = int(res.rows[0]["cnt"]) if res.ok and res.rows else 0
        return HealthResponse(
            environment=cfg.environment,
            checkpoint_backend=cfg.checkpoint_backend,
            ledger_ready=res.ok and count > 0,
            filing_count=count,
        )

    @api.get("/filings", dependencies=auth_deps)
    def list_filings() -> dict[str, Any]:
        sbx = SqlSandbox(db_path, max_rows=100, timeout_seconds=cfg.sql_timeout_seconds)
        res = sbx.execute(
            """
            SELECT ein, org_name, fiscal_year, total_revenue, total_expenses, net_assets_eoy
            FROM form_990_filings
            ORDER BY ein, fiscal_year DESC
            """
        )
        if not res.ok:
            raise HTTPException(status_code=500, detail=res.error or "Failed to query filings.")
        return {"count": res.row_count, "filings": res.rows}

    @api.post("/audits", response_model=AuditState, dependencies=auth_deps)
    def start_audit(req: StartAuditRequest) -> AuditState:
        run_id = req.run_id.strip() or None if req.run_id is not None else None
        if run_id is not None and store.load(run_id) is not None:
            raise HTTPException(
                status_code=409,
                detail=f"Audit run '{run_id}' already exists.",
            )
        graph, tracer = _make_graph()
        try:
            state = graph.start_run(
                ein=req.ein,
                objective=req.objective,
                run_id=run_id,
            )
            _archive_run_traces_to_s3(
                cfg,
                run_id=state.run_id,
                trace_id=state.trace_id,
                spans=tracer.exported_spans(),
                s3_client=s3_client,
            )
            return state
        except GuardrailViolation as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        finally:
            tracer.shutdown()

    @api.get("/audits", response_model=list[AuditState], dependencies=auth_deps)
    def list_audits(limit: int = Query(default=50, ge=1, le=500)) -> list[AuditState]:
        return store.list_runs(limit=limit)

    @api.get("/audits/{run_id}", response_model=AuditState, dependencies=auth_deps)
    def get_audit(run_id: str) -> AuditState:
        state = store.load(run_id)
        if state is None:
            raise HTTPException(status_code=404, detail=f"Audit run '{run_id}' not found.")
        return state

    @api.post("/audits/{run_id}/hitl", response_model=AuditState, dependencies=auth_deps)
    def submit_hitl_decision(run_id: str, req: HitlDecisionRequest) -> AuditState:
        graph, tracer = _make_graph()
        try:
            state = graph.record_hitl_decision(
                run_id,
                decision=req.decision,
                reviewer=req.reviewer,
                notes=req.notes,
                auto_resume=True,
            )
            _archive_run_traces_to_s3(
                cfg,
                run_id=state.run_id,
                trace_id=state.trace_id,
                spans=tracer.exported_spans(),
                s3_client=s3_client,
            )
            return state
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except GuardrailViolation as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        finally:
            tracer.shutdown()

    @api.post("/audits/{run_id}/resume", response_model=AuditState, dependencies=auth_deps)
    def resume_audit(run_id: str) -> AuditState:
        graph, tracer = _make_graph()
        try:
            state = graph.resume_run(run_id)
            _archive_run_traces_to_s3(
                cfg,
                run_id=state.run_id,
                trace_id=state.trace_id,
                spans=tracer.exported_spans(),
                s3_client=s3_client,
            )
            return state
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        finally:
            tracer.shutdown()

    @api.get("/traces", response_model=list[TraceSummary], dependencies=auth_deps)
    def get_traces(run_id: str | None = Query(default=None)) -> list[TraceSummary]:
        local_spans = load_spans_jsonl(trace_dir / "spans.jsonl")
        s3_spans = _load_s3_spans(cfg, run_id=run_id, s3_client=s3_client)
        merged: dict[tuple[str, str], SpanRecord] = {}
        for span in (*local_spans, *s3_spans):
            merged[(span.trace_id, span.span_id)] = span
        summaries = summarize_traces(list(merged.values()))
        if run_id is not None:
            summaries = [s for s in summaries if s.run_id == run_id]
        return summaries

    @api.get("/triage", response_model=FailureTriageReport, dependencies=auth_deps)
    def get_triage(limit: int = Query(default=200, ge=1, le=1000)) -> FailureTriageReport:
        runs = store.list_runs(limit=limit)
        instances = extract_failures_from_states(runs)
        return cluster_failures(
            instances,
            total_runs=len(runs),
            source=f"api:{cfg.checkpoint_backend}",
        )

    @api.post("/evals/run", response_model=EvalSuiteReport, dependencies=auth_deps)
    def run_eval_suite() -> EvalSuiteReport:
        runner = TrajectoryEvalRunner(db_path=db_path)
        return runner.run()

    return api


app = create_app()
