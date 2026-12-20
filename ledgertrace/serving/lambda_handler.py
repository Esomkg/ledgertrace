"""AWS Lambda entrypoint supporting both HTTP Function URLs (Mangum) and Step Functions tasks."""

from __future__ import annotations

from typing import Any

from mangum import Mangum

from ledgertrace.agents.graph import AuditGraph
from ledgertrace.config import LedgerTraceSettings
from ledgertrace.evals.runner import TrajectoryEvalRunner
from ledgertrace.observability.clustering import cluster_failures, extract_failures_from_states
from ledgertrace.observability.tracing import AuditTracer
from ledgertrace.serving.app import (
    _archive_run_traces_to_s3,
    app,
    build_checkpoint_store,
    ensure_seeded_ledger,
)

_mangum_handler = Mangum(app, lifespan="off")


def dispatch_step_functions_task(
    event: dict[str, Any],
    *,
    settings: LedgerTraceSettings | None = None,
    s3_client: Any | None = None,
) -> dict[str, Any]:
    """Execute a structured Step Functions orchestration task."""
    cfg = settings or LedgerTraceSettings()
    db_path = ensure_seeded_ledger(cfg.resolved_db_path())
    store = build_checkpoint_store(cfg)
    task = str(event.get("ledgertrace_task", "")).strip()

    if task == "start_audit":
        raw_run_id = event.get("run_id")
        run_id = str(raw_run_id).strip() or None if raw_run_id is not None else None
        if run_id is not None and store.load(run_id) is not None:
            raise ValueError(f"Audit run '{run_id}' already exists.")
        tracer = AuditTracer(
            trace_dir=cfg.resolved_trace_dir(),
            environment=cfg.environment,
            emit_emf_to_stdout=(cfg.checkpoint_backend == "dynamodb"),
            retain_in_memory=bool(cfg.trace_s3_bucket),
        )
        try:
            graph = AuditGraph(db_path=db_path, checkpoint_store=store, tracer=tracer)
            state = graph.start_run(
                ein=str(event["ein"]),
                objective=str(
                    event.get(
                        "objective",
                        "Full IRS Form 990, federal grant, and payroll tax compliance audit",
                    )
                ),
                run_id=run_id,
            )
            _archive_run_traces_to_s3(
                cfg,
                run_id=state.run_id,
                trace_id=state.trace_id,
                spans=tracer.exported_spans(),
                s3_client=s3_client,
            )
            return state.model_dump()
        finally:
            tracer.shutdown()

    if task == "resume_audit":
        tracer = AuditTracer(
            trace_dir=cfg.resolved_trace_dir(),
            environment=cfg.environment,
            emit_emf_to_stdout=(cfg.checkpoint_backend == "dynamodb"),
            retain_in_memory=bool(cfg.trace_s3_bucket),
        )
        try:
            graph = AuditGraph(db_path=db_path, checkpoint_store=store, tracer=tracer)
            state = graph.resume_run(str(event["run_id"]))
            _archive_run_traces_to_s3(
                cfg,
                run_id=state.run_id,
                trace_id=state.trace_id,
                spans=tracer.exported_spans(),
                s3_client=s3_client,
            )
            return state.model_dump()
        finally:
            tracer.shutdown()

    if task == "triage":
        runs = store.list_runs(limit=int(event.get("limit", 200)))
        instances = extract_failures_from_states(runs)
        report = cluster_failures(
            instances,
            total_runs=len(runs),
            source=f"step_functions:{cfg.checkpoint_backend}",
        )
        return report.model_dump()

    if task == "eval":
        report = TrajectoryEvalRunner(db_path=db_path).run()
        return report.model_dump()

    raise ValueError(f"Unsupported ledgertrace_task: '{task}'")


def handler(event: dict[str, Any], context: Any) -> Any:
    """Route Step Functions task events directly; forward HTTP API events through Mangum."""
    if isinstance(event, dict) and "ledgertrace_task" in event:
        return dispatch_step_functions_task(event)
    return _mangum_handler(event, context)
