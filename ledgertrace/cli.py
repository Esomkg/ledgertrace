"""Typer CLI for LedgerTrace financial ledger seeding, sandboxed tools, and deterministic audits."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from ledgertrace.agents.checkpoints import SqliteCheckpointStore
from ledgertrace.agents.graph import AuditGraph
from ledgertrace.config import LedgerTraceSettings
from ledgertrace.data.filings import seed_filings_database
from ledgertrace.evals.metrics import EvalGateThresholds
from ledgertrace.evals.runner import TrajectoryEvalRunner, render_eval_card_markdown
from ledgertrace.replay.cassette import CassetteRecorder, TraceCassette
from ledgertrace.sandbox.python_sandbox import PythonSandbox
from ledgertrace.sandbox.sql_sandbox import SqlSandbox
from ledgertrace.verifiers.tax_rules import run_deterministic_audit

app = typer.Typer(
    name="ledgertrace",
    help="LedgerTrace: AgentOps financial/tax sandboxed tools and deterministic verifiers.",
    no_args_is_help=True,
)
console = Console()


def _build_settings(
    *,
    db_path: Path | None = None,
    checkpoint_path: Path | None = None,
) -> LedgerTraceSettings:
    overrides: dict[str, Path] = {}
    if db_path is not None:
        overrides["ledger_db_path"] = db_path
    if checkpoint_path is not None:
        overrides["checkpoint_db_path"] = checkpoint_path
    return LedgerTraceSettings(**overrides)


def _build_graph(
    settings: LedgerTraceSettings,
    *,
    recorder: CassetteRecorder | None = None,
) -> AuditGraph:
    store = SqliteCheckpointStore(settings.resolved_checkpoint_path())
    sql_sbx = SqlSandbox(
        settings.resolved_db_path(),
        max_rows=settings.sql_max_rows,
        timeout_seconds=settings.sql_timeout_seconds,
    )
    py_sbx = PythonSandbox(
        timeout_seconds=settings.python_timeout_seconds,
        max_cpu_seconds=settings.python_max_cpu_seconds,
        max_memory_mb=settings.python_max_memory_mb,
        max_output_bytes=settings.python_max_output_bytes,
    )
    return AuditGraph(
        db_path=settings.resolved_db_path(),
        checkpoint_store=store,
        sql_sandbox=sql_sbx,
        python_sandbox=py_sbx,
        recorder=recorder,
    )


@app.command()
def seed(
    db_path: Annotated[
        Path | None, typer.Option("--db-path", help="Override DuckDB filings database path.")
    ] = None,
) -> None:
    """Seed the local DuckDB IRS Form 990, federal grant, and payroll tax ledger."""
    settings = LedgerTraceSettings(ledger_db_path=db_path) if db_path else LedgerTraceSettings()
    target = settings.resolved_db_path()
    counts = seed_filings_database(target)
    console.print(f"[green]Seeded DuckDB filings ledger at {target}[/green]")
    for tbl, cnt in counts.items():
        console.print(f"  - {tbl}: {cnt} rows")


@app.command()
def sql(
    query: Annotated[str, typer.Argument(help="Read-only SELECT/WITH SQL query to run.")],
    db_path: Annotated[Path | None, typer.Option("--db-path")] = None,
    max_rows: Annotated[
        int | None, typer.Option("--max-rows", help="Override LEDGERTRACE_SQL_MAX_ROWS.")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Execute a read-only SQL query inside the DuckDB SQL sandbox."""
    settings = LedgerTraceSettings(ledger_db_path=db_path) if db_path else LedgerTraceSettings()
    effective_max_rows = max_rows if max_rows is not None else settings.sql_max_rows
    sandbox = SqlSandbox(
        settings.resolved_db_path(),
        max_rows=effective_max_rows,
        timeout_seconds=settings.sql_timeout_seconds,
    )
    res = sandbox.execute(query)
    if as_json:
        typer.echo(res.model_dump_json(indent=2))
        if not res.ok:
            raise typer.Exit(code=1)
        return

    if not res.ok:
        console.print(f"[red]SQL Sandbox Error:[/red] {res.error}")
        raise typer.Exit(code=1)

    table = Table(title=f"SQL Sandbox Result ({res.row_count} rows, {res.duration_ms}ms)")
    for col in res.columns:
        table.add_column(col)
    for row in res.rows:
        table.add_row(*[str(row.get(c, "")) for c in res.columns])
    console.print(table)


@app.command()
def py(
    code: Annotated[str, typer.Argument(help="Python code to execute in the zero-trust sandbox.")],
    context_json: Annotated[str, typer.Option("--context", help="Optional JSON context dict.")] = "{}",
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Execute Python code inside the AST-validated, resource-limited subprocess sandbox."""
    settings = LedgerTraceSettings()
    context = json.loads(context_json)
    sandbox = PythonSandbox(
        timeout_seconds=settings.python_timeout_seconds,
        max_cpu_seconds=settings.python_max_cpu_seconds,
        max_memory_mb=settings.python_max_memory_mb,
        max_output_bytes=settings.python_max_output_bytes,
    )
    res = sandbox.execute(code, context=context)
    if as_json:
        typer.echo(res.model_dump_json(indent=2))
        if not res.ok:
            raise typer.Exit(code=1)
        return

    if not res.ok:
        console.print(f"[red]Python Sandbox Error:[/red] {res.error}")
        raise typer.Exit(code=1)

    if res.stdout:
        console.print(res.stdout, end="")
    if res.result is not None:
        console.print(f"[cyan]result =[/cyan] {res.result}")


@app.command()
def verify(
    ein: Annotated[str | None, typer.Option("--ein", help="Filter audit to a single EIN.")] = None,
    db_path: Annotated[Path | None, typer.Option("--db-path")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Run deterministic IRS Form 990, federal grant, and Form 941 payroll tax verifiers."""
    settings = LedgerTraceSettings(ledger_db_path=db_path) if db_path else LedgerTraceSettings()
    report = run_deterministic_audit(settings.resolved_db_path(), ein=ein)

    if as_json:
        typer.echo(report.model_dump_json(indent=2))
        return

    table = Table(
        title=(
            f"Deterministic Audit Report — {report.passed_checks}/{report.total_checks} passed "
            f"| HITL Required: {report.hitl_required}"
        )
    )
    table.add_column("EIN")
    table.add_column("Rule")
    table.add_column("Severity")
    table.add_column("HITL")
    table.add_column("Message")
    for f in report.findings:
        sev_style = "green" if f.passed else ("red" if f.severity in {"CRITICAL", "HIGH"} else "yellow")
        table.add_row(
            f.ein,
            f.rule_id,
            f"[{sev_style}]{f.severity}[/{sev_style}]",
            "YES" if f.requires_hitl else "no",
            f.message,
        )
    console.print(table)


@app.command()
def audit(
    ein: Annotated[str, typer.Option("--ein", help="Target organization EIN (XX-XXXXXXX).")],
    objective: Annotated[
        str, typer.Option("--objective", help="Audit objective prompt.")
    ] = "Full IRS Form 990, federal grant, and payroll tax compliance audit",
    db_path: Annotated[Path | None, typer.Option("--db-path")] = None,
    checkpoint_path: Annotated[Path | None, typer.Option("--checkpoint-path")] = None,
    record_path: Annotated[
        Path | None,
        typer.Option("--record", help="Record an immutable trace cassette JSON file to this path."),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON AuditState.")] = False,
) -> None:
    """Run the stateful multi-agent financial audit DAG with persistent checkpoints."""
    if record_path is not None:
        TraceCassette.validate_save_path(record_path)
    settings = _build_settings(db_path=db_path, checkpoint_path=checkpoint_path)
    recorder = CassetteRecorder() if record_path is not None else None
    graph = _build_graph(settings, recorder=recorder)
    state = graph.start_run(ein=ein, objective=objective)

    if recorder is not None and record_path is not None:
        cassette = recorder.finalize(state, provider_name=graph.llm.provider_name)
        cassette.save(record_path)

    if as_json:
        typer.echo(state.model_dump_json(indent=2))
        if state.status == "FAILED":
            raise typer.Exit(code=1)
        return

    console.print(
        f"[bold]Run:[/bold] {state.run_id} | [bold]EIN:[/bold] {state.ein} | "
        f"[bold]Status:[/bold] {state.status} | [bold]Nodes:[/bold] {len(state.completed_nodes)}/7"
    )
    if state.status == "FAILED":
        console.print(f"[red]Audit Failed:[/red] {state.error}")
        raise typer.Exit(code=1)
    if state.status == "PAUSED_HITL":
        console.print(f"[yellow]HITL Pause:[/yellow] {state.hitl_reason}")
        console.print(
            f"Run `ledgertrace approve {state.run_id} --decision APPROVE --reviewer <name>` to resume."
        )
    elif state.final_report:
        console.print(state.final_report)


@app.command()
def approve(
    run_id: Annotated[str, typer.Argument(help="Paused audit run ID.")],
    decision: Annotated[str, typer.Option("--decision", help="APPROVE or REJECT.")] = "APPROVE",
    reviewer: Annotated[str, typer.Option("--reviewer", help="Reviewer name/email.")] = "auditor",
    notes: Annotated[str, typer.Option("--notes", help="Optional approval notes.")] = "",
    db_path: Annotated[Path | None, typer.Option("--db-path")] = None,
    checkpoint_path: Annotated[Path | None, typer.Option("--checkpoint-path")] = None,
    record_from: Annotated[
        Path | None,
        typer.Option(
            "--record-from",
            help="Paused cassette JSON to extend with the HITL decision and final report.",
        ),
    ] = None,
    record_path: Annotated[
        Path | None,
        typer.Option("--record", help="Save completed immutable cassette JSON to this path."),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON AuditState.")] = False,
) -> None:
    """Record a Human-in-the-Loop (HITL) decision and resume the paused audit run."""
    settings = _build_settings(db_path=db_path, checkpoint_path=checkpoint_path)
    recorder: CassetteRecorder | None = None
    if record_path is not None:
        TraceCassette.validate_save_path(record_path)
        initial_entries = None
        if record_from is not None:
            prior = TraceCassette.load(record_from)
            if prior.run_id != run_id:
                raise typer.BadParameter(
                    f"--record-from cassette belongs to run '{prior.run_id}', not '{run_id}'."
                )
            initial_entries = prior.entries
        recorder = CassetteRecorder(initial_entries=initial_entries)
    graph = _build_graph(settings, recorder=recorder)
    state = graph.record_hitl_decision(
        run_id,
        decision=decision,
        reviewer=reviewer,
        notes=notes,
        auto_resume=True,
    )
    if recorder is not None and record_path is not None:
        cassette = recorder.finalize(state, provider_name=graph.llm.provider_name)
        cassette.save(record_path)
    if as_json:
        typer.echo(state.model_dump_json(indent=2))
        if state.status == "FAILED":
            raise typer.Exit(code=1)
        return

    if state.status == "FAILED":
        console.print(f"[red]Audit Failed:[/red] {state.error}")
        raise typer.Exit(code=1)
    console.print(f"[green]Resumed {state.run_id} -> {state.status}[/green]")
    if state.final_report:
        console.print(state.final_report)


@app.command()
def resume(
    run_id: Annotated[str, typer.Argument(help="Audit run ID to resume from last checkpoint.")],
    db_path: Annotated[Path | None, typer.Option("--db-path")] = None,
    checkpoint_path: Annotated[Path | None, typer.Option("--checkpoint-path")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON AuditState.")] = False,
) -> None:
    """Resume a failed or checkpointed audit run without re-running completed nodes."""
    settings = _build_settings(db_path=db_path, checkpoint_path=checkpoint_path)
    graph = _build_graph(settings)
    state = graph.resume_run(run_id)
    if as_json:
        typer.echo(state.model_dump_json(indent=2))
        if state.status == "FAILED":
            raise typer.Exit(code=1)
        return
    if state.status == "FAILED":
        console.print(f"[red]Audit Failed:[/red] {state.error}")
        raise typer.Exit(code=1)
    console.print(f"[bold]Run:[/bold] {state.run_id} | [bold]Status:[/bold] {state.status}")


@app.command()
def runs(
    checkpoint_path: Annotated[Path | None, typer.Option("--checkpoint-path")] = None,
    limit: Annotated[int, typer.Option("--limit")] = 20,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """List checkpointed multi-agent audit runs."""
    settings = _build_settings(checkpoint_path=checkpoint_path)
    store = SqliteCheckpointStore(settings.resolved_checkpoint_path())
    items = store.list_runs(limit=limit)
    if as_json:
        typer.echo(json.dumps([s.model_dump() for s in items], indent=2))
        return

    table = Table(title=f"Checkpointed Audit Runs ({len(items)})")
    table.add_column("Run ID")
    table.add_column("EIN")
    table.add_column("Status")
    table.add_column("Nodes")
    table.add_column("Updated (UTC)")
    for s in items:
        table.add_row(s.run_id, s.ein, s.status, f"{len(s.completed_nodes)}/7", s.updated_at_utc)
    console.print(table)


@app.command()
def replay(
    cassette_path: Annotated[Path, typer.Argument(help="Path to recorded TraceCassette JSON.")],
    checkpoint_path: Annotated[Path | None, typer.Option("--checkpoint-path")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON equivalence report.")] = False,
) -> None:
    """Replay a recorded TraceCassette bit-for-bit offline with zero live DB or LLM calls."""
    settings = _build_settings(checkpoint_path=checkpoint_path)
    store = SqliteCheckpointStore(settings.resolved_checkpoint_path())
    state, equivalence = AuditGraph.replay_cassette(cassette_path, checkpoint_store=store)
    if as_json:
        typer.echo(
            json.dumps(
                {"run_id": state.run_id, "equivalence": equivalence},
                indent=2,
            )
        )
        if not equivalence["exact_match"]:
            raise typer.Exit(code=1)
        return

    style = "green" if equivalence["exact_match"] else "red"
    console.print(
        f"[{style}]Replay exact_match={equivalence['exact_match']}[/{style}] | "
        f"Status: {equivalence['replayed_status']} | "
        f"Entries: {equivalence['recorded_entries']} | "
        f"Digest: {equivalence['cassette_sha256'][:12]}"
    )
    if not equivalence["exact_match"]:
        raise typer.Exit(code=1)


@app.command("eval")
def run_eval(
    db_path: Annotated[Path | None, typer.Option("--db-path")] = None,
    seed_db: Annotated[
        bool,
        typer.Option("--seed", help="Seed the DuckDB ledger before running the benchmark suite."),
    ] = False,
    output_json: Annotated[
        Path | None,
        typer.Option("--output-json", help="Write full EvalSuiteReport JSON to this path."),
    ] = None,
    output_card: Annotated[
        Path | None,
        typer.Option("--output-card", help="Write Markdown Trajectory Eval Card to this path."),
    ] = None,
    min_tool_f1: Annotated[float, typer.Option("--min-tool-f1")] = 0.95,
    max_avg_cost_usd: Annotated[float, typer.Option("--max-avg-cost-usd")] = 0.05,
    max_total_tokens: Annotated[int, typer.Option("--max-total-tokens")] = 50_000,
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON EvalSuiteReport.")] = False,
) -> None:
    """Run the golden + red-team trajectory eval benchmark and enforce CI PR gate thresholds."""
    settings = _build_settings(db_path=db_path)
    thresholds = EvalGateThresholds(
        min_tool_f1=min_tool_f1,
        max_avg_cost_usd=max_avg_cost_usd,
        max_total_tokens=max_total_tokens,
    )

    with tempfile.TemporaryDirectory(prefix="ledgertrace_eval_db_") as tmp_dir:
        if seed_db and db_path is None:
            target_db = Path(tmp_dir) / "eval_filings.duckdb"
            seed_filings_database(target_db)
        else:
            target_db = settings.resolved_db_path()
            if seed_db:
                if target_db.exists():
                    raise typer.BadParameter(
                        f"Refusing to overwrite existing ledger at '{target_db}' with `--seed`. "
                        "Omit `--db-path` to seed an isolated temp ledger, or pass a new path."
                    )
                seed_filings_database(target_db)
            elif not target_db.exists():
                raise typer.BadParameter(
                    f"DuckDB ledger not found at '{target_db}'. Run `ledgertrace seed` or pass `--seed`."
                )

        resolved_db = target_db.resolve()
        for flag_name, out_path in (
            ("--output-json", output_json),
            ("--output-card", output_card),
        ):
            if out_path is not None and out_path.resolve() == resolved_db:
                raise typer.BadParameter(
                    f"{flag_name} ('{out_path}') cannot point to the input DuckDB ledger '{target_db}'."
                )
        if (
            output_json is not None
            and output_card is not None
            and output_json.resolve() == output_card.resolve()
        ):
            raise typer.BadParameter("--output-json and --output-card must point to different files.")

        runner = TrajectoryEvalRunner(db_path=target_db, thresholds=thresholds)
        report = runner.run()

    if output_json is not None:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    if output_card is not None:
        output_card.parent.mkdir(parents=True, exist_ok=True)
        output_card.write_text(render_eval_card_markdown(report), encoding="utf-8")

    if as_json:
        typer.echo(report.model_dump_json(indent=2))
        if not report.passed:
            raise typer.Exit(code=1)
        return

    style = "green" if report.passed else "red"
    console.print(
        f"[{style}]Trajectory Eval Gate: {'PASS' if report.passed else 'FAIL'}[/{style}] | "
        f"Cases: {report.passed_cases}/{report.total_cases} | "
        f"Tool F1: {report.avg_tool_f1:.4f} | "
        f"Math: {report.avg_math_accuracy:.4f} | "
        f"Safety: {report.safety_pass_rate:.2%} | "
        f"Avg Cost: ${report.avg_cost_usd:.6f}"
    )
    if report.gate_failures:
        for failure in report.gate_failures:
            console.print(f"  [red]- {failure}[/red]")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
