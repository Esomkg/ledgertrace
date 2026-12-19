# LedgerTrace

Production AgentOps, zero-trust tool sandboxing, deterministic replay, and trajectory-level evaluation platform for financial and tax-compliance audits (`$0/month` idle AWS stack).

## Milestone Status

- **M1 (Current):** DuckDB IRS Form 990 / federal grant / Form 941 payroll ledger loader, read-only DuckDB SQL sandbox, zero-trust AST + POSIX `rlimit` Python sandbox, deterministic tax-compliance verifiers, CLI, and CI.
- **M2–M7 (Planned):** Stateful multi-agent DAG with checkpoints & HITL pause/resume, record-and-replay cassette engine + runtime guardrails, trajectory-level CI promotion gate, OpenTelemetry tracing & failure clustering, `$0/mo` AWS Terraform stack, and editorial Trajectory Inspector UI.

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Seed local DuckDB financial & tax filings ledger
ledgertrace seed

# Run read-only SQL inside the DuckDB sandbox
ledgertrace sql "SELECT ein, org_name, total_revenue, total_expenses FROM form_990_filings ORDER BY ein"

# Run isolated Python inside the AST + rlimit sandbox
ledgertrace py "import statistics; result = statistics.mean(context['vals'])" --context '{"vals":[10,20,30]}'

# Run deterministic IRS Form 990, federal grant, and payroll tax verifiers
ledgertrace verify
```

## Testing & Linting

```bash
ruff check .
pytest -v
```
