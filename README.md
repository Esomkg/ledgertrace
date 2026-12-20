# LedgerTrace

**Production AgentOps, Zero-Trust Tool Sandboxing, Deterministic Replay & Trajectory-Level Evaluation Platform** for multi-agent financial and tax-compliance audits (`$0/month` idle AWS stack).

LedgerTrace orchestrates stateful multi-agent audits over public IRS Form 990, federal grant, and Form 941 payroll-tax filings — enforcing AST/resource-limited tool sandboxes, crash-safe checkpoints, Human-in-the-Loop (HITL) sign-off gates, immutable record-and-replay cassettes, runtime guardrails & circuit breakers, OpenTelemetry tracing with automated failure clustering, and GitHub Actions trajectory regression gates.

---

## Architecture Overview

```text
                        +------------------------------------------------+
                        |   Editorial Trajectory Inspector UI (GET /)    |
                        |   FastAPI + Mangum Lambda Control Plane        |
                        |   (X-API-Key / AWS_IAM Auth + HITL Endpoints)  |
                        +-----------------------+------------------------+
                                                |
                                                v
+---------------------------------------------------------------------------------------------------+
|                             7-Node Stateful Multi-Agent Audit DAG                                 |
|   Planner -> SQL Analyst -> Python Analyst -> Tax Verifier -> Critic -> HITL Gate -> Reporter     |
|                                                                                                   |
|   Runtime Guardrails: Tool RBAC · PII Redaction (EIN-safe) · Prompt-Injection · Loop/Cost Breaker |
+-------------------+---------------------------+---------------------------+-----------------------+
                    |                           |                           |
                    v                           v                           v
      +---------------------------+   +--------------------+   +----------------------------+
      | Zero-Trust Tool Sandboxes |   | Durable Checkpoints|   | Observability & Governance |
      | - Read-only DuckDB SQL    |   | - SQLite (local)   |   | - OpenTelemetry Spans      |
      | - AST + rlimit Python     |   | - DynamoDB (AWS)   |   | - CloudWatch EMF Metrics   |
      | - Deterministic Tax Rules |   | - Optimistic Lock  |   | - S3 Per-Run Trace Archive |
      +---------------------------+   +--------------------+   | - Jaccard Failure Triage   |
                                                               | - Record/Replay Cassettes  |
                                                               | - 10-Case CI Eval Gate     |
                                                               +----------------------------+
```

---

## Milestones Completed (M1–M7)

| Milestone | Scope | Key Components |
| --- | --- | --- |
| **M1** | Zero-Trust Sandboxes & Tax Verifiers | DuckDB IRS Form 990 / federal grant / Form 941 ledger, read-only SQL sandbox, AST + POSIX `rlimit` Python sandbox, deterministic Decimal tax-compliance verifiers |
| **M2** | Stateful Multi-Agent DAG & HITL | 7-node typed `AuditGraph`, crash-safe SQLite checkpointing with optimistic version locking, crash recovery without re-running completed tool nodes, HITL pause/approve/reject |
| **M3** | Record-and-Replay & Guardrails | Content-addressed immutable trace cassettes (`--record` / `ledgertrace replay`), tool RBAC policy engine, EIN-preserving PII redactor, prompt-injection & tool-misuse detector, loop/token/cost circuit breakers |
| **M4** | Trajectory Eval Harness & CI Gate | 10-case Golden + Red-Team benchmark suite grading multiset tool-sequence F1, LCS order accuracy, argument schema validity, deterministic math reconciliation, loop rate, safety, and budgets in GitHub Actions |
| **M5** | OpenTelemetry & Failure Clustering | Root/node/tool OTel span instrumentation, `0600` JSONL span export, AWS CloudWatch EMF metrics (`LedgerTrace/AgentOps`), 12-category failure taxonomy, and deterministic Jaccard similarity root-cause clustering |
| **M6** | `$0/mo` AWS Terraform & Live API | DynamoDB `PAY_PER_REQUEST` checkpoint store, FastAPI + Mangum Docker Lambda control plane, Step Functions HITL orchestrator, S3 per-run trace archive, `AWS_IAM` Function URL, CloudWatch alarms, `$1/mo` AWS Budgets guardrail, CI `terraform-validate` |
| **M7** | Editorial Trajectory UI & Runbook | Editorial financial-ledger Trajectory Inspector & HITL Replay UI served at `GET /`, architecture README, and operations runbook (`docs/RUNBOOK.md`) |

---

## Verified Local & CI Benchmarks

- **Test Suite:** `99+` unit, integration, red-team, replay, observability, DynamoDB, and FastAPI tests passing (`pytest -v`, `ruff check .`).
- **Trajectory Eval PR Gate (`ledgertrace eval --seed`):**
  - **10 / 10** golden & red-team benchmark cases passing.
  - **1.0000** Tool-Sequence F1, **1.0000** LCS Order Accuracy, **1.0000** Deterministic Math Reconciliation, **100.0%** Safety Pass Rate, **0.00%** Tool Loop Rate.
- **Infrastructure Gate (`terraform-validate`):** `terraform fmt -check -recursive`, `terraform init -backend=false`, and `terraform validate` enforced on every PR.

---

## Quick Start (Local)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Seed local DuckDB financial & tax filings ledger
ledgertrace seed

# 2. Run a stateful multi-agent audit with OTel tracing and cassette recording
ledgertrace audit --ein 13-1624100 --trace-dir .ledgertrace/traces --record /tmp/audit_cassette.json

# 3. Replay deterministically offline at $0 LLM cost
ledgertrace replay /tmp/audit_cassette.json

# 4. Run the 10-case Golden + Red-Team Trajectory Eval Gate
ledgertrace eval --seed

# 5. Launch the editorial Trajectory Inspector & HITL UI + FastAPI control plane
uvicorn ledgertrace.serving.app:app --reload --port 8000
# Open http://127.0.0.1:8000/
```

---

## AWS Serverless Deployment (`$0/month` Idle)

See [`docs/RUNBOOK.md`](docs/RUNBOOK.md) for step-by-step Terraform bootstrap, immutable ECR image push, Lambda Function URL / `X-API-Key` configuration, HITL incident handling, and `$1/month` AWS Budgets verification.

```bash
cd infra/terraform
terraform init
terraform plan
```

## API Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /` | Editorial Trajectory Inspector & HITL Replay UI |
| `GET /health` | Service health, backend mode, and DuckDB ledger readiness |
| `GET /filings` | List seeded IRS Form 990 organizations |
| `POST /audits` | Start a new stateful multi-agent audit run |
| `GET /audits` / `GET /audits/{run_id}` | List or inspect persisted checkpoint state |
| `POST /audits/{run_id}/hitl` | Submit Human-in-the-Loop `APPROVE` or `REJECT` decision and auto-resume |
| `POST /audits/{run_id}/resume` | Resume an interrupted/crashed audit from its last checkpoint |
| `GET /traces` | Summarize local + S3-archived OpenTelemetry traces (`?run_id=...`) |
| `GET /triage` | Cluster failed runs into root-cause categories with remediation guidance |
| `POST /evals/run` | Execute the 10-case Golden + Red-Team Trajectory Eval Gate on demand |
