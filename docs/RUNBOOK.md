# LedgerTrace Operations Runbook

This runbook covers deploying, operating, triaging, and recovering **LedgerTrace** locally and on the `$0/month`-idle AWS serverless stack.

---

## 1. Environment Configuration

All settings use the `LEDGERTRACE_` environment prefix (`ledgertrace/config.py`):

| Variable | Default | Purpose |
| --- | --- | --- |
| `LEDGERTRACE_ENVIRONMENT` | `dev` | Environment label used in CloudWatch EMF dimensions and S3 prefixes |
| `LEDGERTRACE_CHECKPOINT_BACKEND` | `sqlite` | `sqlite` locally or `dynamodb` on AWS Lambda |
| `LEDGERTRACE_DYNAMODB_TABLE_NAME` | `None` | Required when `LEDGERTRACE_CHECKPOINT_BACKEND=dynamodb` |
| `LEDGERTRACE_TRACE_S3_BUCKET` | `None` | Optional S3 bucket for per-invocation `traces/{env}/{run_id}/{trace_id}_spans.jsonl` archival |
| `LEDGERTRACE_AWS_REGION` | `eu-north-1` | AWS region for DynamoDB and S3 clients |
| `LEDGERTRACE_API_KEY` | `None` | Optional secret enforced via constant-time `X-API-Key` header on all non-health API endpoints |
| `LEDGERTRACE_LEDGER_DB_PATH` | `.ledgertrace/filings.duckdb` | Path to DuckDB ledger (`/var/task/filings.duckdb` inside Lambda container) |
| `LEDGERTRACE_TRACE_DIR` | `.ledgertrace/traces` | Local directory for OTel JSONL spans and CloudWatch EMF metrics (`/tmp/ledgertrace/traces` on Lambda) |

---

## 2. `$0/month` AWS Bootstrap & Deployment

### Step 1: Provision Base Infrastructure (ECR, DynamoDB, S3, `$1/mo` Budget)
```bash
cd infra/terraform
terraform init
terraform apply -var="aws_region=eu-north-1" -var="environment=dev"
```
Leaving `lambda_image_uri` empty during initial bootstrap provisions the ECR repository, DynamoDB `PAY_PER_REQUEST` table, private S3 trace bucket (30-day lifecycle), IAM roles, CloudWatch alarm, and `$1/month` AWS Budgets guardrail first.

### Step 2: Build & Push an Immutable Docker Lambda Image
ECR is configured with `IMMUTABLE` tags and an untagged-only 7-day lifecycle policy so active and rolled-back images are never deleted. Always tag with a git SHA (never `:latest`):

```bash
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
REGION=eu-north-1
SHA=$(git rev-parse --short HEAD)
REPO="${ACCOUNT_ID}.dkr.ecr.${REGION}.amazonaws.com/ledgertrace-dev-api"

aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "${ACCOUNT_ID}.dkr.ecr.${REGION}.amazonaws.com"
docker build -f Dockerfile.lambda -t "${REPO}:${SHA}" .
docker push "${REPO}:${SHA}"
```

### Step 3: Deploy Lambda Function, Function URL & Step Functions HITL Orchestrator
```bash
cd infra/terraform
terraform apply \
  -var="aws_region=eu-north-1" \
  -var="environment=dev" \
  -var="lambda_image_uri=${REPO}:${SHA}"
```
By default, `function_url_auth_type` is `AWS_IAM` to prevent anonymous access. If enabling a public portfolio demo URL (`-var="function_url_auth_type=NONE"`), set `LEDGERTRACE_API_KEY` on the Lambda function to protect write and inspection routes.

---

## 3. Incident Response & Failure Triage

### Inspecting Failed Runs
1. **CLI:** `ledgertrace triage --checkpoint-path <path>` or **API:** `GET /triage`.
2. Review the deterministic failure category:
   - `PROMPT_INJECTION_BLOCKED`: Red-team or adversarial input caught before tool execution; inspect the caller/objective.
   - `RBAC_POLICY_VIOLATION`: Agent attempted a tool not allowed for its role; review `ledgertrace/guardrails/policies.py`.
   - `LOOP_CIRCUIT_BREAKER` / `BUDGET_EXCEEDED`: Agent repeated identical tool calls or exceeded token/USD cap; inspect tool args in `GET /audits/{run_id}` and `GET /traces?run_id=<id>`.
   - `SQL_SANDBOX_ERROR` / `PYTHON_SANDBOX_ERROR`: Malformed query, read-only violation, disallowed AST import, or timeout/memory cap hit.
   - `VERIFIER_OR_DATA_ERROR`: Missing Form 990 filing or reconciliation error; verify DuckDB seed integrity.
   - `TRANSIENT_NODE_CRASH`: Resume safely without re-running completed tool nodes via `POST /audits/{run_id}/resume` or `ledgertrace resume <run_id>`.

### Deterministic Offline Incident Replay
Record a failing or high-stakes audit to an immutable cassette (`--record cassette.json`) and replay it offline at `$0` LLM cost to verify fixes before opening a PR:
```bash
ledgertrace replay cassette.json --json
```

---

## 4. Human-in-the-Loop (HITL) Operations

When the `critic` node flags high-severity IRS Form 990, federal grant, or payroll-tax anomalies, execution checkpoints at `PAUSED_HITL`:
- **UI:** Open `GET /`, select the paused run in the Checkpoint Ledger, review flagged anomalies, enter reviewer identity + notes, and click **Approve & Resume** or **Reject & Halt**.
- **API:** `POST /audits/{run_id}/hitl` with `{"decision": "APPROVE" | "REJECT", "reviewer": "...", "notes": "..."}`.
- **Concurrency Safety:** Both SQLite and DynamoDB enforce optimistic version locking (`expected_version`). Competing reviewer decisions fail cleanly with HTTP `409 Conflict` instead of silently overwriting a prior decision.

---

## 5. Cost Guardrails (`$0/month` Idle Verification)

- **DynamoDB:** `PAY_PER_REQUEST` (Always Free tier: 25 GB storage, 25 WCU/RCU equivalent).
- **Lambda:** Container image invoked on-demand (Always Free tier: 1M requests + 400,000 GB-seconds/month).
- **S3 Traces:** Private SSE-S3 bucket with 30-day automatic object expiration under `traces/`.
- **CloudWatch Logs:** 14-day retention on `/aws/lambda/ledgertrace-<env>-api`.
- **AWS Budgets:** `$1/month` ceiling (`aws_budgets_budget.monthly_guardrail`) with 80% actual and 100% forecasted alerts when `budget_alert_emails` is supplied.
- **Teardown:** Run `terraform destroy` in `infra/terraform/` to remove all cloud resources cleanly (empty the S3 trace bucket first because `force_destroy = false` protects against accidental data loss).
