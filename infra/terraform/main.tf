data "aws_caller_identity" "current" {}

locals {
  name_prefix = "${var.project_name}-${var.environment}"
  account_id  = data.aws_caller_identity.current.account_id
  create_app  = length(trimspace(var.lambda_image_uri)) > 0
}

# ------------------------------------------------------------------------------
# S3 Bucket: OpenTelemetry Traces, EMF Archives, and Replay Cassettes ($0 Free Tier)
# ------------------------------------------------------------------------------
resource "aws_s3_bucket" "traces" {
  bucket        = "${local.name_prefix}-traces-${local.account_id}"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "traces" {
  bucket                  = aws_s3_bucket.traces.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "traces" {
  bucket = aws_s3_bucket.traces.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "traces" {
  bucket = aws_s3_bucket.traces.id

  rule {
    id     = "expire-traces-30d"
    status = "Enabled"

    filter {
      prefix = "traces/"
    }

    expiration {
      days = 30
    }
  }
}

# ------------------------------------------------------------------------------
# DynamoDB Table: Crash-Safe AuditState Checkpoints ($0 Idle PAY_PER_REQUEST)
# ------------------------------------------------------------------------------
resource "aws_dynamodb_table" "checkpoints" {
  name         = "${local.name_prefix}-checkpoints"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "run_id"

  attribute {
    name = "run_id"
    type = "S"
  }

  server_side_encryption {
    enabled = true
  }
}

# ------------------------------------------------------------------------------
# ECR Repository: Docker Lambda Control Plane Image (Immutable Tags)
# ------------------------------------------------------------------------------
resource "aws_ecr_repository" "control_plane" {
  name                 = "${local.name_prefix}-api"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_lifecycle_policy" "control_plane" {
  repository = aws_ecr_repository.control_plane.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Expire only untagged images after 7 days so active or rolled-back tagged images are never deleted"
        selection = {
          tagStatus   = "untagged"
          countType   = "sinceImagePushed"
          countUnit   = "days"
          countNumber = 7
        }
        action = {
          type = "expire"
        }
      }
    ]
  })
}

# ------------------------------------------------------------------------------
# IAM Role & Least-Privilege Policy for LedgerTrace Lambda
# ------------------------------------------------------------------------------
resource "aws_iam_role" "lambda_exec" {
  name = "${local.name_prefix}-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "lambda_policy" {
  name = "${local.name_prefix}-lambda-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "CloudWatchLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:${var.aws_region}:${local.account_id}:log-group:/aws/lambda/${local.name_prefix}-api:*"
      },
      {
        Sid    = "DynamoDbCheckpoints"
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:Query",
          "dynamodb:Scan"
        ]
        Resource = aws_dynamodb_table.checkpoints.arn
      },
      {
        Sid    = "S3TraceArchive"
        Effect = "Allow"
        Action = [
          "s3:PutObject",
          "s3:GetObject",
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.traces.arn,
          "${aws_s3_bucket.traces.arn}/*"
        ]
      }
    ]
  })
}

# ------------------------------------------------------------------------------
# CloudWatch Log Group & Audit Failure Alarm
# ------------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "lambda_api" {
  name              = "/aws/lambda/${local.name_prefix}-api"
  retention_in_days = 14
}

resource "aws_cloudwatch_metric_alarm" "audit_failures" {
  alarm_name          = "${local.name_prefix}-audit-failures"
  alarm_description   = "Triggers when LedgerTrace emits AuditFailed >= 1 via CloudWatch EMF."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "AuditFailed"
  namespace           = "LedgerTrace/AgentOps"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  dimensions = {
    Environment = var.environment
    Status      = "FAILED"
  }
}

# ------------------------------------------------------------------------------
# Docker Lambda Function & Public Function URL ($0 Idle vs API Gateway)
# ------------------------------------------------------------------------------
resource "aws_lambda_function" "api" {
  count = local.create_app ? 1 : 0

  function_name = "${local.name_prefix}-api"
  role          = aws_iam_role.lambda_exec.arn
  package_type  = "Image"
  image_uri     = var.lambda_image_uri
  memory_size   = var.lambda_memory_mb
  timeout       = var.lambda_timeout_seconds

  environment {
    variables = {
      LEDGERTRACE_ENVIRONMENT         = var.environment
      LEDGERTRACE_AWS_REGION          = var.aws_region
      LEDGERTRACE_CHECKPOINT_BACKEND  = "dynamodb"
      LEDGERTRACE_DYNAMODB_TABLE_NAME = aws_dynamodb_table.checkpoints.name
      LEDGERTRACE_TRACE_S3_BUCKET     = aws_s3_bucket.traces.bucket
      LEDGERTRACE_TRACE_DIR           = "/tmp/ledgertrace/traces"
      LEDGERTRACE_LEDGER_DB_PATH      = "/var/task/filings.duckdb"
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.lambda_api,
    aws_iam_role_policy.lambda_policy,
  ]
}

resource "aws_lambda_function_url" "api" {
  count = local.create_app ? 1 : 0

  function_name      = aws_lambda_function.api[0].function_name
  authorization_type = var.function_url_auth_type

  cors {
    allow_credentials = false
    allow_origins     = ["*"]
    allow_methods     = ["GET", "POST"]
    allow_headers     = ["content-type", "x-api-key"]
    max_age           = 3600
  }
}

# ------------------------------------------------------------------------------
# Step Functions State Machine: Durable HITL Audit Orchestration ($0 Free Tier)
# ------------------------------------------------------------------------------
resource "aws_iam_role" "sfn_exec" {
  count = local.create_app ? 1 : 0
  name  = "${local.name_prefix}-sfn-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "states.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "sfn_invoke_lambda" {
  count = local.create_app ? 1 : 0
  name  = "${local.name_prefix}-sfn-invoke-lambda"
  role  = aws_iam_role.sfn_exec[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_function.api[0].arn
      }
    ]
  })
}

resource "aws_sfn_state_machine" "hitl_audit" {
  count    = local.create_app ? 1 : 0
  name     = "${local.name_prefix}-hitl-audit"
  role_arn = aws_iam_role.sfn_exec[0].arn

  definition = jsonencode({
    Comment = "LedgerTrace durable multi-agent financial audit with HITL routing and failure triage"
    StartAt = "StartAudit"
    States = {
      StartAudit = {
        Type     = "Task"
        Resource = aws_lambda_function.api[0].arn
        Parameters = {
          "ledgertrace_task" = "start_audit"
          "ein.$"            = "$.ein"
          "objective.$"      = "$.objective"
        }
        ResultPath = "$.audit"
        Next       = "EvaluateAuditStatus"
      }
      EvaluateAuditStatus = {
        Type = "Choice"
        Choices = [
          {
            Variable     = "$.audit.status"
            StringEquals = "PAUSED_HITL"
            Next         = "HitlApprovalRequired"
          },
          {
            Variable     = "$.audit.status"
            StringEquals = "FAILED"
            Next         = "RunFailureTriage"
          }
        ]
        Default = "AuditCompleted"
      }
      HitlApprovalRequired = {
        Type = "Pass"
        Result = {
          next_step = "POST /audits/{run_id}/hitl with decision=APPROVE|REJECT"
        }
        ResultPath = "$.hitl_instructions"
        End        = true
      }
      RunFailureTriage = {
        Type     = "Task"
        Resource = aws_lambda_function.api[0].arn
        Parameters = {
          "ledgertrace_task" = "triage"
          "limit"            = 200
        }
        ResultPath = "$.triage"
        End        = true
      }
      AuditCompleted = {
        Type = "Succeed"
      }
    }
  })
}

# ------------------------------------------------------------------------------
# AWS Budgets Guardrail ($1/month ceiling)
# ------------------------------------------------------------------------------
resource "aws_budgets_budget" "monthly_guardrail" {
  name         = "${local.name_prefix}-monthly-cost-guardrail"
  budget_type  = "COST"
  limit_amount = var.monthly_budget_limit_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = length(var.budget_alert_emails) > 0 ? [80, 100] : []
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = notification.value == 80 ? "ACTUAL" : "FORECASTED"
      subscriber_email_addresses = var.budget_alert_emails
    }
  }
}
