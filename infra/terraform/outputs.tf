output "traces_s3_bucket" {
  description = "Private S3 bucket storing OpenTelemetry spans and EMF archives."
  value       = aws_s3_bucket.traces.bucket
}

output "checkpoints_dynamodb_table" {
  description = "DynamoDB PAY_PER_REQUEST table persisting AuditState checkpoints."
  value       = aws_dynamodb_table.checkpoints.name
}

output "ecr_repository_url" {
  description = "ECR repository URL for pushing the LedgerTrace Docker Lambda image."
  value       = aws_ecr_repository.control_plane.repository_url
}

output "lambda_function_url" {
  description = "Public HTTPS Lambda Function URL for the LedgerTrace FastAPI control plane."
  value       = local.create_app ? aws_lambda_function_url.api[0].function_url : ""
}

output "step_functions_arn" {
  description = "ARN of the Step Functions HITL audit orchestration state machine."
  value       = local.create_app ? aws_sfn_state_machine.hitl_audit[0].arn : ""
}
