variable "aws_region" {
  description = "AWS region for the $0/mo idle LedgerTrace stack."
  type        = string
  default     = "eu-north-1"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "dev"
}

variable "project_name" {
  description = "Base resource name prefix."
  type        = string
  default     = "ledgertrace"
}

variable "lambda_image_uri" {
  description = "Container image URI in ECR for the LedgerTrace Lambda control plane. Leave empty during initial bootstrap before pushing the image."
  type        = string
  default     = ""
}

variable "lambda_memory_mb" {
  description = "Memory allocation for the LedgerTrace Lambda function in MB."
  type        = number
  default     = 1024
}

variable "lambda_timeout_seconds" {
  description = "Execution timeout for the LedgerTrace Lambda function in seconds."
  type        = number
  default     = 60
}

variable "monthly_budget_limit_usd" {
  description = "Monthly AWS Budgets cost ceiling in USD for the $0/mo idle guardrail."
  type        = string
  default     = "1"
}

variable "budget_alert_emails" {
  description = "Optional email addresses to receive AWS Budgets cost alerts."
  type        = list(string)
  default     = []
}

variable "function_url_auth_type" {
  description = "Authorization type for the Lambda Function URL. Defaults to AWS_IAM to prevent anonymous access."
  type        = string
  default     = "AWS_IAM"

  validation {
    condition     = contains(["AWS_IAM", "NONE"], var.function_url_auth_type)
    error_message = "function_url_auth_type must be either 'AWS_IAM' or 'NONE'."
  }
}
