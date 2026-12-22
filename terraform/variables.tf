variable "aws_region" {
  description = "Region for all resources. IAM events are logged in us-east-1."
  type        = string
  default     = "us-east-1"
}

variable "aws_profile" {
  description = "AWS CLI profile Terraform should use."
  type        = string
  default     = "lab-admin"
}

variable "project_name" {
  description = "Short prefix for resource names."
  type        = string
  default     = "idlab"
}

variable "budget_email" {
  description = "Email address that receives budget alerts."
  type        = string
}

variable "monthly_budget_usd" {
  description = "Monthly cost threshold in USD."
  type        = string
  default     = "1.0"
}