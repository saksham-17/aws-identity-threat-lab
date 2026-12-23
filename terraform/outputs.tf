output "bucket_name" {
  value = aws_s3_bucket.lab.id
}

output "account_id" {
  value = data.aws_caller_identity.current.account_id
}

output "trail_name" {
  value = aws_cloudtrail.main.name
}

output "lab_users" {
  value = sort(keys(local.lab_users))
}

output "legacy_ops_role_arn" {
  value = aws_iam_role.legacy_ops.arn
}

output "console_signin_url" {
  value = "https://${data.aws_caller_identity.current.account_id}.signin.aws.amazon.com/console"
}