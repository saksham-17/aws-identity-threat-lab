output "bucket_name" {
  value = aws_s3_bucket.lab.id
}

output "account_id" {
  value = data.aws_caller_identity.current.account_id
}