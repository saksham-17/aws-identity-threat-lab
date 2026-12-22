data "aws_caller_identity" "current" {}

locals {
  # Bucket names are global across all of AWS; the account ID makes ours unique.
  bucket_name = "${var.project_name}-lab-${data.aws_caller_identity.current.account_id}"
}

# The single lab bucket. CloudTrail logs land here (Day 2) and it is also
# the target for the "make bucket public" attack (Day 4).
resource "aws_s3_bucket" "lab" {
  bucket        = local.bucket_name
  force_destroy = true # lets `terraform destroy` delete it even when it contains logs
}

resource "aws_s3_bucket_public_access_block" "lab" {
  bucket                  = aws_s3_bucket.lab.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# SSE-S3 (AES256) is free. KMS keys cost money, so we avoid them.
resource "aws_s3_bucket_server_side_encryption_configuration" "lab" {
  bucket = aws_s3_bucket.lab.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "lab" {
  bucket = aws_s3_bucket.lab.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Keep storage tiny: expire everything after 30 days.
resource "aws_s3_bucket_lifecycle_configuration" "lab" {
  bucket = aws_s3_bucket.lab.id

  rule {
    id     = "expire-old-logs"
    status = "Enabled"

    filter {}

    expiration {
      days = 30
    }

    noncurrent_version_expiration {
      noncurrent_days = 7
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  depends_on = [aws_s3_bucket_versioning.lab]
}