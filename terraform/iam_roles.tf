# ---------- Role 1: legacy-ops-role (loose trust, on purpose) ----------
# Trusting the account "root" means ANY identity in this account that
# has sts:AssumeRole permission can assume this role.
data "aws_iam_policy_document" "legacy_ops_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
}

data "aws_iam_policy_document" "legacy_ops_permissions" {
  statement {
    sid       = "ReadIam"
    effect    = "Allow"
    actions   = ["iam:List*", "iam:Get*"]
    resources = ["*"]
  }

  statement {
    sid     = "FullAccessToLabBucket"
    effect  = "Allow"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.lab.arn,
      "${aws_s3_bucket.lab.arn}/*",
    ]
  }
}

resource "aws_iam_policy" "legacy_ops" {
  name        = "${var.project_name}-legacy-ops-permissions"
  description = "WEAK BY DESIGN: IAM read plus full access to the lab bucket"
  policy      = data.aws_iam_policy_document.legacy_ops_permissions.json
}

resource "aws_iam_role" "legacy_ops" {
  name               = "${var.project_name}-legacy-ops-role"
  description        = "WEAK BY DESIGN: trusts the whole account"
  assume_role_policy = data.aws_iam_policy_document.legacy_ops_trust.json
}

resource "aws_iam_role_policy_attachment" "legacy_ops" {
  role       = aws_iam_role.legacy_ops.name
  policy_arn = aws_iam_policy.legacy_ops.arn
}

# ---------- Role 2: readonly-role (correctly configured, our "benign" baseline) ----------
# Trust names ONE specific user, not the whole account.
data "aws_iam_policy_document" "readonly_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [aws_iam_user.lab["carol-analyst"].arn]
    }
  }
}

resource "aws_iam_role" "readonly" {
  name               = "${var.project_name}-readonly-role"
  description        = "Tight trust: only carol-analyst may assume this read-only role"
  assume_role_policy = data.aws_iam_policy_document.readonly_trust.json
}

resource "aws_iam_role_policy_attachment" "readonly" {
  role       = aws_iam_role.readonly.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}