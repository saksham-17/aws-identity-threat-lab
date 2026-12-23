# ---------- 1. Helpdesk: manage keys for ANY user (should be limited) ----------
data "aws_iam_policy_document" "helpdesk_keys" {
  statement {
    sid    = "ManageAnyUserKeys"
    effect = "Allow"
    actions = [
      "iam:ListUsers",
      "iam:GetUser",
      "iam:ListAccessKeys",
      "iam:CreateAccessKey",
      "iam:UpdateAccessKey",
      "iam:DeleteAccessKey",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "helpdesk_keys" {
  name        = "${var.project_name}-helpdesk-keys"
  description = "WEAK BY DESIGN: manage access keys for any user"
  policy      = data.aws_iam_policy_document.helpdesk_keys.json
}

# ---------- 2. Developer: edit IAM permissions on ANY user ----------
data "aws_iam_policy_document" "dev_iam_edit" {
  statement {
    sid    = "EditAnyUserPermissions"
    effect = "Allow"
    actions = [
      "iam:ListUsers",
      "iam:ListPolicies",
      "iam:ListAttachedUserPolicies",
      "iam:AttachUserPolicy",
      "iam:PutUserPolicy",
      "iam:PassRole",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "dev_iam_edit" {
  name        = "${var.project_name}-dev-iam-edit"
  description = "WEAK BY DESIGN: attach policies to any user, PassRole on *"
  policy      = data.aws_iam_policy_document.dev_iam_edit.json
}

# ---------- 3. Ops: everything on CloudTrail and S3, plus role assumption ----------
data "aws_iam_policy_document" "ops_broad" {
  statement {
    sid    = "BroadOps"
    effect = "Allow"
    actions = [
      "cloudtrail:*",
      "s3:*",
      "sts:AssumeRole",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "ops_broad" {
  name        = "${var.project_name}-ops-broad"
  description = "WEAK BY DESIGN: wildcard CloudTrail and S3, AssumeRole on *"
  policy      = data.aws_iam_policy_document.ops_broad.json
}

# ---------- Attach policies to groups ----------
resource "aws_iam_group_policy_attachment" "admins" {
  group      = aws_iam_group.lab["admins"].name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_group_policy_attachment" "analysts" {
  group      = aws_iam_group.lab["analysts"].name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_group_policy_attachment" "helpdesk" {
  group      = aws_iam_group.lab["helpdesk"].name
  policy_arn = aws_iam_policy.helpdesk_keys.arn
}

resource "aws_iam_group_policy_attachment" "developers" {
  group      = aws_iam_group.lab["developers"].name
  policy_arn = aws_iam_policy.dev_iam_edit.arn
}

resource "aws_iam_group_policy_attachment" "ops" {
  group      = aws_iam_group.lab["ops"].name
  policy_arn = aws_iam_policy.ops_broad.arn
}