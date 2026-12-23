locals {
  # user name => group name
  lab_users = {
    "alex-admin"      = "admins"
    "alice-dev"       = "developers"
    "hannah-helpdesk" = "helpdesk"
    "omar-ops"        = "ops"
    "carol-analyst"   = "analysts"
  }

  # the unique set of group names
  lab_groups = toset(values(local.lab_users))
}

resource "aws_iam_group" "lab" {
  for_each = local.lab_groups
  name     = each.key
}

# force_destroy lets `terraform destroy` remove users even if keys or
# passwords were added outside Terraform (our Day 3 attacks do that).
resource "aws_iam_user" "lab" {
  for_each      = local.lab_users
  name          = each.key
  force_destroy = true
}

resource "aws_iam_user_group_membership" "lab" {
  for_each = local.lab_users
  user     = aws_iam_user.lab[each.key].name
  groups   = [aws_iam_group.lab[each.value].name]
}