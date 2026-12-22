# AWS Identity Threat Detection & Hardening Lab

A deliberately weak AWS identity environment, built with Terraform, attacked
with the AWS CLI, and defended with detection rules, a CloudTrail parser, a
misconfiguration scanner, and an automated response.

> ⚠️ Lab only. Run in a dedicated, throwaway AWS account on the Free plan.
> Never use real data. Run `terraform destroy` when finished.

## Status
| Day | Focus | Status |
|-----|-------|--------|
| 1 | Account hardening, Terraform baseline, budget alert | ✅ |
| 2 | Weak IAM setup + CloudTrail | ⬜ |
| 3 | Attack simulations | ⬜ |
| 4 | CloudTrail parser + Sigma rules | ⬜ |
| 5 | Tests + GitHub Actions | ⬜ |
| 6 | Scanner + auto-response | ⬜ |
| 7 | Incident report + findings page | ⬜ |

## Prerequisites
AWS account (Free plan), AWS CLI v2, Terraform >= 1.6, Python 3.10+, Git.

## Setup
1. Create an IAM admin user and configure a CLI profile: `aws configure --profile lab-admin`
2. `cd terraform && cp terraform.tfvars.example terraform.tfvars` and set your email
3. `terraform init && terraform plan -out=tfplan && terraform apply tfplan`

## Teardown
`cd terraform && terraform destroy`

## Cost safety
- Free plan account, region `us-east-1`
- Monthly budget alert at $1 (gross spend, credits excluded)
- No KMS, NAT gateways, or EC2; AES256 (SSE-S3) encryption only
- Never enable AWS Organizations or IAM Identity Center on this account
  (this upgrades the account to the Paid plan and forfeits credits)

## Security notes
- Terraform state and tfvars are git-ignored. No credentials are in this repo.
- The `lab-admin` key is long-lived by design for the lab and is deleted at the end.