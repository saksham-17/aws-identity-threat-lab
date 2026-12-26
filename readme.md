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
| 2 | Weak IAM setup + CloudTrail | ✅ |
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

## Lab environment (intentionally weak)

> These weaknesses exist ON PURPOSE. Do not copy these policies into real systems.

| Identity | Weakness | Used for |
|----------|----------|----------|
| `hannah-helpdesk` | `iam:CreateAccessKey` on any user | Key creation for another user |
| `alice-dev` | `iam:AttachUserPolicy` / `iam:PassRole` on `*` | Privilege escalation |
| `idlab-legacy-ops-role` | Trust policy allows the whole account | Suspicious role assumption |
| `carol-analyst` | Console user without MFA (password added at attack time) | Console login without MFA |
| `omar-ops` | `cloudtrail:*`, `s3:*`, `sts:AssumeRole` on `*` | Disable logging / expose bucket |
| `alex-admin` | Full administrator (high-value target) | Victim account |
| `idlab-readonly-role` | Correct, tightly scoped trust | Benign baseline |

Users are created **without credentials**. Passwords and keys are created by the
CLI only when an attack is run, and removed afterwards, so secrets never enter
Terraform state or Git.

## Logging

- One multi-region CloudTrail trail, management events only (read and write)
- Delivered to the lab S3 bucket with log file validation enabled
- Free-tier safe: no data events, no Insights, no CloudWatch Logs, no KMS
- Only one trail exists: additional trails would be billed
- Raw logs are git-ignored; they contain account IDs and IP addresses

## Attack simulations (Day 3)

Five atomic attacks were run against the lab's weak identities, timestamped in
`docs/attack-log.md`, to produce the evidence used for detection development:

1. Access key created for another user (helpdesk → admin-group user)
2. Privilege escalation via self-granted `AdministratorAccess`
3. Suspicious role assumption through an over-trusted IAM role
4. Console login with no MFA configured
5. CloudTrail logging disabled, and the lab bucket made briefly public

Every credential created for these exercises was deleted immediately after use.
Infrastructure drift from the public-bucket attack was detected and reverted
with `terraform plan` / `terraform apply`, rather than manual console changes.

## Detection pipeline (Day 4)

`detection/` contains:
- `parser.py` — reads CloudTrail `.json.gz` files into normalized events
- `enrich.py` — adds analyst context (key type, known weak identities, cross-identity targets, etc.)
- `severity.py` — transparent, rule-based Low/Medium/High/Critical scoring
- `sigma_rules/` — six Sigma YAML rules, one per attack, each tagged with its
  MITRE ATT&CK tactic and technique
- `sigma_matcher.py` — a small matcher supporting a useful subset of Sigma syntax
- `run_detections.py` — runs the full pipeline end to end

Run it:
```
cd detection
source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
python run_detections.py
```