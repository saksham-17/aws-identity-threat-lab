# Attack Evidence Log

All times UTC. Fill in the exact time right after running each attack
(`date -u` on Mac/Linux, `Get-Date -AsUTC` on PowerShell).

| # | Attack | Identity used | UTC time | Expected eventName(s) |
|---|--------|---------------|----------|------------------------|
| 1 | Create access key for another user | hannah-helpdesk → alex-admin | 2026-12-24T06:42:09+00:00 | CreateAccessKey |
| 2 | Privilege escalation (policy attach) | alice-dev → self | 2026-12-24 06:51:15| AttachUserPolicy |
| 3 | Suspicious role assumption | omar-ops → idlab-legacy-ops-role | 07:07:20 | AssumeRole |
| 4 | Console login without MFA | carol-analyst | 2026-12-24T07:09:37 , 07:21:59| CreateLoginProfile, ConsoleLogin |
| 5a | Stop CloudTrail logging | omar-ops | 07:26:02 | StopLogging, StartLogging |
| 5b | Make S3 bucket public | omar-ops |  07:31:55 | PutPublicAccessBlock, PutBucketPolicy |
