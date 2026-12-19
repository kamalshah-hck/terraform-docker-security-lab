# Secure Terraform & Docker Deployment — Self-Built Lab

A security lab by **Kamal Shah** (cloud security & AWS engineering, final-year BS Cybersecurity at COMSATS University Islamabad): an intentionally insecure Docker/Terraform baseline was assessed, rebuilt to a hardened standard, **deployed live on AWS with Terraform, re-assessed while running (19/19 checks passed), and torn down the same day**.

> **Honest scope:** this is a self-built lab with seeded findings — not client work. The insecure baseline exists on purpose so every fix can be proven against it. One residual (F-17, base-image patch age) is documented openly in the report with a remediation roadmap.

## Results at a glance

| | Insecure baseline | Hardened (live-verified) |
|---|---|---|
| Image | `python:latest`, 1.19 GB, **4,847 CVEs** | `python:3.12.7-slim`, 128 MB, **629 CVEs** (−87%) |
| Container | root, privileged, writable FS, no limits | uid 10001, cap_drop ALL, read-only FS, 128 MiB / 0.5 CPU / pids 64 |
| Secret | baked into image layers | runtime only; API reports a boolean, never the value |
| Security group | all ports ← 0.0.0.0/0 | tcp/8080 ← operator /32 only; egress 443 + DNS; no SSH rule |
| IAM | `*:*` wildcard | logs-write-only on its own log group |
| Metadata | IMDSv1 allowed | IMDSv2 required, hop limit 1 |
| Storage | unencrypted EBS | gp3 encrypted |
| Logging | none | CloudWatch (14-day retention) + detailed monitoring |

**Findings:** 17 total (3 Critical, 5 High, 7 Medium, 2 Low) — 16 fixed, 1 residual (F-17). **Live AWS assessment:** 19/19 PASS. **Lab cost:** < US$0.05. **Teardown:** verified — Terraform state empty, role/profile/SG/log group gone, instance terminated.

## What's here

- `Secure-Terraform-Docker-Deployment-Assessment-Report.pdf` — the full 18-page assessment report (evidence, attack paths, fixes, live results, limitations)
- `terraform/` — hardened Terraform (6 resources: log group, IAM role/policy/profile, security group, EC2) + `main-deployed.tf` as applied (account ID masked)
- `app/` — hardened Docker app (non-root, pinned slim base, healthcheck, security headers)
- `insecure-baseline/` — the seeded vulnerable counterpart (for diffing; **do not deploy**)
- `findings.md` — weakness → fix map with severity reasoning
- `hardening-checklist.md` — the review checklist behind the findings
- `evidence/` — before/after summary, live 19-check results, HTTP transcripts, teardown verification

## Reproduce it

Local: build both images, scan with Trivy, compare against `evidence/summary.md`.
AWS (needs a budget guardrail first): `terraform init && terraform fmt -check && terraform validate`, then `terraform plan -var="operator_cidr=<your-ip>/32"` — expect **6 to add, 0 to change, 0 to destroy**. Review the plan before any apply; finish with `terraform destroy` and verify teardown.

## About

Kamal Shah — AWS cloud security reviews for small teams (IAM, exposure, logging), read-only and fixed-scope.
LinkedIn: https://www.linkedin.com/in/kamal-shah-hck/
