# Terraform — Secure AWS Deployment (Phase B: validate + plan only)

Secure-by-default AWS deployment for the containerised lab app. **This phase
ends at a reviewed plan. No `terraform apply` runs without Kamal's explicit
approval.**

## What it creates (only after an approved apply)

| Resource | Hardening |
|---|---|
| IAM role + instance profile | Write-only to its own CloudWatch log group; no wildcard, no keys, no console login |
| CloudWatch log group | 14-day retention (variable) |
| Security group | App port from operator `/32` only; HTTPS + VPC-DNS egress only; no SSH |
| EC2 instance (t3.micro) | IMDSv2 required (hop limit 1), encrypted gp3 root volume, detailed monitoring, EBS-optimized, hardened `docker run` flags in user data |

Every resource is prefixed `tf-docker-lab` and tagged `Lab=tf-docker-lab` so
it can never be confused with Sentinel-NHI resources, which this config
never reads for modification and never touches.

## What it deliberately does NOT create — and why (SCP lessons)

Kamal's prior free-plan lab (account `8954••••1107`, ap-southeast-2) proved
the free-plan SCP blocks these calls. This config is designed around that:

| Blocked last time | Design response here |
|---|---|
| `ec2:CreateVpc` | No VPC/subnet creation — deploys into the existing default VPC (or a `vpc_id` you pass in) |
| `s3:CreateBucket` | No S3 bucket, no S3 state backend — local state for the lab (client work: encrypted remote backend) |
| `iam:CreateLoginProfile` | No IAM user or console login — instance role only |
| `ec2:DescribeImages` | No `aws_ami` data source — AMI resolved via the public SSM parameter for Amazon Linux 2023 |

Resources still carrying SCP risk (marked `[SCP-RISK]` in `main.tf`):
security-group creation/ingress, IAM role/policy creation, and
`ec2:RunInstances`. None were in the previously blocked list, but the
free-plan SCP may still restrict them. **If an approved apply blocks on one,
stop, record the exact error as evidence, and fall back to the Phase A
local-Docker evidence core** — the report is written so the lab still stands.

The existing `$5` budget guardrail (`portfolio-lab-guardrail`) already
protects the account and is not recreated here.

## Plan-review steps (Saturday runbook, ~30 min)

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars   # set operator_cidr to your /32
terraform fmt -check -diff
terraform init            # downloads the AWS provider; creates .terraform/
terraform validate
terraform plan -out=tfplan.binary
terraform show tfplan.binary > ../evidence/09-terraform-plan.txt
```

**Review checklist before asking Kamal to approve any apply:**

1. `account_id` output / provider identity is `8954••••1107` — stop if not.
2. Plan summary shows **destroy = 0** and **replace = 0**. Anything else: stop.
3. Every resource to be created is prefixed `tf-docker-lab`; no Sentinel-NHI
   resource appears in the plan at all.
4. Security-group ingress shows exactly one rule: `8080/tcp` from your `/32`.
   No `0.0.0.0/0` ingress anywhere.
5. IAM policy JSON contains no `"*"` action and no bare `"*"` resource.
6. Instance shows `http_tokens = "required"` and root volume `encrypted = true`.
7. Cost sanity: t3.micro + 8 GiB gp3 + log group ≈ a few dollars/month if left
   running; teardown (`terraform destroy`, separately approved) returns it to $0.
8. Save the reviewed plan text into `evidence/` and note the date/time + who reviewed.
9. **Apply-only gate:** `container_image` points at the built `secure-lab-app`
   image (digest-pinned, pushed to a registry Kamal controls) — not the bare
   `python:3.12.7-slim-bookworm` default, which will not serve the app.

## Teardown (only after an approved apply, separately approved)

```bash
terraform plan -destroy   # review: only tf-docker-lab resources
terraform destroy         # then verify in console: instance terminated, SG/role/log group gone
```

## State safety

`terraform.tfstate` can contain sensitive values. It is git-ignored; never
commit it, never paste it into a report. For client engagements, use an
encrypted remote backend with state locking instead of local state.
