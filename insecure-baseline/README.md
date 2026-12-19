# ⚠️ SEEDED INSECURE BASELINE — DO NOT DEPLOY

This folder is a **deliberately insecure** variant of the lab, created only so
Saturday's report can show a real before/after hardening comparison with
evidence (config diffs, `docker inspect` output, scanner findings).

**Rules:**
- Local-only. Never run `docker compose -f docker-compose.insecure.yml up`
  on any network-exposed machine, and **never** `terraform apply` the
  insecure Terraform. It exists for static comparison and, at most, a brief
  loopback-only local run to capture `docker inspect` evidence.
- Every secret-looking value here is a fake lab string (`SEEDED-FAKE-...`).
  No real credential exists in this folder.
- In the report, label every screenshot/output from this folder
  **"SEEDED insecure baseline (self-built lab)"** so no reader mistakes it
  for a client finding.

## Seeded weaknesses (each maps to a hardening control)

| # | Seeded weakness | Where | Hardened control that fixes it |
|---|---|---|---|
| B-01 | Base image `python:latest` (unpinned, moving target) | `Dockerfile.insecure` | Pinned `python:3.12.7-slim-bookworm` (+ digest pin Saturday) |
| B-02 | Container runs as **root** (no `USER`) | `Dockerfile.insecure` | Non-root UID 10001 |
| B-03 | Fake secret baked into image via `ENV` | `Dockerfile.insecure` | Runtime `env_file` only; `.dockerignore` excludes `.env` |
| B-04 | `curl` + build tools left in image, `COPY . .` (whole context incl. `.env`) | `Dockerfile.insecure` | Slim base, single-file copy, `.dockerignore` |
| B-05 | No `HEALTHCHECK` | `Dockerfile.insecure` | Healthcheck on `/health` |
| B-06 | `privileged: true`, all caps, writable root FS | `docker-compose.insecure.yml` | `cap_drop: ALL`, `read_only`, `no-new-privileges` |
| B-07 | Port published on `0.0.0.0` (all interfaces) | `docker-compose.insecure.yml` | `127.0.0.1:8080:8080` loopback only |
| B-08 | Secret in plaintext `environment:` | `docker-compose.insecure.yml` | `env_file` (git/docker-ignored) |
| B-09 | No resource limits / log rotation | `docker-compose.insecure.yml` | mem/cpu/pids limits, bounded json-file logs |
| B-10 | SG open: all ports from `0.0.0.0/0` | `main.insecure.tf` | Operator `/32` on app port only |
| B-11 | IAM policy `Action: "*", Resource: "*"` | `main.insecure.tf` | Log-write-only on own log-group ARN |
| B-12 | IMDSv1 allowed (`http_tokens = "optional"`) | `main.insecure.tf` | IMDSv2 `required`, hop limit 1 |
| B-13 | Unencrypted root EBS volume | `main.insecure.tf` | gp3 `encrypted = true` |
| B-14 | No log group / monitoring | `main.insecure.tf` | CloudWatch log group + detailed monitoring |

## Saturday evidence commands (local, loopback only)

```bash
# Config diffs (always safe)
diff -u insecure-baseline/Dockerfile.insecure app/Dockerfile > evidence/10-diff-dockerfile.txt
diff -u insecure-baseline/docker-compose.insecure.yml app/docker-compose.yml > evidence/11-diff-compose.txt
diff -u insecure-baseline/main.insecure.tf terraform/main.tf > evidence/12-diff-terraform.txt

# Optional: build BOTH images locally and inspect (do not publish insecure port beyond loopback)
docker build -f insecure-baseline/Dockerfile.insecure -t secure-lab-app:insecure ./insecure-baseline
docker inspect secure-lab-app:insecure > evidence/13-inspect-insecure-image.txt
docker run --rm secure-lab-app:insecure id > evidence/14-insecure-whoami.txt   # expect uid=0(root)
```
