# Hardening Checklist — Secure Terraform + Docker Deployment

Run top to bottom on Saturday. For each control: run the **check**, confirm
the **expected secure result**, save the **evidence**. "Prevents" names the
insecure default (seeded-baseline item in brackets) the control kills.

---

## Docker image controls

### C-01 · Non-root runtime user [fixes B-02]
- **Check:** `docker exec secure-lab-app id` and `docker inspect secure-lab-app --format '{{.Config.User}}'`
- **Expected:** `uid=10001(appuser) gid=10001(appgroup)`; inspect shows `10001:10001`. Never `uid=0`.
- **Evidence:** `evidence/03-nonroot.txt` (+ screenshot)
- **Prevents:** Container escape / file-write impact as root; a compromised app process owning the container.
- **Fix if failing:** Add `USER appuser` in the Dockerfile and `user: "10001:10001"` in Compose; rebuild.

### C-02 · Pinned base image, no `:latest` [fixes B-01]
- **Check:** `grep '^FROM' app/Dockerfile` and `docker inspect secure-lab-app:1.0.0 --format '{{.RepoDigests}}'`
- **Expected:** `python:3.12.7-slim-bookworm` (upgrade to `@sha256:<digest>` pin after first pull Saturday); a recorded digest.
- **Evidence:** `evidence/01-build.txt` (digest line highlighted)
- **Prevents:** Silent base-image drift — rebuilding tomorrow silently shipping a different, possibly vulnerable OS.
- **Fix:** Pin the tag; record the digest; rebuild on base updates deliberately, not accidentally.

### C-03 · No secrets in the image [fixes B-03, B-08]
- **Check:** `docker history secure-lab-app:1.0.0` · `docker inspect secure-lab-app:1.0.0 | grep -i secret` · `grep -ri 'APP_SECRET=' app/Dockerfile app/docker-compose.yml`
- **Expected:** No secret value anywhere. `APP_SECRET` appears only as an env *name* at runtime (Compose `env_file`), never as a baked `ENV` value. Baseline contrast: `docker history secure-lab-app:insecure` **does** show the seeded fake secret.
- **Evidence:** `evidence/04-no-secrets.txt` (both images, labelled)
- **Prevents:** Anyone with the image extracting credentials from layers/history — the classic "secret in Docker image" breach.
- **Fix:** Runtime injection only (`env_file` locally; SSM SecureString / Secrets Manager on AWS); rotate anything ever baked.

### C-04 · Minimal image surface + `.dockerignore` [fixes B-04]
- **Check:** `docker images secure-lab-app` (size) · `docker run --rm secure-lab-app:1.0.0 ls -la /app` · `cat app/.dockerignore`
- **Expected:** Slim image (tens of MB, not ~1 GB full Python); `/app` contains only `app.py`; `.env`, tfstate, evidence excluded from context.
- **Evidence:** `evidence/05-image-surface.txt`
- **Prevents:** Shipping compilers, curl, and stray files (incl. `.env`) that hand an attacker tools and secrets.
- **Fix:** Slim/alpine base, copy only runtime files, keep `.dockerignore` strict.

### C-05 · Healthcheck present and passing [fixes B-05]
- **Check:** `docker ps` (STATUS shows `(healthy)`) · `curl -s http://127.0.0.1:8080/health`
- **Expected:** `(healthy)` after start period; `{"status": "healthy"}`.
- **Evidence:** `evidence/02-curl.txt` + `docker ps` screenshot
- **Prevents:** Dead-but-"running" containers silently black-holing traffic; orchestrators routing to a broken instance.
- **Fix:** `HEALTHCHECK` in Dockerfile + Compose healthcheck hitting `/health`.

## Compose runtime controls

### C-06 · Read-only root filesystem [fixes B-06]
- **Check:** `docker exec secure-lab-app sh -c 'touch /app/pwned' ; echo exit:$?` · `docker inspect secure-lab-app --format '{{.HostConfig.ReadonlyRootfs}}'`
- **Expected:** Write fails (`Read-only file system`, non-zero exit); inspect prints `true`. `/tmp` writes still work (tmpfs, `noexec,nosuid,nodev`).
- **Evidence:** `evidence/06-readonly.txt`
- **Prevents:** Malware persistence and tampering inside the container; forces stateless, replaceable containers.
- **Fix:** `read_only: true` + narrow `tmpfs` mounts for paths that truly need writes.

### C-07 · All capabilities dropped + no-new-privileges [fixes B-06]
- **Check:** `docker inspect secure-lab-app --format '{{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{.HostConfig.Privileged}}'`
- **Expected:** `[ALL]`, contains `no-new-privileges:true`, `Privileged=false`. Baseline contrast: insecure shows `Privileged=true`.
- **Evidence:** `evidence/06-readonly.txt` (same capture) or `evidence/13-inspect-insecure-image.txt`
- **Prevents:** Privilege escalation via capabilities (e.g. `CAP_SYS_ADMIN`, raw sockets) and setuid escalation.
- **Fix:** `cap_drop: [ALL]` (add back only proven-needed caps), `security_opt: [no-new-privileges:true]`, never `privileged: true`.

### C-08 · Loopback-only port publishing [fixes B-07]
- **Check:** `docker port secure-lab-app` · from another device/LAN host: `curl http://<machine-LAN-IP>:8080/` (should fail)
- **Expected:** `8080/tcp -> 127.0.0.1:8080`; LAN connection refused/timeout.
- **Evidence:** `evidence/02-curl.txt` (note the LAN-failure result)
- **Prevents:** Accidentally exposing a dev/lab service to the whole network/internet.
- **Fix:** Bind `127.0.0.1:8080:8080`; put a real reverse proxy + TLS in front for anything public.

### C-09 · Resource limits + bounded logs [fixes B-09]
- **Check:** `docker inspect secure-lab-app --format '{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}} {{.HostConfig.PidsLimit}}'` · `docker stats --no-stream secure-lab-app`
- **Expected:** Memory `134217728` (128 MiB), NanoCpus `500000000` (0.5), PidsLimit `64`; stats show the container well within limits; logs capped 10 MB × 3.
- **Evidence:** `evidence/05-image-surface.txt`
- **Prevents:** One runaway/compromised container starving the host (fork bombs, memory exhaustion, disk-filling logs).
- **Fix:** `mem_limit`, `cpus`, `pids_limit`, and `logging.options.max-size/max-file` on every service.

### C-10 · App-level hardening (headers, methods, secret handling)
- **Check:** `curl -si http://127.0.0.1:8080/` · `curl -s -X POST http://127.0.0.1:8080/` · `curl -s http://127.0.0.1:8080/info`
- **Expected:** CSP `default-src 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`; POST → `405`; `/info` shows `"secret_configured": true` and **no secret value**.
- **Evidence:** `evidence/02-curl.txt`
- **Prevents:** Clickjacking/MIME-sniffing, unexpected write methods, and secret leakage via API responses or logs.
- **Fix:** Security headers on every response, method allow-list, secrets never serialised or logged.

## Terraform / AWS controls (Phase B — plan evidence)

### C-11 · Least-privilege security group [fixes B-10]
- **Check:** `terraform show tfplan.binary | grep -A6 'aws_security_group'` (or plan text in `evidence/09-terraform-plan.txt`)
- **Expected:** Exactly one ingress rule: `8080/tcp` from the operator `/32`. No `0.0.0.0/0` ingress. Egress: 443 + VPC DNS only. Baseline contrast: `main.insecure.tf` opens `0-65535` to `0.0.0.0/0`.
- **Evidence:** `evidence/09-terraform-plan.txt`, `evidence/12-diff-terraform.txt`
- **Prevents:** Internet-wide port scanning/exploitation of every service on the box.
- **Fix:** Per-port, per-source rules; operator `/32` variable validated to reject `0.0.0.0/0`.

### C-12 · Least-privilege IAM (no wildcard) [fixes B-11]
- **Check:** `grep -n '"\*"' terraform/main.tf` · plan JSON: `terraform show -json tfplan.binary | grep -o '"Action":[^]]*]'`
- **Expected:** No bare `"*"` action/resource. Policy allows only `logs:CreateLogStream` + `logs:PutLogEvents` on `…log-group:/tf-docker-lab/app:*`.
- **Evidence:** `evidence/09-terraform-plan.txt`
- **Prevents:** A compromised instance becoming an account-wide admin (the prior lab's F-01 pattern).
- **Fix:** Scope actions **and** resources to the minimum; roles over users; no long-lived keys.

### C-13 · IMDSv2 required [fixes B-12]
- **Check:** `grep -A4 metadata_options terraform/main.tf`
- **Expected:** `http_tokens = "required"`, `http_put_response_hop_limit = 1`.
- **Evidence:** `evidence/09-terraform-plan.txt`
- **Prevents:** SSRF attacks stealing instance credentials from IMDSv1 (the Capital One pattern).
- **Fix:** `http_tokens = "required"` on every instance; hop limit 1 for containers.

### C-14 · Encrypted EBS + logging/monitoring [fixes B-13, B-14]
- **Check:** `grep -A4 root_block_device terraform/main.tf` · `grep -n 'retention_in_days\|monitoring' terraform/main.tf`
- **Expected:** `encrypted = true`, gp3; log group retention 14 days; `monitoring = true`.
- **Evidence:** `evidence/09-terraform-plan.txt`
- **Prevents:** Data exposure from unencrypted snapshots/volumes; blind spots with no logs or metrics.
- **Fix:** Encrypt every volume (account-level EBS encryption-by-default is already on from the prior lab — keep it on), ship logs to a retention-bounded group.

### C-15 · Plan safety gate (destroy = 0, no Sentinel-NHI impact)
- **Check:** `terraform plan` summary line + resource list; `terraform show tfplan.binary | grep -i sentinel` (expect: nothing)
- **Expected:** `Plan: N to add, 0 to change, 0 to destroy`; every resource prefixed `tf-docker-lab`; account output `8954••••1107`.
- **Evidence:** `evidence/09-terraform-plan.txt` + review sign-off note
- **Prevents:** Accidental destruction/modification of existing (Sentinel-NHI) infrastructure — the lab's hard safety rule.
- **Fix:** Never apply an unreviewed plan; stop on any destroy/replace or unfamiliar resource.

### C-16 · Static validation passes (fmt + validate)
- **Check:** `terraform fmt -check -diff && terraform validate`
- **Expected:** No diff; `Success! The configuration is valid.`
- **Evidence:** `evidence/08-validate.txt`
- **Prevents:** Shipping syntactically broken or inconsistently formatted IaC that fails mid-apply.
- **Fix:** `terraform fmt` the code; fix validation errors before planning.
