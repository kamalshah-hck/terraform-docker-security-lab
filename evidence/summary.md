# Lab 2 Phase A — Evidence Summary (fresh run, Sat 2026-12-19)

**AWS touched: NO.** Local phase only. Tools: Podman 4.9.3 (vfs storage,
chroot build isolation), Terraform 1.9.8, Trivy 0.77.0 (checksum-verified).

## Before → After at a glance

| Check | Insecure baseline (seeded) | Hardened |
|---|---|---|
| Base image | `python:latest` (unpinned) | `python:3.12.7-slim-bookworm` (pinned; digest `sha256:1c44018d…`) |
| Image size | 1.19 GB | 128 MB |
| Trivy CVEs (vuln+secret scan) | **4,847** (5 Critical, 569 High) | **629** (9 Critical, 140 High) — residual F-17: base patch is ~2y old |
| Runtime user | root (uid 0) | appuser uid 10001 |
| Secret handling | baked into image ENV + history | runtime `env_file` only; `/info` never returns it |
| Privileged | `true` | `false`; cap_drop ALL, no-new-privileges |
| Root FS | writable (root write test succeeded) | read-only + tmpfs `/tmp` noexec; uid-10001 writes denied |
| Build tools | gcc + curl shipped | absent |
| Build context | whole context copied (5 files in /app) | `app.py` only |
| Port publishing | 0.0.0.0:8080 (all interfaces) | 127.0.0.1:8080 (loopback) |
| Limits | none | 128m RAM, 0.50 CPU, pids 64 |
| Healthcheck | none | Dockerfile + Compose; live exit 0 |
| App responses | `Server: Python/3.15.3` leak, no headers, POST 501 | security headers, POST 405, unknown 404 |
| Terraform SG | all ports ← 0.0.0.0/0 | 8080 ← operator /32 only |
| Terraform IAM | `*:*` | logs-write-only on own log group |
| IMDS | v1 optional | v2 required, hop limit 1 |
| EBS | unencrypted | gp3 encrypted |
| Logging | none | CloudWatch 14d + monitoring |

**Findings: 17 total (3 Critical, 5 High, 7 Medium, 2 Low)** — 16 fixed,
1 residual (F-17). Full mapping with severity reasoning: `../findings.md`.

**Terraform checks:** `fmt -check` clean; `validate` Success; CIDR
guardrail proven live (`0.0.0.0/0` and `/24` rejected, `/32` passes).

**Honest runtime note:** this VM blocks OCI namespace operations
(`setns`/keyring denied), so containers could not be *started* via the OCI
runtime. Builds, image inspection, `podman create` HostConfig capture, and
rootfs export all ran for real; the apps were executed from their actual
exported image filesystems via chroot (hardened as uid 10001) and probed
over HTTP. Read-only/capability enforcement is evidenced at config +
filesystem-permission level here; the same flags enforce at runtime under
Docker/AWS.

**Next step (Phase B):** CloudShell plan package + brief in
`../cloudshell-plan/` — 6 resources to add, 0 destroy expected, ~$0.03 for
a 2-hour session if ever applied, SCP-blocked calls avoided by design.
Plan run needs Kamal's approval; apply needs a second approval on the
reviewed plan.

**Teardown:** local containers/images/rootfs/tars removed; nothing
persisting; port 8080 free (`15-teardown-fresh.txt`).
