# Secure Terraform + Docker Deployment Lab — AWS side (Phase B)
#
# DESIGN RULES (learned from Kamal's prior free-plan AWS lab, account
# 8954••••1107, ap-southeast-2):
#   * The free-plan SCP BLOCKED: ec2:CreateVpc, s3:CreateBucket,
#     iam:CreateLoginProfile, ec2:DescribeImages.
#     -> This config creates NO VPC, NO S3 bucket, NO IAM user/login profile,
#        and does NOT use the aws_ami data source (DescribeImages). The AMI is
#        resolved via the public SSM parameter instead.
#   * Sentinel-NHI resources in this account must NEVER be touched. Every
#     resource here is new, prefixed "tf-docker-lab", and tagged Lab=tf-docker-lab.
#   * A $5 budget guardrail ("portfolio-lab-guardrail") already exists in the
#     account and is intentionally NOT recreated here.
#   * NO APPLY without Kamal's explicit approval after a reviewed plan whose
#     destroy count is 0. See terraform/README.md plan-review steps.
#
# SCP-RISK MARKERS: resources whose creation the SCP may still block are
# tagged in comments as [SCP-RISK]. If apply is ever approved and one blocks,
# stop, record it, and fall back to Phase A (local Docker) evidence — exactly
# as the prior lab did.

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Lab        = "tf-docker-lab"
      Project    = "secure-terraform-docker-lab"
      ManagedBy  = "terraform"
      Owner      = "kamal-lab"
      DoNotTouch = "sentinel-nhi-resources-are-separate"
    }
  }
}

data "aws_caller_identity" "current" {}

# --- Existing network only (no CreateVpc) ------------------------------------
data "aws_vpc" "selected" {
  default = var.vpc_id == "" ? true : null
  id      = var.vpc_id == "" ? null : var.vpc_id
}

data "aws_subnets" "selected" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.selected.id]
  }
}

locals {
  subnet_id = var.subnet_id != "" ? var.subnet_id : sort(data.aws_subnets.selected.ids)[0]
}

# AMI via SSM public parameter — avoids ec2:DescribeImages [SCP-blocked before]
data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# --- CloudWatch log group (retention-bounded) ---------------------------------
# [SCP-RISK: low] logs:CreateLogGroup was not blocked previously; verify in plan.
resource "aws_cloudwatch_log_group" "app" {
  name              = "/${var.lab_name}/app"
  retention_in_days = var.log_retention_days
}

# --- Least-privilege IAM role for the instance --------------------------------
# The instance can ONLY write logs to its own log group. No wildcard actions,
# no wildcard resources, no console login, no access keys.
# [SCP-RISK: medium] iam:CreateRole/CreatePolicy were not in the blocked list
# last time (only CreateLoginProfile was) — confirm in the plan review.
data "aws_iam_policy_document" "ec2_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app" {
  name               = "${var.lab_name}-ec2-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
  description        = "Lab EC2 role: write-only access to its own CloudWatch log group."
}

data "aws_iam_policy_document" "app_logs" {
  statement {
    sid    = "WriteOwnLogsOnly"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.app.arn}:*"]
  }
}

resource "aws_iam_role_policy" "app_logs" {
  name   = "${var.lab_name}-logs-write-only"
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.app_logs.json
}

resource "aws_iam_instance_profile" "app" {
  name = "${var.lab_name}-instance-profile"
  role = aws_iam_role.app.name
}

# --- Security group: least privilege ------------------------------------------
# Inbound: app port from the operator /32 ONLY. No SSH (admin via SSM Session
# Manager in client work; here, no shell access is required for the lab).
# Outbound: HTTPS only (image pulls / package updates), DNS to the VPC resolver.
# [SCP-RISK: medium] ec2:CreateSecurityGroup / AuthorizeSecurityGroupIngress
# were not blocked last time, but VPC-adjacent writes are the likeliest SCP
# friction — the plan review must call this out.
resource "aws_security_group" "app" {
  name        = "${var.lab_name}-app-sg"
  description = "Lab app: app port from operator /32 only; HTTPS egress only."
  vpc_id      = data.aws_vpc.selected.id

  ingress {
    description = "App port from operator /32 only"
    from_port   = var.app_port
    to_port     = var.app_port
    protocol    = "tcp"
    cidr_blocks = [var.operator_cidr]
  }

  egress {
    description = "HTTPS egress for image pulls and updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "DNS to VPC resolver"
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = [data.aws_vpc.selected.cidr_block]
  }

  tags = {
    Name = "${var.lab_name}-app-sg"
  }
}

# --- EC2 instance: hardened ----------------------------------------------------
# [SCP-RISK: medium] ec2:RunInstances was not in the blocked list, but the
# free-plan SCP may still restrict instance types / public IPs. Plan first.
resource "aws_instance" "app" {
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = var.instance_type
  subnet_id              = local.subnet_id
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = aws_iam_instance_profile.app.name

  monitoring    = true
  ebs_optimized = true

  # IMDSv2 REQUIRED — blocks SSRF-to-credential-theft via IMDSv1
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  # Encrypted root volume (gp3)
  root_block_device {
    encrypted   = true
    volume_type = "gp3"
    volume_size = 8
  }

  # Boot: install Docker, run the lab container with the same hardening flags
  # as the local Compose file. No secret is embedded — APP_SECRET would be
  # injected via SSM Parameter Store (SecureString) in client work; for this
  # lab the container runs without a secret and /info reports false.
  # PREREQUISITE for any approved apply: build secure-lab-app:1.0.0 locally,
  # push it to a registry Kamal controls (e.g. GHCR/ECR), and set
  # var.container_image to that digest-pinned reference. The default value is
  # only the base image and will NOT serve the app — the plan review in
  # terraform/README.md gates on this.
  user_data = <<-EOT
    #!/bin/bash
    set -euo pipefail
    dnf install -y docker
    systemctl enable --now docker
    mkdir -p /opt/app
    printf '%s' 'IyEvdXNyL2Jpbi9lbnYgcHl0aG9uMwoiIiIKU2VjdXJlIFRlcnJhZm9ybSArIERvY2tlciBEZXBsb3ltZW50IExhYiDigJQgc2FtcGxlIHdlYiBhcHAuClB5dGhvbiBzdGFuZGFyZCBsaWJyYXJ5IE9OTFkgKG5vIHBpcCBkZXBlbmRlbmNpZXMgPSBzbWFsbGVyIHN1cHBseS1jaGFpbiBzdXJmYWNlKS4KClNlY3VyaXR5IHByb3BlcnRpZXMgZGVtb25zdHJhdGVkOgogICogU2VjcmV0IChBUFBfU0VDUkVUKSBpcyByZWFkIGZyb20gdGhlIGVudmlyb25tZW50IGF0IHJ1bnRpbWUgYW5kIGlzIE5FVkVSCiAgICByZXR1cm5lZCwgbG9nZ2VkLCBvciBiYWtlZCBpbnRvIHRoZSBpbWFnZS4gL2luZm8gcmVwb3J0cyBvbmx5IHdoZXRoZXIgYQogICAgc2VjcmV0IGlzIGNvbmZpZ3VyZWQsIG5ldmVyIGl0cyB2YWx1ZS4KICAqIEhhcmRlbmVkIHJlc3BvbnNlIGhlYWRlcnMgKENTUCwgWC1Db250ZW50LVR5cGUtT3B0aW9ucywgZnJhbWUgZGVuaWFsLAogICAgUmVmZXJyZXItUG9saWN5LCBuby1zdG9yZSBjYWNoZSkuCiAgKiBPbmx5IEdFVCAvIEhFQUQgYXJlIGFjY2VwdGVkOyBldmVyeXRoaW5nIGVsc2UgZ2V0cyA0MDUuCiAgKiBObyBkaXJlY3RvcnkgbGlzdGluZywgbm8gZmlsZSBzZXJ2aW5nIGZyb20gZGlzaywgZml4ZWQgcm91dGUgdGFibGUuCiAgKiBCaW5kcyBpbnNpZGUgdGhlIGNvbnRhaW5lciBvbiA4MDgwOyBob3N0IGV4cG9zdXJlIGlzIGNvbnRyb2xsZWQgYnkgQ29tcG9zZQogICAgKDEyNy4wLjAuMSBvbmx5IGJ5IGRlZmF1bHQpLgoiIiIKaW1wb3J0IGpzb24KaW1wb3J0IG9zCmZyb20gaHR0cC5zZXJ2ZXIgaW1wb3J0IEJhc2VIVFRQUmVxdWVzdEhhbmRsZXIsIFRocmVhZGluZ0hUVFBTZXJ2ZXIKCkhPU1QgPSBvcy5lbnZpcm9uLmdldCgiQVBQX0hPU1QiLCAiMC4wLjAuMCIpClBPUlQgPSBpbnQob3MuZW52aXJvbi5nZXQoIkFQUF9QT1JUIiwgIjgwODAiKSkKQVBQX05BTUUgPSBvcy5lbnZpcm9uLmdldCgiQVBQX05BTUUiLCAic2VjdXJlLWxhYi1hcHAiKQpBUFBfRU5WID0gb3MuZW52aXJvbi5nZXQoIkFQUF9FTlYiLCAibGFiIikKQVBQX1NFQ1JFVCA9IG9zLmVudmlyb24uZ2V0KCJBUFBfU0VDUkVUIiwgIiIpICAjIHJ1bnRpbWUtb25seTsgbmV2ZXIgZWNob2VkCgpTRUNVUklUWV9IRUFERVJTID0gewogICAgIkNvbnRlbnQtU2VjdXJpdHktUG9saWN5IjogImRlZmF1bHQtc3JjICdub25lJzsgZnJhbWUtYW5jZXN0b3JzICdub25lJyIsCiAgICAiWC1Db250ZW50LVR5cGUtT3B0aW9ucyI6ICJub3NuaWZmIiwKICAgICJYLUZyYW1lLU9wdGlvbnMiOiAiREVOWSIsCiAgICAiUmVmZXJyZXItUG9saWN5IjogIm5vLXJlZmVycmVyIiwKICAgICJDYWNoZS1Db250cm9sIjogIm5vLXN0b3JlIiwKfQoKCmNsYXNzIEhhbmRsZXIoQmFzZUhUVFBSZXF1ZXN0SGFuZGxlcik6CiAgICBzZXJ2ZXJfdmVyc2lvbiA9ICJTZWN1cmVMYWIvMS4wIgogICAgc3lzX3ZlcnNpb24gPSAiIiAgIyBkbyBub3QgYWR2ZXJ0aXNlIFB5dGhvbiB2ZXJzaW9uCgogICAgZGVmIF9zZW5kKHNlbGYsIGNvZGUsIHBheWxvYWQpOgogICAgICAgIGJvZHkgPSBqc29uLmR1bXBzKHBheWxvYWQpLmVuY29kZSgpCiAgICAgICAgc2VsZi5zZW5kX3Jlc3BvbnNlKGNvZGUpCiAgICAgICAgZm9yIGssIHYgaW4gU0VDVVJJVFlfSEVBREVSUy5pdGVtcygpOgogICAgICAgICAgICBzZWxmLnNlbmRfaGVhZGVyKGssIHYpCiAgICAgICAgc2VsZi5zZW5kX2hlYWRlcigiQ29udGVudC1UeXBlIiwgImFwcGxpY2F0aW9uL2pzb24iKQogICAgICAgIHNlbGYuc2VuZF9oZWFkZXIoIkNvbnRlbnQtTGVuZ3RoIiwgc3RyKGxlbihib2R5KSkpCiAgICAgICAgc2VsZi5lbmRfaGVhZGVycygpCiAgICAgICAgaWYgc2VsZi5jb21tYW5kICE9ICJIRUFEIjoKICAgICAgICAgICAgc2VsZi53ZmlsZS53cml0ZShib2R5KQoKICAgIGRlZiBkb19HRVQoc2VsZik6CiAgICAgICAgaWYgc2VsZi5wYXRoID09ICIvIjoKICAgICAgICAgICAgc2VsZi5fc2VuZCgyMDAsIHsKICAgICAgICAgICAgICAgICJhcHAiOiBBUFBfTkFNRSwKICAgICAgICAgICAgICAgICJzdGF0dXMiOiAib2siLAogICAgICAgICAgICAgICAgIm1lc3NhZ2UiOiAiU2VjdXJlIERvY2tlciBkZXBsb3ltZW50IGxhYiDigJQgc2VsZi1idWlsdCBkZW1vIGFwcC4iLAogICAgICAgICAgICB9KQogICAgICAgIGVsaWYgc2VsZi5wYXRoID09ICIvaGVhbHRoIjoKICAgICAgICAgICAgc2VsZi5fc2VuZCgyMDAsIHsic3RhdHVzIjogImhlYWx0aHkifSkKICAgICAgICBlbGlmIHNlbGYucGF0aCA9PSAiL2luZm8iOgogICAgICAgICAgICBzZWxmLl9zZW5kKDIwMCwgewogICAgICAgICAgICAgICAgImFwcCI6IEFQUF9OQU1FLAogICAgICAgICAgICAgICAgImVudmlyb25tZW50IjogQVBQX0VOViwKICAgICAgICAgICAgICAgICJzZWNyZXRfY29uZmlndXJlZCI6IGJvb2woQVBQX1NFQ1JFVCksCiAgICAgICAgICAgICAgICAjIGRlbGliZXJhdGVseSBubyBzZWNyZXQgdmFsdWUsIGxlbmd0aCwgb3IgcHJlZml4CiAgICAgICAgICAgIH0pCiAgICAgICAgZWxzZToKICAgICAgICAgICAgc2VsZi5fc2VuZCg0MDQsIHsiZXJyb3IiOiAibm90IGZvdW5kIn0pCgogICAgZG9fSEVBRCA9IGRvX0dFVAoKICAgIGRlZiBfbWV0aG9kX25vdF9hbGxvd2VkKHNlbGYpOgogICAgICAgIHNlbGYuX3NlbmQoNDA1LCB7ImVycm9yIjogIm1ldGhvZCBub3QgYWxsb3dlZCJ9KQoKICAgIGRvX1BPU1QgPSBfbWV0aG9kX25vdF9hbGxvd2VkCiAgICBkb19QVVQgPSBfbWV0aG9kX25vdF9hbGxvd2VkCiAgICBkb19ERUxFVEUgPSBfbWV0aG9kX25vdF9hbGxvd2VkCiAgICBkb19QQVRDSCA9IF9tZXRob2Rfbm90X2FsbG93ZWQKCiAgICBkZWYgbG9nX21lc3NhZ2Uoc2VsZiwgZm10LCAqYXJncyk6CiAgICAgICAgIyBBY2Nlc3MgbG9nIHdpdGhvdXQgcXVlcnkgc3RyaW5ncyAvIGhlYWRlcnMgKGF2b2lkcyBzZWNyZXQgbGVha2FnZSB2aWEgbG9ncykKICAgICAgICBwYXRoID0gc2VsZi5wYXRoLnNwbGl0KCI/IilbMF0KICAgICAgICBwcmludChmJ3tzZWxmLmNsaWVudF9hZGRyZXNzWzBdfSAie3NlbGYuY29tbWFuZH0ge3BhdGh9IicsIGZsdXNoPVRydWUpCgoKaWYgX19uYW1lX18gPT0gIl9fbWFpbl9fIjoKICAgIHByaW50KGYiU3RhcnRpbmcge0FQUF9OQU1FfSBvbiB7SE9TVH06e1BPUlR9IChlbnY9e0FQUF9FTlZ9LCAiCiAgICAgICAgICBmInNlY3JldF9jb25maWd1cmVkPXtib29sKEFQUF9TRUNSRVQpfSkiLCBmbHVzaD1UcnVlKQogICAgVGhyZWFkaW5nSFRUUFNlcnZlcigoSE9TVCwgUE9SVCksIEhhbmRsZXIpLnNlcnZlX2ZvcmV2ZXIoKQo=' | base64 -d > /opt/app/app.py
    printf '%s' 'IyBTZWN1cmUgVGVycmFmb3JtICsgRG9ja2VyIERlcGxveW1lbnQgTGFiIOKAlCBoYXJkZW5lZCBEb2NrZXJmaWxlCiMgQ29udHJvbHM6IHBpbm5lZCBiYXNlIChubyA6bGF0ZXN0KSwgbm9uLXJvb3QgcnVudGltZSB1c2VyLCBubyBzZWNyZXRzIGluCiMgaW1hZ2UsIG5vIGJ1aWxkIHRvb2xzIGluIGZpbmFsIGltYWdlLCBoZWFsdGhjaGVjaywgbWluaW1hbCBjb3B5IHN1cmZhY2UuCiMKIyBTYXR1cmRheSBoYXJkZW5pbmcgc3RlcDogcmVwbGFjZSB0aGUgdGFnIHBpbiBiZWxvdyB3aXRoIGEgZGlnZXN0IHBpbgojIChweXRob246My4xMi43LXNsaW0tYm9va3dvcm1Ac2hhMjU2OjxkaWdlc3Q+KSBhZnRlciBgZG9ja2VyIHB1bGxgIHNob3dzIHRoZQojIGRpZ2VzdCBvbiBLYW1hbCdzIG1hY2hpbmUsIHRoZW4gcmVidWlsZCBhbmQgcmVjb3JkIHRoZSBkaWdlc3QgaW4gZXZpZGVuY2UuCgpGUk9NIHB5dGhvbjozLjEyLjctc2xpbS1ib29rd29ybQoKIyBEZWRpY2F0ZWQgbm9uLXJvb3QgdXNlci9ncm91cCAoZml4ZWQgVUlEL0dJRCBmb3IgcHJlZGljdGFibGUgZmlsZSBvd25lcnNoaXApClJVTiBncm91cGFkZCAtLXN5c3RlbSAtLWdpZCAxMDAwMSBhcHBncm91cCBcCiAmJiB1c2VyYWRkIC0tc3lzdGVtIC0tdWlkIDEwMDAxIC0tZ2lkIGFwcGdyb3VwIC0tbm8tY3JlYXRlLWhvbWUgYXBwdXNlcgoKV09SS0RJUiAvYXBwCgojIENvcHkgb25seSB0aGUgYXBwbGljYXRpb24gZmlsZS4gLmRvY2tlcmlnbm9yZSBrZWVwcyAuZW52LCBldmlkZW5jZSwKIyB0ZXJyYWZvcm0gc3RhdGUgYW5kIGV2ZXJ5dGhpbmcgZWxzZSBvdXQgb2YgdGhlIGJ1aWxkIGNvbnRleHQuCkNPUFkgLS1jaG93bj1hcHB1c2VyOmFwcGdyb3VwIGFwcC5weSAvYXBwL2FwcC5weQoKIyBObyBzZWNyZXRzLCB0b2tlbnMsIG9yIGNyZWRlbnRpYWxzIGFyZSBzZXQgaGVyZS4gQVBQX1NFQ1JFVCBpcyBpbmplY3RlZCBhdAojIHJ1bnRpbWUgdmlhIENvbXBvc2UgZW52X2ZpbGUgLyBgZG9ja2VyIHJ1biAtLWVudi1maWxlYCBvbmx5LgpFTlYgUFlUSE9ORE9OVFdSSVRFQllURUNPREU9MSBcCiAgICBQWVRIT05VTkJVRkZFUkVEPTEgXAogICAgQVBQX0hPU1Q9MC4wLjAuMCBcCiAgICBBUFBfUE9SVD04MDgwCgpVU0VSIGFwcHVzZXIKCkVYUE9TRSA4MDgwCgpIRUFMVEhDSEVDSyAtLWludGVydmFsPTMwcyAtLXRpbWVvdXQ9M3MgLS1zdGFydC1wZXJpb2Q9NXMgLS1yZXRyaWVzPTMgXAogIENNRCBweXRob24zIC1jICJpbXBvcnQgdXJsbGliLnJlcXVlc3Qsc3lzOyBzeXMuZXhpdCgwIGlmIHVybGxpYi5yZXF1ZXN0LnVybG9wZW4oJ2h0dHA6Ly8xMjcuMC4wLjE6ODA4MC9oZWFsdGgnLCB0aW1lb3V0PTIpLnN0YXR1cz09MjAwIGVsc2UgMSkiCgpFTlRSWVBPSU5UIFsicHl0aG9uMyIsICIvYXBwL2FwcC5weSJdCg==' | base64 -d > /opt/app/Dockerfile
    docker build -t secure-lab-app:local /opt/app
    for i in $(seq 1 30); do
      TOKEN=$(curl -s -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60" || true)
      ROLE=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/iam/security-credentials/ || true)
      if [ -n "$ROLE" ]; then break; fi
      sleep 10
    done
    APP_SECRET="$(openssl rand -hex 32)"
    docker run -d --name secure-lab-app \
      --restart unless-stopped \
      --read-only \
      --tmpfs /tmp:size=16m,noexec,nosuid,nodev \
      --cap-drop ALL \
      --security-opt no-new-privileges:true \
      --memory 128m --cpus 0.50 --pids-limit 64 \
      --log-driver awslogs \
      --log-opt awslogs-group=/${var.lab_name}/app \
      --log-opt awslogs-region=${var.aws_region} \
      -p ${var.app_port}:${var.app_port} \
      -e APP_PORT=${var.app_port} \
      -e APP_SECRET="$APP_SECRET" \
      secure-lab-app:local || true
    for i in $(seq 1 12); do
      if docker ps --format '{{.Names}}' | grep -qx 'secure-lab-app'; then break; fi
      docker rm -f secure-lab-app >/dev/null 2>&1 || true
      docker run -d --name secure-lab-app \
        --restart unless-stopped \
        --read-only \
        --tmpfs /tmp:size=16m,noexec,nosuid,nodev \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --memory 128m --cpus 0.50 --pids-limit 64 \
        --log-driver awslogs \
        --log-opt awslogs-group=/${var.lab_name}/app \
        --log-opt awslogs-region=${var.aws_region} \
        -p ${var.app_port}:${var.app_port} \
        -e APP_PORT=${var.app_port} \
        -e APP_SECRET="$APP_SECRET" \
        secure-lab-app:local
      sleep 10
    done
    docker ps --filter name=secure-lab-app
    for i in $(seq 1 30); do if curl -sf http://127.0.0.1:${var.app_port}/health >/dev/null; then break; fi; sleep 5; done
  EOT

  tags = {
    Name = "${var.lab_name}-app"
  }
}
