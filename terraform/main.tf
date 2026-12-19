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
      ${var.container_image}
  EOT

  tags = {
    Name = "${var.lab_name}-app"
  }
}
