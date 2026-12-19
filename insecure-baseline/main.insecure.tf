# ⚠️ SEEDED INSECURE BASELINE — NEVER APPLY. Static comparison evidence only.
# This file is intentionally NOT valid as a deployable root module alongside
# ../terraform (kept in its own folder, no backend/provider wiring for apply).
# Seeded flaws: open security group, wildcard IAM, IMDSv1, unencrypted EBS,
# no logging/monitoring.

resource "aws_security_group" "insecure" {
  name        = "SEEDED-insecure-open-sg"
  description = "SEEDED FLAW: all ports open to the internet"

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 65535
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_role_policy" "insecure" {
  name = "SEEDED-insecure-admin"
  role = "SEEDED-role"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_instance" "insecure" {
  ami           = "ami-SEEDED0000000000"
  instance_type = "t3.micro"

  # SEEDED FLAW: IMDSv1 allowed (SSRF can steal instance credentials)
  metadata_options {
    http_tokens = "optional"
  }

  # SEEDED FLAW: unencrypted root volume
  root_block_device {
    encrypted = false
  }
}
