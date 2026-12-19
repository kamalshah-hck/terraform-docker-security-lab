terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # Local state for the lab. NOTE: local state can contain sensitive values —
  # never commit terraform.tfstate. For a client engagement this would move to
  # an encrypted remote backend (S3 + DynamoDB lock) — see README. No S3 bucket
  # is created by this lab (s3:CreateBucket was SCP-blocked in the prior lab).
}
