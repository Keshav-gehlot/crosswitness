# CROSSWITNESS – AWS landing-zone configuration κ_LZ for RQ0 (queue task 69).
#
# VALIDATE ONLY. Nothing here has been applied. `terraform validate` runs in CI; `plan`/`apply` need
# Keshav's credentials, an isolated test organisation and his decision (queue task 9). Preconditions
# refuse to plan unless the management account and the log-archive account are both listed in
# var.allowed_account_ids.
#
# What it builds, after the AWS Security Reference Architecture's pattern of an organisation trail that
# delivers to a separate log-archive account:
# - in the log-archive account: a versioned bucket whose policy lets CloudTrail write only for this
#   organisation trail, and lets no principal of the workload accounts delete or overwrite files
# - in the management account: a multi-Region organisation trail with log-file validation that delivers
#   to that bucket
# RQ0 runs every scenario once against the single-account baseline (infra/aws) and once against this
# configuration, and reports survivor sets per configuration.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      project = "crosswitness"
      purpose = "rq0-landing-zone"
    }
  }
}

provider "aws" {
  alias  = "archive"
  region = var.region
  assume_role {
    role_arn = var.archive_role_arn
  }
  default_tags {
    tags = {
      project = "crosswitness"
      purpose = "rq0-landing-zone"
    }
  }
}

data "aws_caller_identity" "management" {}
data "aws_caller_identity" "archive" {
  provider = aws.archive
}
data "aws_partition" "current" {}
data "aws_organizations_organization" "org" {}

resource "terraform_data" "isolation_guard" {
  input = [data.aws_caller_identity.management.account_id, data.aws_caller_identity.archive.account_id]
  lifecycle {
    precondition {
      condition     = contains(var.allowed_account_ids, data.aws_caller_identity.management.account_id) && contains(var.allowed_account_ids, data.aws_caller_identity.archive.account_id)
      error_message = "The management or log-archive account is not in allowed_account_ids. CROSSWITNESS runs only in an isolated test organisation."
    }
    precondition {
      condition     = data.aws_caller_identity.management.account_id != data.aws_caller_identity.archive.account_id
      error_message = "The log-archive account must be a different account from the management account."
    }
  }
}

locals {
  management = data.aws_caller_identity.management.account_id
  archive    = data.aws_caller_identity.archive.account_id
  bucket     = "${var.prefix}-lz-archive-${local.archive}"
  trail_name = "${var.prefix}-org-trail"
  trail_arn  = "arn:${data.aws_partition.current.partition}:cloudtrail:${var.region}:${local.management}:trail/${local.trail_name}"
}

# --- Log-archive account ---------------------------------------------------------------------------------
resource "aws_s3_bucket" "archive" {
  provider      = aws.archive
  bucket        = local.bucket
  force_destroy = false
  depends_on    = [terraform_data.isolation_guard]
}

resource "aws_s3_bucket_versioning" "archive" {
  provider = aws.archive
  bucket   = aws_s3_bucket.archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "archive" {
  provider                = aws.archive
  bucket                  = aws_s3_bucket.archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "archive" {
  statement {
    sid       = "CloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.archive.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
  statement {
    sid       = "CloudTrailWriteOrgTrail"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.archive.arn}/AWSLogs/${local.management}/*", "${aws_s3_bucket.archive.arn}/AWSLogs/${data.aws_organizations_organization.org.id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
  statement {
    sid       = "NoDeleteOrOverwriteFromOutsideArchive"
    effect    = "Deny"
    actions   = ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutLifecycleConfiguration", "s3:DeleteBucket", "s3:PutBucketPolicy"]
    resources = [aws_s3_bucket.archive.arn, "${aws_s3_bucket.archive.arn}/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalAccount"
      values   = [local.archive]
    }
  }
}

resource "aws_s3_bucket_policy" "archive" {
  provider = aws.archive
  bucket   = aws_s3_bucket.archive.id
  policy   = data.aws_iam_policy_document.archive.json
}

# --- Management account: organisation trail -------------------------------------------------------------
resource "aws_cloudtrail" "org" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.archive.id
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  depends_on                    = [aws_s3_bucket_policy.archive, terraform_data.isolation_guard]
}
