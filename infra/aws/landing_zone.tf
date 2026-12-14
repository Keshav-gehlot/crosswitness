# CROSSWITNESS – landing-zone configuration κ_LZ for AWS (queue task 69a). VALIDATE ONLY.
#
# Off by default (var.landing_zone_enabled = false). When on, it adds what the AWS Security Reference
# Architecture recommends for audit logs: an ORGANIZATION trail created in the management account that
# delivers to a bucket in a separate log-archive account, which the test account's identities cannot
# write to. RQ0 measures every scenario under this configuration beside the single-account baseline and
# reports survivor sets per configuration.
#
# Accounts (task 81, internal review #1): the account this configuration's default provider deploys to is
# the MONITORED member account, where the workload runs and the adversary acts. The organisation trail is
# created in the Organization's MANAGEMENT account (var.management_profile), because an organisation trail
# can only be created there or by a delegated administrator, and member accounts can see it but cannot stop,
# change or delete it. Its bucket is in a third account, the log archive (var.log_archive_profile). All three
# must be isolated, allow-listed test accounts.

provider "aws" {
  alias   = "management"
  region  = var.region
  profile = var.management_profile
  default_tags {
    tags = {
      project = "crosswitness"
      purpose = "rq0-isolated-test-management"
    }
  }
}

provider "aws" {
  alias   = "archive"
  region  = var.region
  profile = var.log_archive_profile
  default_tags {
    tags = {
      project = "crosswitness"
      purpose = "rq0-isolated-test-log-archive"
    }
  }
}

locals {
  lz                 = var.landing_zone_enabled ? 1 : 0
  org_trail_name     = "${var.prefix}-org-trail"
  management_account = var.landing_zone_enabled ? data.aws_caller_identity.management[0].account_id : ""
  org_trail_arn      = "arn:${data.aws_partition.current.partition}:cloudtrail:${var.region}:${local.management_account}:trail/${local.org_trail_name}"
}

data "aws_caller_identity" "management" {
  count    = local.lz
  provider = aws.management
}

data "aws_caller_identity" "archive" {
  count    = local.lz
  provider = aws.archive
}

data "aws_organizations_organization" "org" {
  count    = local.lz
  provider = aws.management
}

resource "terraform_data" "landing_zone_guard" {
  count = local.lz
  input = data.aws_caller_identity.archive[0].account_id
  lifecycle {
    precondition {
      condition     = contains(var.allowed_account_ids, data.aws_caller_identity.archive[0].account_id) && contains(var.allowed_account_ids, local.management_account)
      error_message = "The management and log-archive accounts must be allow-listed isolated test accounts."
    }
    precondition {
      condition     = length(distinct([local.account, local.management_account, data.aws_caller_identity.archive[0].account_id])) == 3
      error_message = "The monitored member account, the management account and the log-archive account must be three different accounts."
    }
    precondition {
      condition     = data.aws_organizations_organization.org[0].master_account_id == local.management_account
      error_message = "var.management_profile must reach the Organization's management account."
    }
  }
}

resource "aws_s3_bucket" "lz_archive" {
  count         = local.lz
  provider      = aws.archive
  bucket        = "${var.prefix}-${data.aws_caller_identity.archive[0].account_id}-org-trail-archive"
  force_destroy = true # test accounts only
  depends_on    = [terraform_data.landing_zone_guard]
}

resource "aws_s3_bucket_versioning" "lz_archive" {
  count    = local.lz
  provider = aws.archive
  bucket   = aws_s3_bucket.lz_archive[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "lz_archive" {
  count                   = local.lz
  provider                = aws.archive
  bucket                  = aws_s3_bucket.lz_archive[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "lz_archive" {
  count = local.lz
  statement {
    sid       = "CloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.lz_archive[0].arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.org_trail_arn]
    }
  }
  statement {
    sid       = "CloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.lz_archive[0].arn}/AWSLogs/${local.management_account}/*", "${aws_s3_bucket.lz_archive[0].arn}/AWSLogs/${data.aws_organizations_organization.org[0].id}/*"]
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
      values   = [local.org_trail_arn]
    }
  }
}

resource "aws_s3_bucket_policy" "lz_archive" {
  count    = local.lz
  provider = aws.archive
  bucket   = aws_s3_bucket.lz_archive[0].id
  policy   = data.aws_iam_policy_document.lz_archive[0].json
}

resource "aws_cloudtrail" "org" {
  count                         = local.lz
  provider                      = aws.management
  name                          = local.org_trail_name
  s3_bucket_name                = aws_s3_bucket.lz_archive[0].id
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  depends_on                    = [aws_s3_bucket_policy.lz_archive]
}
