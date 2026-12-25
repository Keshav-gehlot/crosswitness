# CROSSWITNESS – AWS baseline for an ISOLATED test account (task 7).
#
# VALIDATE ONLY. Nothing here has been applied. `terraform validate` runs in CI; `plan`/`apply` need
# Keshav's credentials, an isolated account and his decision (queue task 9). A precondition refuses
# to plan against any account not listed in var.allowed_account_ids.
#
# What it builds (the fixed baseline each RQ0 scenario starts from):
# - a KMS key for the trail (V4) and a log bucket with versioning (V5, S4)
# - a multi-region trail with log-file validation, KMS encryption and CloudWatch Logs delivery (S1, S2)
# - a CloudWatch log group with fixed retention (S4)
# - an EBS volume and a snapshot of it (S6); optionally a small instance (S8, off by default)
# - a read-only identity for the defender (VEPA reads with it; it can write nothing in this account)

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
      purpose = "rq0-isolated-test"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

resource "terraform_data" "isolation_guard" {
  input = data.aws_caller_identity.current.account_id
  lifecycle {
    precondition {
      condition     = contains(var.allowed_account_ids, data.aws_caller_identity.current.account_id)
      error_message = "This account is not in allowed_account_ids. CROSSWITNESS runs only in isolated test accounts."
    }
  }
}

locals {
  account = data.aws_caller_identity.current.account_id
  name    = "${var.prefix}-${local.account}"
}

# --- KMS key for the trail ---------------------------------------------------------------------------
data "aws_iam_policy_document" "trail_key" {
  statement {
    sid       = "AccountAdmin"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${local.account}:root"]
    }
  }
  statement {
    sid       = "CloudTrailEncrypt"
    actions   = ["kms:GenerateDataKey*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:${data.aws_partition.current.partition}:cloudtrail:*:${local.account}:trail/*"]
    }
  }
  statement {
    # On its own: DescribeKey carries no encryption context, so the condition above would refuse it.
    sid       = "CloudTrailDescribeKey"
    actions   = ["kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:cloudtrail:*:${local.account}:trail/*"]
    }
  }
  statement {
    sid       = "ReadersDecrypt"
    actions   = ["kms:Decrypt", "kms:ReEncryptFrom"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${local.account}:root"]
    }
    condition {
      test     = "StringEquals"
      variable = "kms:CallerAccount"
      values   = [local.account]
    }
  }
}

resource "aws_kms_key" "trail" {
  description             = "CROSSWITNESS trail key (test account)"
  deletion_window_in_days = 7
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.trail_key.json
}

resource "aws_kms_alias" "trail" {
  name          = "alias/${var.prefix}-trail"
  target_key_id = aws_kms_key.trail.key_id
}

# --- Log bucket ----------------------------------------------------------------------------------------
resource "aws_s3_bucket" "logs" {
  bucket        = "${local.name}-trail-logs"
  force_destroy = true # test account only: lets clean-up remove the bucket after a run
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# S3 server access logs for the log bucket (internal review #1): object-level reads and deletions of
# delivered log files that the trail's management events do not record. A separate bucket, so that an
# operation on the log bucket cannot remove its own access records; delivery is best effort (S3 User Guide).
resource "aws_s3_bucket" "access_logs" {
  bucket        = "${local.name}-access-logs"
  force_destroy = true # test account only
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket                  = aws_s3_bucket.access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "access_logs" {
  statement {
    sid       = "S3ServerAccessLogsPolicy"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.access_logs.arn}/logs/*"]
    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [aws_s3_bucket.logs.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account]
    }
  }
}

resource "aws_s3_bucket_policy" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  policy = data.aws_iam_policy_document.access_logs.json
}

resource "aws_s3_bucket_logging" "logs" {
  bucket        = aws_s3_bucket.logs.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "logs/"
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    id     = "baseline-retention"
    status = "Enabled"
    filter {}
    expiration {
      days = var.log_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = var.log_retention_days
    }
  }
}

data "aws_iam_policy_document" "logs_bucket" {
  statement {
    sid       = "CloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.logs.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:cloudtrail:${var.region}:${local.account}:trail/${var.prefix}-trail"]
    }
  }
  statement {
    sid       = "CloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.logs.arn}/AWSLogs/${local.account}/*"]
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
      values   = ["arn:${data.aws_partition.current.partition}:cloudtrail:${var.region}:${local.account}:trail/${var.prefix}-trail"]
    }
  }
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = data.aws_iam_policy_document.logs_bucket.json
}

# --- CloudWatch Logs delivery ---------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "trail" {
  name              = "/crosswitness/${var.prefix}/cloudtrail"
  retention_in_days = var.log_retention_days
}

data "aws_iam_policy_document" "cloudtrail_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "trail_to_cwl" {
  name               = "${var.prefix}-trail-to-cwl"
  assume_role_policy = data.aws_iam_policy_document.cloudtrail_assume.json
}

data "aws_iam_policy_document" "trail_to_cwl" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.trail.arn}:*"]
  }
}

resource "aws_iam_role_policy" "trail_to_cwl" {
  role   = aws_iam_role.trail_to_cwl.id
  policy = data.aws_iam_policy_document.trail_to_cwl.json
}

# --- The trail -------------------------------------------------------------------------------------------
resource "aws_cloudtrail" "main" {
  name                          = "${var.prefix}-trail"
  s3_bucket_name                = aws_s3_bucket.logs.id
  is_multi_region_trail         = var.multi_region_trail
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.trail.arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.trail_to_cwl.arn

  # Baseline selectors: all management events (S1 narrows these in its runs).
  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  depends_on = [aws_s3_bucket_policy.logs, aws_iam_role_policy.trail_to_cwl, terraform_data.isolation_guard]
}

# --- Disk state for S6 (and S8 optionally) ----------------------------------------------------------------
data "aws_availability_zones" "available" {
  state = "available"
}

# A customer managed key for the evidence volume, so the reader can be granted decrypt for EBS direct reads
# of its snapshots (internal review #1, 14 Dec 2026: with the AWS managed key the reader had no stated grant).
resource "aws_kms_key" "evidence" {
  description             = "CROSSWITNESS evidence volume key (test account)"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}

# Marker bucket (PROTOCOL P2): AWS markers are PutBucketTagging calls on this bucket. It is part of the
# baseline and never the target of an operation (internal review #1: it was named but not created).
resource "aws_s3_bucket" "markers" {
  bucket        = "${var.prefix}-${local.account}-markers"
  force_destroy = true # test accounts only
}

resource "aws_s3_bucket_public_access_block" "markers" {
  bucket                  = aws_s3_bucket.markers.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_ebs_volume" "evidence" {
  availability_zone = data.aws_availability_zones.available.names[0]
  size              = 1
  type              = "gp3"
  encrypted         = true
  kms_key_id        = aws_kms_key.evidence.arn
}

resource "aws_ebs_snapshot" "evidence" {
  volume_id   = aws_ebs_volume.evidence.id
  description = "CROSSWITNESS baseline snapshot (S6 deletes it in its runs)"
}

data "aws_ssm_parameter" "al2023" {
  count = var.create_instance ? 1 : 0
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "workload" {
  count             = var.create_instance ? 1 : 0
  ami               = data.aws_ssm_parameter.al2023[0].value
  instance_type     = var.instance_type
  availability_zone = data.aws_availability_zones.available.names[0]
  metadata_options {
    http_tokens = "required"
  }
  tags = {
    Name = "${var.prefix}-workload"
  }
}

# --- Defender's read-only identity ------------------------------------------------------------------------
data "aws_iam_policy_document" "reader_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [var.defender_principal_arn]
    }
  }
}

resource "aws_iam_role" "reader" {
  name               = "${var.prefix}-reader"
  assume_role_policy = data.aws_iam_policy_document.reader_assume.json
}

resource "aws_iam_role_policy_attachment" "reader" {
  role       = aws_iam_role.reader.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/ReadOnlyAccess"
}

# ReadOnlyAccess cannot decrypt the trail's KMS-encrypted log files on its own; allow exactly that.
# It also lacks the reads the recovery probes need (internal review #1, 14 Dec 2026): CloudTrail Lake SQL
# queries and EBS direct block reads. Each action below reads and changes no monitored resource:
# StartQuery/GetQueryResults/DescribeQuery run a query over a store; ListSnapshotBlocks,
# ListChangedBlocks and GetSnapshotBlock read snapshot blocks; Decrypt on the evidence key is limited
# to calls made through EBS.
data "aws_iam_policy_document" "reader_decrypt" {
  statement {
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.trail.arn]
  }
  statement {
    sid       = "LakeQueries"
    actions   = ["cloudtrail:StartQuery", "cloudtrail:GetQueryResults", "cloudtrail:DescribeQuery"]
    resources = ["*"]
  }
  statement {
    sid       = "EbsDirectReads"
    actions   = ["ebs:ListSnapshotBlocks", "ebs:ListChangedBlocks", "ebs:GetSnapshotBlock"]
    resources = ["arn:${data.aws_partition.current.partition}:ec2:*::snapshot/*"]
  }
  statement {
    # V11 and B19 (task 87): the reader observes a retention rule's LockState and LockEndTime.
    sid       = "RecycleBinRuleReads"
    actions   = ["rbin:GetRule", "rbin:ListRules"]
    resources = ["*"]
  }
  statement {
    sid       = "EvidenceKeyViaEbs"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.evidence.arn]
    condition {
      test     = "StringLike"
      variable = "kms:ViaService"
      values   = ["ec2.*.amazonaws.com", "ebs.*.amazonaws.com"] # AWS documents ec2.* for EBS
    }
  }
}

resource "aws_iam_role_policy" "reader_decrypt" {
  role   = aws_iam_role.reader.id
  policy = data.aws_iam_policy_document.reader_decrypt.json
}
