output "trail_arn" {
  value = aws_cloudtrail.main.arn
}

output "log_bucket" {
  value = aws_s3_bucket.logs.id
}

output "log_group" {
  value = aws_cloudwatch_log_group.trail.name
}

output "trail_kms_key_arn" {
  value = aws_kms_key.trail.arn
}

output "volume_id" {
  value = aws_ebs_volume.evidence.id
}

output "snapshot_id" {
  value = aws_ebs_snapshot.evidence.id
}

output "reader_role_arn" {
  value = aws_iam_role.reader.arn
}

output "org_trail_archive_bucket" {
  description = "κ_LZ: the organisation trail's bucket in the log-archive account (null when landing_zone_enabled is false)."
  value       = var.landing_zone_enabled ? aws_s3_bucket.lz_archive[0].id : null
}

output "marker_bucket" {
  description = "Bucket whose tag changes are the AWS management-event markers (PROTOCOL P2; collector aws.marker_bucket)."
  value       = aws_s3_bucket.markers.id
}
