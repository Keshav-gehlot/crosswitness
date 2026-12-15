output "org_trail_arn" {
  value = aws_cloudtrail.org.arn
}

output "archive_bucket" {
  value = aws_s3_bucket.archive.id
}
