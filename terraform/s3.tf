# Preventive hardening, not flagged by Prowler because the account has no bucket yet:
# account-level S3 Block Public Access was not configured
# (NoSuchPublicAccessBlockConfiguration). Applied before creating the CloudTrail bucket
# so that no bucket in this account can ever be made public by mistake.
resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
