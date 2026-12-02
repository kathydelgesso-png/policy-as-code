# Noncompliant sample. It fails all three checks.
# restrict_public_buckets is off, so public access is not fully blocked.
# There is no server-side encryption configuration.
# The bucket tags have no owner.
# Conftest only reads this file.

resource "aws_s3_bucket" "records" {
  bucket = "example-records"

  tags = {
    environment = "dev"
  }
}

resource "aws_s3_bucket_public_access_block" "records" {
  bucket = aws_s3_bucket.records.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = false
}
