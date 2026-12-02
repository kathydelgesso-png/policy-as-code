package main

import rego.v1

# A storage bucket must have server-side encryption configured.

deny contains msg if {
	some bucket_name
	input.resource.aws_s3_bucket[bucket_name]
	not encryption_configured(bucket_name)
	msg := sprintf("Storage bucket %q does not have server-side encryption configured.", [bucket_name])
}

encryption_configured(bucket_name) if {
	some enc_name
	some enc in input.resource.aws_s3_bucket_server_side_encryption_configuration[enc_name]
	is_string(enc.bucket)
	contains(enc.bucket, sprintf("aws_s3_bucket.%s.", [bucket_name]))
}
