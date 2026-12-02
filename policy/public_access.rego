package main

import rego.v1

# A storage bucket must have public access fully blocked.

deny contains msg if {
	some bucket_name
	input.resource.aws_s3_bucket[bucket_name]
	not public_access_fully_blocked(bucket_name)
	msg := sprintf("Storage bucket %q does not have public access fully blocked.", [bucket_name])
}

public_access_fully_blocked(bucket_name) if {
	some block_name
	some block in input.resource.aws_s3_bucket_public_access_block[block_name]
	block_targets_bucket(block, bucket_name)
	block.block_public_acls == true
	block.block_public_policy == true
	block.ignore_public_acls == true
	block.restrict_public_buckets == true
}

block_targets_bucket(block, bucket_name) if {
	is_string(block.bucket)
	contains(block.bucket, sprintf("aws_s3_bucket.%s.", [bucket_name]))
}
