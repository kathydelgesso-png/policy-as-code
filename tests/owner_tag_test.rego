package main_test

import rego.v1

import data.main

test_owner_tag_passes if {
	msgs := main.deny with input as bucket_with_owner
	not owner_tag_message(msgs)
}

test_missing_owner_tag_fails if {
	msgs := main.deny with input as bucket_without_owner
	"Resource aws_s3_bucket.records is missing an owner tag." in msgs
}

test_blank_owner_tag_fails if {
	msgs := main.deny with input as bucket_with_blank_owner
	"Resource aws_s3_bucket.records is missing an owner tag." in msgs
}

test_other_resource_missing_owner_fails if {
	msgs := main.deny with input as instance_without_owner
	"Resource aws_instance.app is missing an owner tag." in msgs
}

owner_tag_message(msgs) if {
	some msg in msgs
	contains(msg, "missing an owner tag")
}

bucket_with_owner := {"resource": {
	"aws_s3_bucket": {"records": [{
		"bucket": "example-records",
		"tags": {"owner": "platform"},
	}]},
	"aws_s3_bucket_public_access_block": {"records": [{
		"block_public_acls": true,
		"block_public_policy": true,
		"bucket": "${aws_s3_bucket.records.id}",
		"ignore_public_acls": true,
		"restrict_public_buckets": true,
	}]},
	"aws_s3_bucket_server_side_encryption_configuration": {"records": [{
		"bucket": "${aws_s3_bucket.records.id}",
		"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}],
	}]},
}}

bucket_without_owner := {"resource": {"aws_s3_bucket": {"records": [{
	"bucket": "example-records",
	"tags": {"environment": "dev"},
}]}}}

bucket_with_blank_owner := {"resource": {"aws_s3_bucket": {"records": [{
	"bucket": "example-records",
	"tags": {"owner": "  "},
}]}}}

instance_without_owner := {"resource": {
	"aws_s3_bucket": {"records": [{
		"bucket": "example-records",
		"tags": {"owner": "platform"},
	}]},
	"aws_instance": {"app": [{
		"ami": "ami-123",
		"instance_type": "t3.micro",
	}]},
}}
