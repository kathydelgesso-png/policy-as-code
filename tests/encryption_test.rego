package main_test

import rego.v1

import data.main

test_encryption_configured_passes if {
	msgs := main.deny with input as encrypted_bucket
	not "Storage bucket \"records\" does not have server-side encryption configured." in msgs
}

test_missing_encryption_fails if {
	msgs := main.deny with input as bucket_without_encryption
	"Storage bucket \"records\" does not have server-side encryption configured." in msgs
}

test_encryption_for_a_different_bucket_fails if {
	msgs := main.deny with input as encryption_for_a_different_bucket
	"Storage bucket \"records\" does not have server-side encryption configured." in msgs
}

encrypted_bucket := {"resource": {
	"aws_s3_bucket": {"records": [{
		"bucket": "example-records",
		"tags": {"owner": "platform"},
	}]},
	"aws_s3_bucket_server_side_encryption_configuration": {"records": [{
		"bucket": "${aws_s3_bucket.records.id}",
		"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}],
	}]},
}}

bucket_without_encryption := {"resource": {"aws_s3_bucket": {"records": [{
	"bucket": "example-records",
	"tags": {"owner": "platform"},
}]}}}

encryption_for_a_different_bucket := {"resource": {
	"aws_s3_bucket": {"records": [{
		"bucket": "example-records",
		"tags": {"owner": "platform"},
	}]},
	"aws_s3_bucket_server_side_encryption_configuration": {"other": [{
		"bucket": "${aws_s3_bucket.other.id}",
		"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}],
	}]},
}}
