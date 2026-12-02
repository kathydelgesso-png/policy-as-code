package main_test

import rego.v1

import data.main

# Input matches the JSON Conftest produces from a Terraform file.

test_fully_blocked_bucket_passes if {
	msgs := main.deny with input as fully_blocked_bucket
	not "Storage bucket \"records\" does not have public access fully blocked." in msgs
}

test_partial_public_access_block_fails if {
	msgs := main.deny with input as partial_public_access_block
	"Storage bucket \"records\" does not have public access fully blocked." in msgs
}

test_missing_public_access_block_fails if {
	msgs := main.deny with input as bucket_without_public_access_block
	"Storage bucket \"records\" does not have public access fully blocked." in msgs
}

test_block_for_a_different_bucket_fails if {
	msgs := main.deny with input as block_for_a_different_bucket
	"Storage bucket \"records\" does not have public access fully blocked." in msgs
}

fully_blocked_bucket := {"resource": {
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
}}

partial_public_access_block := {"resource": {
	"aws_s3_bucket": {"records": [{
		"bucket": "example-records",
		"tags": {"owner": "platform"},
	}]},
	"aws_s3_bucket_public_access_block": {"records": [{
		"block_public_acls": true,
		"block_public_policy": true,
		"bucket": "${aws_s3_bucket.records.id}",
		"ignore_public_acls": true,
		"restrict_public_buckets": false,
	}]},
}}

bucket_without_public_access_block := {"resource": {"aws_s3_bucket": {"records": [{
	"bucket": "example-records",
	"tags": {"owner": "platform"},
}]}}}

block_for_a_different_bucket := {"resource": {
	"aws_s3_bucket": {"records": [{
		"bucket": "example-records",
		"tags": {"owner": "platform"},
	}]},
	"aws_s3_bucket_public_access_block": {"other": [{
		"block_public_acls": true,
		"block_public_policy": true,
		"bucket": "${aws_s3_bucket.other.id}",
		"ignore_public_acls": true,
		"restrict_public_buckets": true,
	}]},
}}
