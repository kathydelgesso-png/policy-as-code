package main

import rego.v1

# Every Terraform resource must have an owner tag.
# The AWS provider does not accept tags on the two bucket setting resources below, so those types are skipped.

tagless_types := {
	"aws_s3_bucket_public_access_block",
	"aws_s3_bucket_server_side_encryption_configuration",
}

deny contains msg if {
	some resource_type, resource_name
	not tagless_types[resource_type]
	some resource in input.resource[resource_type][resource_name]
	is_object(resource)
	not has_owner(resource)
	msg := sprintf("Resource %s.%s is missing an owner tag.", [resource_type, resource_name])
}

has_owner(resource) if {
	is_string(resource.tags.owner)
	regex.match(`\S`, resource.tags.owner)
}
