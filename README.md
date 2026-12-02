# policy-as-code

A storage bucket can go live open to the public internet, with objects stored unencrypted, or with no one named as its owner. These three problems are easy to miss in review and expensive after deploy. This repo checks the file that would create the bucket and prints a plain language message for each problem, before deploy.

## Run it

Conftest reads each Terraform file with its own parser, so the checks stop at the file. A cloud account is unnecessary, and so is a Terraform install.

Install [OPA](https://www.openpolicyagent.org/) 1.23.0 and [Conftest](https://www.conftest.dev/) 0.71.1. GitHub Actions uses these same versions. Conftest 0.71.1 runs the rules with the OPA 1.21.1 build it ships, and `opa test` uses OPA 1.23.0. On macOS, `brew install opa conftest` installs those same versions.

On Linux (x86_64):

```bash
curl -fsSL -o /tmp/opa "https://openpolicyagent.org/downloads/v1.23.0/opa_linux_amd64_static"
chmod 755 /tmp/opa
sudo mv /tmp/opa /usr/local/bin/opa

curl -fsSL -o /tmp/conftest.tar.gz "https://github.com/open-policy-agent/conftest/releases/download/v0.71.1/conftest_0.71.1_Linux_x86_64.tar.gz"
tar -xzf /tmp/conftest.tar.gz -C /tmp conftest
sudo mv /tmp/conftest /usr/local/bin/conftest
```

From the repo root:

```bash
opa test policy/ tests/
conftest test --policy policy terraform/good
conftest test --policy policy terraform/bad
```

`opa test` runs the pass and fail cases for each rule. It ends with `PASS: 11/11`. `terraform/good` passes all three rules and prints:

```text
3 tests, 3 passed, 0 warnings, 0 failures, 0 exceptions
```

`terraform/bad` fails all three rules. Conftest exits 1 for that sample. Add `-v` to `opa test` to list every case.

The folders are:

- `policy/` has one Rego file per rule.
- `terraform/good/` is a bucket with public access fully blocked, server-side encryption set, and an `owner` tag.
- `terraform/bad/` is a bucket that fails all three rules.
- `tests/` has one `_test.rego` file per rule.

Conftest checks one Terraform file at a time. Keep the bucket, its public access block, and its encryption configuration in the same file. The samples do that in `main.tf`. The good sample uses `AES256`, which needs no encryption key and no cloud account.

## The three rules

### 1. Public access is fully blocked

`policy/public_access.rego` checks every `aws_s3_bucket`. The bucket needs an `aws_s3_bucket_public_access_block` whose `bucket` argument points at that bucket, with all four settings true: `block_public_acls`, `block_public_policy`, `ignore_public_acls`, and `restrict_public_buckets`. If the block is missing, points at a different bucket, or leaves any setting off, a bucket policy or an ACL can still grant public access.

### 2. Server-side encryption is configured

`policy/encryption.rego` checks every `aws_s3_bucket`. The bucket needs an `aws_s3_bucket_server_side_encryption_configuration` whose `bucket` argument points at that bucket. Without that resource, objects can be stored unencrypted.

### 3. An owner tag is required

`policy/owner_tag.rego` checks every Terraform resource for a `tags` value named `owner` that is not blank. The tag names who is accountable for the resource. The AWS provider has no `tags` argument on [`aws_s3_bucket_public_access_block`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_public_access_block) or [`aws_s3_bucket_server_side_encryption_configuration`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_server_side_encryption_configuration), so the rule skips those two types. The bucket itself still needs the tag, and so does every other resource.

## Example output

This is the output of `conftest test --policy policy terraform/bad`:

```text
FAIL - terraform/bad/main.tf - main - Resource aws_s3_bucket.records is missing an owner tag.
FAIL - terraform/bad/main.tf - main - Storage bucket "records" does not have public access fully blocked.
FAIL - terraform/bad/main.tf - main - Storage bucket "records" does not have server-side encryption configured.

3 tests, 0 passed, 0 warnings, 3 failures, 0 exceptions
```

## Continuous integration

`.github/workflows/policy.yml` runs on every pull request and every push. It installs OPA and Conftest, runs `opa test`, checks that `terraform/good` passes, and checks that `terraform/bad` fails with exit code 1 and the three messages above. That failure is expected, so the job stays green. The workflow uses no secrets.

The first two runs passed:

- [Pull request run](https://github.com/kathydelgesso-png/policy-as-code/actions/runs/46983238115)
- [Push run](https://github.com/kathydelgesso-png/policy-as-code/actions/runs/46983213659)

Open either log. The good sample passes, and the bad sample prints the three failures above.

## Out of scope

- A real cloud account
- `terraform apply`
- More than these three rules
- Dashboards
- Mapping these rules to a compliance framework
