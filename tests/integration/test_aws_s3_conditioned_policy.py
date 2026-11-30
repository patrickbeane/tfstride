from __future__ import annotations

import json

from tests.integration.analysis_support import TFSIntegrationTestCase

PUBLIC_STORAGE_FINDING_TITLE = "Object storage is publicly accessible"


def _s3_plan(policy: dict) -> dict:
    return {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket.data",
                        "mode": "managed",
                        "type": "aws_s3_bucket",
                        "name": "data",
                        "provider_name": "registry.terraform.io/hashicorp/aws",
                        "values": {
                            "id": "corp-data",
                            "arn": "arn:aws:s3:::corp-data",
                            "bucket": "corp-data",
                            "acl": "private",
                            "policy": json.dumps(policy),
                        },
                    }
                ]
            }
        },
        "configuration": {"root_module": {}},
    }


def _policy(principal: object, condition: dict | None = None) -> dict:
    statement: dict = {
        "Effect": "Allow",
        "Principal": principal,
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-data/*",
    }
    if condition is not None:
        statement["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [statement]}


class AwsS3ConditionedPolicyAnalysisTests(TFSIntegrationTestCase):
    def _analyze(self, policy: dict) -> tuple[object, list[str]]:
        result = self._analyze_payload(_s3_plan(policy))
        titles = [finding.title for finding in result.findings]
        bucket = next(item for item in result.inventory.resources if item.address == "aws_s3_bucket.data")
        return bucket, titles

    def test_unconditioned_wildcard_policy_is_public(self) -> None:
        bucket, titles = self._analyze(_policy("*"))

        self.assertTrue(bucket.public_exposure)
        self.assertIn(PUBLIC_STORAGE_FINDING_TITLE, titles)

    def test_vpc_endpoint_restricted_wildcard_policy_is_not_public(self) -> None:
        bucket, titles = self._analyze(
            _policy("*", {"StringEquals": {"aws:SourceVpce": "vpce-0abc"}}),
        )

        self.assertFalse(bucket.public_exposure)
        self.assertFalse(bucket.public_access_configured)
        self.assertNotIn(PUBLIC_STORAGE_FINDING_TITLE, titles)

    def test_org_restricted_wildcard_policy_is_not_public(self) -> None:
        bucket, titles = self._analyze(
            _policy({"AWS": "*"}, {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}),
        )

        self.assertFalse(bucket.public_exposure)
        self.assertNotIn(PUBLIC_STORAGE_FINDING_TITLE, titles)

    def test_source_ip_condition_does_not_hide_public_policy(self) -> None:
        bucket, titles = self._analyze(
            _policy("*", {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}),
        )

        self.assertTrue(bucket.public_exposure)
        self.assertIn(PUBLIC_STORAGE_FINDING_TITLE, titles)
