from __future__ import annotations

import unittest

from tfstride.resource_helpers import parse_aws_account_id, policy_allows_public_access


class AwsAccountIdParsingTests(unittest.TestCase):
    def test_parse_aws_account_id_extracts_account_from_arn(self) -> None:
        self.assertEqual(
            parse_aws_account_id("arn:aws:iam::111122223333:role/app"),
            "111122223333",
        )
        self.assertEqual(
            parse_aws_account_id("arn:aws:s3:::bucket-without-account"),
            None,
        )

    def test_parse_aws_account_id_only_accepts_bare_ids_when_enabled(self) -> None:
        self.assertIsNone(parse_aws_account_id("111122223333"))
        self.assertEqual(
            parse_aws_account_id("111122223333", allow_bare=True),
            "111122223333",
        )

    def test_parse_aws_account_id_rejects_empty_or_non_arn_values(self) -> None:
        self.assertIsNone(parse_aws_account_id(None))
        self.assertIsNone(parse_aws_account_id(""))
        self.assertIsNone(parse_aws_account_id("lambda.amazonaws.com"))
        self.assertIsNone(parse_aws_account_id("arn:aws"))
        self.assertIsNone(parse_aws_account_id("arn:aws:iam::not-an-account:role/app"))
        self.assertIsNone(parse_aws_account_id("arn:aws:iam::1234:role/app"))


class PolicyPublicAccessTests(unittest.TestCase):
    def test_missing_effect_does_not_grant_public_access(self) -> None:
        self.assertFalse(
            policy_allows_public_access(
                {"Statement": [{"Principal": "*", "Action": "s3:GetObject"}]},
            )
        )

    def test_explicit_allow_with_wildcard_principal_grants_public_access(self) -> None:
        self.assertTrue(
            policy_allows_public_access(
                {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]},
            )
        )

    def test_explicit_deny_with_wildcard_principal_denies_public_access(self) -> None:
        self.assertFalse(
            policy_allows_public_access(
                {"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:GetObject"}]},
            )
        )

    def _allow_wildcard(self, condition: object = None, principal: object = "*") -> dict:
        statement: dict = {"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject"}
        if condition is not None:
            statement["Condition"] = condition
        return {"Statement": [statement]}

    def test_wildcard_principal_restricted_by_network_or_identity_condition_is_not_public(self) -> None:
        conditions = {
            "source vpce": {"StringEquals": {"aws:SourceVpce": "vpce-0abc"}},
            "source vpc list": {"StringEquals": {"aws:SourceVpc": ["vpc-1", "vpc-2"]}},
            "org id": {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}},
            "org paths": {"ForAnyValue:StringLike": {"aws:PrincipalOrgPaths": "o-abc/r-1/ou-2/*"}},
            "principal account": {"StringEquals": {"aws:PrincipalAccount": "111122223333"}},
            "source account": {"StringEquals": {"aws:SourceAccount": "111122223333"}},
            "source arn": {"ArnLike": {"aws:SourceArn": "arn:aws:sns:us-east-1:111122223333:topic"}},
            "principal arn": {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::111122223333:role/app"}},
            "mixed case key and operator": {"stringequals": {"AWS:PrincipalOrgId": "o-abc123"}},
        }
        for label, condition in conditions.items():
            with self.subTest(label):
                self.assertFalse(policy_allows_public_access(self._allow_wildcard(condition)))
                self.assertFalse(policy_allows_public_access(self._allow_wildcard(condition, principal={"AWS": "*"})))

    def test_wildcard_principal_with_non_narrowing_condition_stays_public(self) -> None:
        conditions = {
            "source ip only": {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}},
            "unrelated key": {"StringEquals": {"s3:prefix": "public/"}},
            "bare wildcard value": {"StringLike": {"aws:PrincipalOrgID": "*"}},
            "wildcard among values": {"StringLike": {"aws:SourceVpce": ["vpce-1", "*"]}},
            "negated operator": {"StringNotEquals": {"aws:SourceVpce": "vpce-0abc"}},
            "if exists operator": {"StringEqualsIfExists": {"aws:SourceVpce": "vpce-0abc"}},
            "for all values operator": {"ForAllValues:StringEquals": {"aws:PrincipalOrgID": "o-abc123"}},
            "bool operator": {"Bool": {"aws:SourceVpce": "true"}},
            "empty values": {"StringEquals": {"aws:SourceVpce": []}},
            "non-string value": {"StringEquals": {"aws:SourceVpce": 5}},
            "malformed condition": "StringEquals",
            "malformed operator block": {"StringEquals": "aws:SourceVpce"},
        }
        for label, condition in conditions.items():
            with self.subTest(label):
                self.assertTrue(policy_allows_public_access(self._allow_wildcard(condition)))

    def test_any_narrowing_operator_block_restricts_statement(self) -> None:
        self.assertFalse(
            policy_allows_public_access(
                self._allow_wildcard(
                    {
                        "IpAddress": {"aws:SourceIp": "0.0.0.0/0"},
                        "StringEquals": {"aws:SourceVpce": "vpce-0abc"},
                    }
                )
            )
        )

    def test_narrowed_statement_does_not_hide_separate_public_statement(self) -> None:
        document = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-0abc"}},
                },
                {"Effect": "Allow", "Principal": "*", "Action": "s3:ListBucket"},
            ]
        }

        self.assertTrue(policy_allows_public_access(document))


if __name__ == "__main__":
    unittest.main()
