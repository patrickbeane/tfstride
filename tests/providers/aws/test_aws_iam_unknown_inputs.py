from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tfstride.app import TfStride
from tfstride.models import AnalysisResult, TerraformResource
from tfstride.providers.aws.iam_normalizers import normalize_iam_policy, normalize_iam_role, normalize_iam_role_policy
from tfstride.providers.aws.resource_facts import aws_facts

AWS = "registry.terraform.io/hashicorp/aws"
TRUST_POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
)
ADMIN_POLICY = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})


def _terraform_resource(
    resource_type: str,
    name: str,
    values: dict[str, Any],
    unknown: dict[str, Any] | None = None,
) -> TerraformResource:
    return TerraformResource(
        address=f"{resource_type}.{name}",
        mode="managed",
        resource_type=resource_type,
        name=name,
        provider_name=AWS,
        values=values,
        unknown_values=unknown or {},
    )


def _plan_resource(resource_type: str, name: str, values: dict[str, Any]) -> dict[str, Any]:
    return {
        "address": f"{resource_type}.{name}",
        "mode": "managed",
        "type": resource_type,
        "name": name,
        "provider_name": AWS,
        "values": values,
    }


def analyze(resources: list[dict[str, Any]], unknown: dict[str, dict[str, Any]]) -> AnalysisResult:
    """Analyze a plan where `unknown` maps addresses to their `after_unknown` objects."""
    payload = {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {"root_module": {"resources": resources}},
        "resource_changes": [
            {"address": address, "change": {"actions": ["create"], "after_unknown": after_unknown}}
            for address, after_unknown in unknown.items()
        ],
    }
    with tempfile.TemporaryDirectory() as tmp_dir:
        plan_path = Path(tmp_dir) / "plan.json"
        plan_path.write_text(json.dumps(payload), encoding="utf-8")
        return TfStride(provider="aws").analyze_plan(plan_path)


class AwsIamUnknownInputNormalizationTests(unittest.TestCase):
    def test_role_records_unknown_trust_policy_and_inline_policy_inputs(self) -> None:
        role = normalize_iam_role(
            _terraform_resource(
                "aws_iam_role",
                "app",
                {"name": "app", "inline_policy": [{"name": "known", "policy": ADMIN_POLICY}, {"name": "pending"}]},
                {"assume_role_policy": True, "inline_policy": [{}, {"policy": True}]},
            )
        )

        facts = aws_facts(role)
        self.assertEqual(facts.trust_policy_unknown_inputs, ["aws_iam_role.app.assume_role_policy"])
        self.assertEqual(facts.iam_policy_unknown_inputs, ["aws_iam_role.app.inline_policy[1].policy"])
        self.assertEqual(facts.iam_policy_completeness_state, "unknown")
        self.assertTrue(any(statement.has_wildcard_action() for statement in role.policy_statements))

    def test_wholly_unknown_inline_policy_block_is_recorded(self) -> None:
        role = normalize_iam_role(
            _terraform_resource(
                "aws_iam_role",
                "app",
                {"name": "app", "assume_role_policy": TRUST_POLICY},
                {"inline_policy": True},
            )
        )

        self.assertEqual(aws_facts(role).iam_policy_unknown_inputs, ["aws_iam_role.app.inline_policy"])
        self.assertEqual(aws_facts(role).trust_policy_unknown_inputs, [])

    def test_unknown_standalone_policy_documents_are_recorded(self) -> None:
        for normalize, resource_type in (
            (normalize_iam_policy, "aws_iam_policy"),
            (normalize_iam_role_policy, "aws_iam_role_policy"),
        ):
            with self.subTest(resource_type=resource_type):
                resource = normalize(_terraform_resource(resource_type, "pending", {"name": "p"}, {"policy": True}))

                self.assertEqual(aws_facts(resource).iam_policy_unknown_inputs, [f"{resource_type}.pending.policy"])

    def test_known_but_unrepresentable_policies_are_not_unknown_inputs(self) -> None:
        role = normalize_iam_role(
            _terraform_resource(
                "aws_iam_role",
                "app",
                {"name": "app", "assume_role_policy": TRUST_POLICY, "inline_policy": [{"name": "bad", "policy": "{"}]},
            )
        )
        policy = normalize_iam_policy(_terraform_resource("aws_iam_policy", "bad", {"name": "bad", "policy": "{"}))

        self.assertEqual(aws_facts(role).iam_policy_completeness_state, "unknown")
        self.assertEqual(aws_facts(role).iam_policy_unknown_inputs, [])
        self.assertEqual(aws_facts(policy).iam_policy_unknown_inputs, [])
        self.assertNotIn("iam_policy_unknown_inputs", role.metadata)

    def test_unknown_inputs_from_attached_and_role_policies_merge_onto_the_role(self) -> None:
        result = analyze(
            [
                _plan_resource(
                    "aws_iam_role",
                    "app",
                    {"name": "app", "arn": "arn:aws:iam::111122223333:role/app", "assume_role_policy": TRUST_POLICY},
                ),
                _plan_resource(
                    "aws_iam_policy",
                    "pending",
                    {"name": "pending", "arn": "arn:aws:iam::111122223333:policy/pending"},
                ),
                _plan_resource(
                    "aws_iam_role_policy_attachment",
                    "pending",
                    {"role": "app", "policy_arn": "arn:aws:iam::111122223333:policy/pending"},
                ),
                _plan_resource("aws_iam_role_policy", "inline", {"name": "inline", "role": "app"}),
            ],
            {"aws_iam_policy.pending": {"policy": True}, "aws_iam_role_policy.inline": {"policy": True}},
        )

        role = result.inventory.get_by_address("aws_iam_role.app")
        assert role is not None
        self.assertEqual(
            sorted(aws_facts(role).iam_policy_unknown_inputs),
            ["aws_iam_policy.pending.policy", "aws_iam_role_policy.inline.policy"],
        )


if __name__ == "__main__":
    unittest.main()
