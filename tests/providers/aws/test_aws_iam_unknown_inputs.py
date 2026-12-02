from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.helpers.paths import FIXTURES_DIR
from tfstride.analysis.finding_helpers import build_severity_reasoning
from tfstride.analysis.rule_registry import RulePolicy, default_rule_registry
from tfstride.app import TfStride
from tfstride.models import AnalysisResult, Severity, TerraformResource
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


def _role(name: str = "app", **values: Any) -> dict[str, Any]:
    return _plan_resource(
        "aws_iam_role",
        name,
        {"name": name, "arn": f"arn:aws:iam::111122223333:role/{name}", **values},
    )


def _undecided(result: AnalysisResult) -> dict[str, dict[str, list[str]]]:
    return {
        observation.observation_id: {item.key: item.values for item in observation.evidence}
        | {"affected_resources": observation.affected_resources}
        for observation in result.observations
        if observation.observation_id.endswith("-input-unknown")
    }


class AwsIamUnknownInputRuleTests(unittest.TestCase):
    def test_unknown_trust_policy_reports_both_trust_rules_as_undecided(self) -> None:
        result = analyze([_role()], {"aws_iam_role.app": {"assume_role_policy": True}})

        undecided = _undecided(result)
        for rule_id in ("aws-role-trust-expansion", "aws-role-trust-missing-narrowing"):
            with self.subTest(rule_id=rule_id):
                self.assertEqual(undecided[f"{rule_id}-input-unknown"]["rule_id"], [rule_id])
                self.assertEqual(
                    undecided[f"{rule_id}-input-unknown"]["unknown_inputs"],
                    ["aws_iam_role.app.assume_role_policy"],
                )
                self.assertEqual(undecided[f"{rule_id}-input-unknown"]["affected_resources"], ["aws_iam_role.app"])
        self.assertFalse(any(finding.rule_id.startswith("aws-role-trust") for finding in result.findings))

    def test_unknown_inline_policy_reports_wildcard_and_privileged_rules_as_undecided(self) -> None:
        result = analyze(
            [_role(assume_role_policy=TRUST_POLICY, inline_policy=[{"name": "pending"}])],
            {"aws_iam_role.app": {"inline_policy": [{"policy": True}]}},
        )

        undecided = _undecided(result)
        self.assertEqual(
            sorted(undecided),
            ["aws-iam-privileged-role-assignment-input-unknown", "aws-iam-wildcard-permissions-input-unknown"],
        )
        for evidence in undecided.values():
            self.assertEqual(evidence["unknown_inputs"], ["aws_iam_role.app.inline_policy[0].policy"])

    def test_unknown_standalone_policy_reports_wildcard_rule_on_the_policy(self) -> None:
        result = analyze(
            [_plan_resource("aws_iam_policy", "pending", {"name": "pending"})],
            {"aws_iam_policy.pending": {"policy": True}},
        )

        undecided = _undecided(result)
        self.assertEqual(list(undecided), ["aws-iam-wildcard-permissions-input-unknown"])
        self.assertEqual(
            undecided["aws-iam-wildcard-permissions-input-unknown"]["affected_resources"], ["aws_iam_policy.pending"]
        )

    def test_known_findings_are_still_reported_when_other_policy_inputs_are_unknown(self) -> None:
        result = analyze(
            [
                _role(
                    assume_role_policy=TRUST_POLICY,
                    inline_policy=[{"name": "admin", "policy": ADMIN_POLICY}, {"name": "pending"}],
                )
            ],
            {"aws_iam_role.app": {"inline_policy": [{}, {"policy": True}]}},
        )

        self.assertIn("aws-iam-wildcard-permissions", {finding.rule_id for finding in result.findings})
        self.assertIn("aws-iam-privileged-role-assignment", {finding.rule_id for finding in result.findings})
        self.assertEqual(_undecided(result), {})

    def test_fully_known_roles_produce_no_undecided_observations(self) -> None:
        result = analyze([_role(assume_role_policy=TRUST_POLICY)], {})

        self.assertEqual(_undecided(result), {})

    def test_disabled_rules_do_not_report_undecided_evaluations(self) -> None:
        payload = {
            "format_version": "1.2",
            "terraform_version": "1.9.0",
            "planned_values": {"root_module": {"resources": [_role()]}},
            "resource_changes": [
                {
                    "address": "aws_iam_role.app",
                    "change": {"actions": ["create"], "after_unknown": {"assume_role_policy": True}},
                }
            ],
        }
        enabled = default_rule_registry().default_enabled_rule_ids() - {"aws-role-trust-expansion"}
        with tempfile.TemporaryDirectory() as tmp_dir:
            plan_path = Path(tmp_dir) / "plan.json"
            plan_path.write_text(json.dumps(payload), encoding="utf-8")
            result = TfStride(provider="aws", rule_policy=RulePolicy(enabled_rule_ids=frozenset(enabled))).analyze_plan(
                plan_path
            )

        self.assertEqual(list(_undecided(result)), ["aws-role-trust-missing-narrowing-input-unknown"])


LAMBDA_FIXTURE = FIXTURES_DIR / "aws" / "sample_aws_lambda_deploy_role_plan.json"
SENSITIVE_RULE = "aws-workload-role-sensitive-permissions"


def _lambda_plan_with_unknown_role_policy() -> dict[str, Any]:
    payload = json.loads(LAMBDA_FIXTURE.read_text(encoding="utf-8"))
    role = next(
        item
        for item in payload["planned_values"]["root_module"]["resources"]
        if item["address"] == "aws_iam_role.deployer"
    )
    for block in role["values"]["inline_policy"]:
        block.pop("policy")
    payload.setdefault("resource_changes", []).append(
        {
            "address": "aws_iam_role.deployer",
            "change": {
                "actions": ["create"],
                "after_unknown": {"inline_policy": [{"policy": True} for _ in role["values"]["inline_policy"]]},
            },
        }
    )
    return payload


def _analyze_payload(payload: dict[str, Any]) -> AnalysisResult:
    with tempfile.TemporaryDirectory() as tmp_dir:
        plan_path = Path(tmp_dir) / "plan.json"
        plan_path.write_text(json.dumps(payload), encoding="utf-8")
        return TfStride(provider="aws").analyze_plan(plan_path)


class AwsWorkloadRoleUnknownPolicyTests(unittest.TestCase):
    def test_unknown_role_policy_fails_closed_at_worst_case_severity(self) -> None:
        known = next(
            finding for finding in TfStride().analyze_plan(LAMBDA_FIXTURE).findings if finding.rule_id == SENSITIVE_RULE
        )
        result = _analyze_payload(_lambda_plan_with_unknown_role_policy())

        finding = next(finding for finding in result.findings if finding.rule_id == SENSITIVE_RULE)
        evidence = {item.key: item.values for item in finding.evidence}
        self.assertEqual(finding.severity, Severity.HIGH)
        self.assertEqual(finding.affected_resources, known.affected_resources)
        self.assertEqual(finding.trust_boundary_id, known.trust_boundary_id)
        self.assertEqual(evidence["unknown_inputs"], ["aws_iam_role.deployer.inline_policy[0].policy"])
        self.assertNotIn("iam_actions", evidence)
        self.assertIn("only known after apply", finding.rationale)
        self.assertNotIn(f"{SENSITIVE_RULE}-input-unknown", _undecided(result))

    def test_known_role_policy_keeps_its_computed_severity_and_evidence(self) -> None:
        finding = next(
            finding for finding in TfStride().analyze_plan(LAMBDA_FIXTURE).findings if finding.rule_id == SENSITIVE_RULE
        )

        self.assertEqual(finding.severity, Severity.MEDIUM)
        self.assertNotIn("unknown_inputs", {item.key for item in finding.evidence})

    def test_unknown_role_policy_is_undecided_when_worst_case_is_not_high(self) -> None:
        low = build_severity_reasoning(
            internet_exposure=False, privilege_breadth=0, data_sensitivity=0, lateral_movement=0, blast_radius=0
        )
        with patch("tfstride.providers.aws.iam_rules.build_severity_reasoning", return_value=low):
            result = _analyze_payload(_lambda_plan_with_unknown_role_policy())

        self.assertNotIn(SENSITIVE_RULE, {finding.rule_id for finding in result.findings})
        undecided = _undecided(result)[f"{SENSITIVE_RULE}-input-unknown"]
        self.assertEqual(undecided["affected_resources"], ["aws_lambda_function.deployer", "aws_iam_role.deployer"])
        self.assertEqual(undecided["unknown_inputs"], ["aws_iam_role.deployer.inline_policy[0].policy"])


ENDPOINT_RULES = (
    "aws-workload-kms-vpc-endpoint-missing",
    "aws-workload-s3-vpc-endpoint-missing",
    "aws-workload-secretsmanager-vpc-endpoint-missing",
)


class AwsWorkloadEndpointUnknownPolicyTests(unittest.TestCase):
    def test_private_workload_with_unknown_role_policy_reports_endpoint_rules_as_undecided(self) -> None:
        result = _analyze_payload(_lambda_plan_with_unknown_role_policy())

        undecided = _undecided(result)
        for rule_id in ENDPOINT_RULES:
            with self.subTest(rule_id=rule_id):
                self.assertNotIn(rule_id, {finding.rule_id for finding in result.findings})
                self.assertEqual(
                    undecided[f"{rule_id}-input-unknown"]["affected_resources"],
                    ["aws_lambda_function.deployer", "aws_iam_role.deployer"],
                )

    def test_public_workload_with_unknown_role_policy_fails_closed(self) -> None:
        high = build_severity_reasoning(
            internet_exposure=True, privilege_breadth=1, data_sensitivity=1, lateral_movement=1, blast_radius=1
        )
        with patch("tfstride.providers.aws.sensitive_endpoint_rules.build_severity_reasoning", return_value=high):
            result = _analyze_payload(_lambda_plan_with_unknown_role_policy())

        findings = {finding.rule_id: finding for finding in result.findings}
        for rule_id in ENDPOINT_RULES:
            with self.subTest(rule_id=rule_id):
                finding = findings[rule_id]
                self.assertEqual(finding.severity, Severity.HIGH)
                self.assertEqual(
                    {item.key: item.values for item in finding.evidence}["unknown_inputs"],
                    ["aws_iam_role.deployer.inline_policy[0].policy"],
                )
                self.assertNotIn(f"{rule_id}-input-unknown", _undecided(result))

    def test_known_dependency_is_reported_without_unknown_input_evidence(self) -> None:
        finding = next(
            finding
            for finding in TfStride().analyze_plan(LAMBDA_FIXTURE).findings
            if finding.rule_id == "aws-workload-s3-vpc-endpoint-missing"
        )

        self.assertEqual(finding.severity, Severity.MEDIUM)
        self.assertNotIn("unknown_inputs", {item.key for item in finding.evidence})


if __name__ == "__main__":
    unittest.main()
