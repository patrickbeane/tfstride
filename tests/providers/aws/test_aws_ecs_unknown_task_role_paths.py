from __future__ import annotations

import glob
import json
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tests.helpers.paths import FIXTURES_DIR, REPO_ROOT
from tests.helpers.unknown_plans import analyze_with_unknown, findings_for
from tfstride.app import TfStride
from tfstride.models import AnalysisResult, Finding
from tfstride.providers.aws.ecs_unknown_task_role_paths import ECS_PUBLIC_PATH_RULE_SPECS

CLOUDTRAIL_FIXTURE = "sample_aws_ecs_cloudtrail_wildcard_plan.json"
TOPOLOGY_FIXTURE = "sample_aws_ecs_topology_wildcard_plan.json"
TASK_ROLE_POLICY = {"aws_iam_role.task": ["inline_policy"]}


def _unknown_inputs(finding: Finding) -> list[str] | None:
    return {item.key: item.values for item in finding.evidence}.get("unknown_inputs")


def _analyze_payload(payload: dict[str, Any]) -> AnalysisResult:
    with tempfile.TemporaryDirectory() as tmp_dir:
        plan_path = Path(tmp_dir) / "plan.json"
        plan_path.write_text(json.dumps(payload), encoding="utf-8")
        return TfStride(provider="aws").analyze_plan(plan_path)


class EcsUnknownTaskRolePolicyTests(unittest.TestCase):
    def test_every_public_ecs_path_rule_has_a_worst_case(self) -> None:
        catalog = (REPO_ROOT / "src" / "tfstride" / "providers" / "aws" / "rule_catalog.py").read_text(encoding="utf-8")
        rule_ids = set(re.findall(r'rule_id="(aws-public-ecs-[a-z0-9-]+)"', catalog))
        self.assertEqual(set(ECS_PUBLIC_PATH_RULE_SPECS), rule_ids)

    def test_checked_in_fixtures_report_no_unknown_task_role_paths(self) -> None:
        for fixture in sorted(glob.glob(str(FIXTURES_DIR / "aws" / "*.json"))):
            with self.subTest(fixture=Path(fixture).name):
                result = TfStride(provider="aws").analyze_plan(fixture)
                for finding in result.findings:
                    if finding.rule_id in ECS_PUBLIC_PATH_RULE_SPECS:
                        self.assertIsNone(_unknown_inputs(finding))

    def test_public_service_with_unknown_task_role_policy_fails_closed(self) -> None:
        cases = (
            (CLOUDTRAIL_FIXTURE, "aws-public-ecs-cloudtrail-disruption", ["aws_cloudtrail.audit"]),
            (
                TOPOLOGY_FIXTURE,
                "aws-public-ecs-dynamodb-table-topology-disruption",
                ["aws_dynamodb_table.orders", "aws_dynamodb_table.archive"],
            ),
            (
                TOPOLOGY_FIXTURE,
                "aws-public-ecs-messaging-topology-disruption",
                ["aws_sqs_queue.orders", "aws_sns_topic.events"],
            ),
        )
        for fixture, rule_id, targets in cases:
            with self.subTest(rule_id=rule_id):
                (finding,) = findings_for(analyze_with_unknown(fixture, TASK_ROLE_POLICY, provider="aws"), rule_id)

                self.assertEqual(finding.severity.value, "high")
                self.assertEqual(_unknown_inputs(finding), ["aws_iam_role.task.inline_policy"])
                self.assertIn("only known after apply", finding.rationale)
                evidence = {item.key: item.values for item in finding.evidence}
                self.assertEqual(evidence["possible_targets"], targets)
                for address in ("aws_lb.web", "aws_ecs_service.app", "aws_iam_role.task", *targets):
                    self.assertIn(address, finding.affected_resources)
                self.assertEqual(finding.trust_boundary_id, "internet-to-service:internet->aws_lb.web")

    def test_unknown_execution_role_policy_does_not_open_a_path(self) -> None:
        # Only the task role is the runtime identity these paths model.
        result = analyze_with_unknown(CLOUDTRAIL_FIXTURE, {"aws_iam_role.execution": ["inline_policy"]}, provider="aws")

        self.assertEqual(
            [_unknown_inputs(finding) for finding in findings_for(result, "aws-public-ecs-cloudtrail-disruption")],
            [None],
        )

    def test_known_stopped_trail_is_not_a_target(self) -> None:
        payload = json.loads((FIXTURES_DIR / "aws" / CLOUDTRAIL_FIXTURE).read_text(encoding="utf-8"))
        resources = {item["address"]: item for item in payload["planned_values"]["root_module"]["resources"]}
        resources["aws_cloudtrail.audit"]["values"]["enable_logging"] = False
        resources["aws_iam_role.task"]["values"].pop("inline_policy", None)
        payload["resource_changes"] = [
            {
                "address": "aws_iam_role.task",
                "change": {"actions": ["create"], "after_unknown": {"inline_policy": True}},
            }
        ]

        self.assertEqual(findings_for(_analyze_payload(payload), "aws-public-ecs-cloudtrail-disruption"), [])


if __name__ == "__main__":
    unittest.main()
