from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tests.helpers.paths import FIXTURES_DIR
from tfstride.app import TfStride
from tfstride.models import AnalysisResult

# (fixture, address, attribute path, referenced target `<address>.<attribute>`)
_Link = tuple[str, str, tuple[str | int, ...], str]

LINKS: tuple[_Link, ...] = (
    (
        "sample_aws_alb_ec2_rds_plan.json",
        "aws_db_instance.app",
        ("vpc_security_group_ids",),
        "aws_security_group.db.id",
    ),
    ("sample_aws_alb_ec2_rds_plan.json", "aws_instance.app", ("vpc_security_group_ids",), "aws_security_group.app.id"),
    ("sample_aws_alb_ec2_rds_plan.json", "aws_lb.web", ("security_groups",), "aws_security_group.lb.id"),
    (
        "sample_aws_alb_ec2_rds_plan.json",
        "aws_security_group_rule.app_from_lb",
        ("security_group_id",),
        "aws_security_group.app.id",
    ),
    (
        "sample_aws_alb_ec2_rds_plan.json",
        "aws_security_group_rule.app_from_lb",
        ("source_security_group_id",),
        "aws_security_group.lb.id",
    ),
    ("sample_aws_nightmare_plan.json", "aws_instance.admin", ("subnet_id",), "aws_subnet.public_web.id"),
    (
        "sample_aws_ecs_fargate_plan.json",
        "aws_security_group.db",
        ("ingress", 0, "security_groups"),
        "aws_security_group.ecs.id",
    ),
    (
        "sample_aws_ecs_fargate_plan.json",
        "aws_security_group.ecs",
        ("ingress", 0, "security_groups"),
        "aws_security_group.alb.id",
    ),
    ("sample_aws_lambda_deploy_role_plan.json", "aws_lambda_function.deployer", ("role",), "aws_iam_role.deployer.arn"),
    (
        "sample_aws_plan.json",
        "aws_iam_role_policy_attachment.workload_admin_like",
        ("role",),
        "aws_iam_role.workload.name",
    ),
    (
        "sample_aws_plan.json",
        "aws_iam_role_policy_attachment.workload_admin_like",
        ("policy_arn",),
        "aws_iam_policy.admin_like.arn",
    ),
)


def _load(fixture: str) -> dict[str, Any]:
    return json.loads((FIXTURES_DIR / "aws" / fixture).read_text(encoding="utf-8"))


def _analyze(payload: dict[str, Any]) -> AnalysisResult:
    with tempfile.TemporaryDirectory() as tmp_dir:
        plan_path = Path(tmp_dir) / "plan.json"
        plan_path.write_text(json.dumps(payload), encoding="utf-8")
        return TfStride(provider="aws").analyze_plan(plan_path)


def with_unknown_reference(
    payload: dict[str, Any],
    address: str,
    path: tuple[str | int, ...],
    references: list[str],
) -> dict[str, Any]:
    """Make one attribute unknown and reference `references`, as a first-apply plan does."""
    mutated = copy.deepcopy(payload)
    resources = {item["address"]: item for item in mutated["planned_values"]["root_module"]["resources"]}
    head, *rest = path
    values = resources[address]["values"]
    if rest:
        index, attribute = rest
        assert isinstance(head, str) and isinstance(index, int) and isinstance(attribute, str)
        values[head][index].pop(attribute)
        after_unknown: Any = [{} for _ in values[head]]
        after_unknown[index] = {attribute: True}
        expression: Any = [{} for _ in values[head]]
        expression[index] = {attribute: {"references": references}}
    else:
        assert isinstance(head, str)
        values.pop(head)
        after_unknown = True
        expression = {"references": references}
    mutated.setdefault("resource_changes", []).append(
        {"address": address, "change": {"actions": ["create"], "after_unknown": {head: after_unknown}}}
    )
    entries = mutated.setdefault("configuration", {}).setdefault("root_module", {}).setdefault("resources", [])
    configured = {entry["address"]: entry for entry in entries}
    for item in resources.values():
        if item["address"] not in configured:
            configured[item["address"]] = {
                "address": item["address"],
                "mode": "managed",
                "type": item["type"],
                "name": item["name"],
            }
            entries.append(configured[item["address"]])
    configured[address].setdefault("expressions", {})[head] = expression
    return mutated


def _finding_keys(result: AnalysisResult) -> set[tuple[str, str, tuple[str, ...]]]:
    return {
        (finding.rule_id, finding.severity.value, tuple(sorted(finding.affected_resources)))
        for finding in result.findings
    }


class AwsSymbolicLinkTests(unittest.TestCase):
    def test_symbolic_links_reproduce_the_known_analysis(self) -> None:
        for fixture, address, path, target in LINKS:
            with self.subTest(address=address, path=path):
                payload = _load(fixture)
                known = _analyze(payload)
                result = _analyze(with_unknown_reference(payload, address, path, [target, target.rsplit(".", 1)[0]]))

                self.assertEqual(_finding_keys(result), _finding_keys(known))
                references = result.analysis_coverage.references
                self.assertEqual(references.symbolically_resolved_relationships, 1)
                self.assertEqual(references.unconsumed_symbolic_relationships, 0)

    def test_ambiguous_link_is_not_filled(self) -> None:
        # Two candidate groups could be a list literal or a conditional; only an exact
        # single target is filled.
        payload = _load("sample_aws_alb_ec2_rds_plan.json")
        result = _analyze(
            with_unknown_reference(
                payload,
                "aws_db_instance.app",
                ("vpc_security_group_ids",),
                [
                    "aws_security_group.db.id",
                    "aws_security_group.db",
                    "aws_security_group.app.id",
                    "aws_security_group.app",
                ],
            )
        )

        database = result.inventory.get_by_address("aws_db_instance.app")
        assert database is not None
        self.assertEqual(database.security_group_ids, ())
        self.assertEqual(result.analysis_coverage.references.symbolically_resolved_relationships, 0)

    def test_known_links_are_not_overwritten(self) -> None:
        payload = _load("sample_aws_alb_ec2_rds_plan.json")
        known = _analyze(payload).inventory.get_by_address("aws_db_instance.app")

        assert known is not None
        self.assertNotIn("aws_security_group.db", known.security_group_ids)
        self.assertTrue(known.security_group_ids)


if __name__ == "__main__":
    unittest.main()
