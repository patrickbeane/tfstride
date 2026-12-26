from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

from tests.helpers.paths import FIXTURES_DIR
from tests.helpers.unknown_plans import analyze_with_unknown
from tfstride.analysis.undecided import finding_unknown_inputs
from tfstride.app import TfStride
from tfstride.cli import main
from tfstride.models import AnalysisResult
from tfstride.reporting.json_report import render_json
from tfstride.reporting.markdown import render_markdown
from tfstride.reporting.worst_case_findings import WorstCaseFindingGroup, order_with_worst_case_groups

FIXTURE = "sample_aws_ecs_topology_wildcard_plan.json"
ROLE_POLICY = "aws_iam_role.task.inline_policy"


def _unknown_role_policy_payload() -> dict[str, Any]:
    payload = json.loads((FIXTURES_DIR / "aws" / FIXTURE).read_text(encoding="utf-8"))
    role = next(
        item for item in payload["planned_values"]["root_module"]["resources"] if item["address"] == "aws_iam_role.task"
    )
    role["values"].pop("inline_policy", None)
    payload["resource_changes"] = [
        {"address": "aws_iam_role.task", "change": {"actions": ["create"], "after_unknown": {"inline_policy": True}}}
    ]
    return payload


def _result() -> AnalysisResult:
    return analyze_with_unknown(FIXTURE, {"aws_iam_role.task": ["inline_policy"]}, provider="aws")


def _section(markdown: str, start: str, end: str) -> str:
    return markdown.split(start, 1)[1].split(end, 1)[0]


class WorstCaseFindingGroupTests(unittest.TestCase):
    def test_findings_sharing_inputs_and_boundary_form_one_group(self) -> None:
        result = _result()
        high = [finding for finding in result.findings if finding.severity.value == "high"]
        groups = [entry for entry in order_with_worst_case_groups(high) if isinstance(entry, WorstCaseFindingGroup)]

        (group,) = groups
        self.assertEqual(group.unknown_inputs, (ROLE_POLICY,))
        self.assertEqual(len(group.findings), 11)
        self.assertTrue(all(finding.rule_id.startswith("aws-public-ecs-") for finding in group.findings))
        self.assertEqual(group.common_trust_boundary, "internet-to-service:internet->aws_lb.web")
        self.assertIn("aws_ecs_service.app", group.common_resources)

    def test_order_keeps_every_finding_exactly_once(self) -> None:
        findings = _result().findings
        entries = order_with_worst_case_groups(findings)
        flattened = [
            member
            for entry in entries
            for member in (entry.findings if isinstance(entry, WorstCaseFindingGroup) else (entry,))
        ]
        self.assertEqual(sorted(map(id, flattened)), sorted(map(id, findings)))

    def test_machine_readable_reports_keep_one_finding_per_rule(self) -> None:
        result = _result()
        findings = json.loads(render_json(result))["findings"]
        self.assertEqual(len(findings), len(result.findings))
        self.assertEqual(sum(1 for finding in result.findings if finding_unknown_inputs(finding)), 12)


class WorstCaseMarkdownTests(unittest.TestCase):
    def test_group_explains_the_shared_cause_once(self) -> None:
        markdown = render_markdown(_result())
        high = _section(markdown, "### High", "### Medium")

        self.assertIn("#### 11 findings depend on 1 value only known after apply", high)
        self.assertEqual(high.count(f"- Unknown inputs: `{ROLE_POLICY}`"), 1)
        self.assertEqual(high.count("  - network path:"), 1)
        self.assertEqual(high.count("Why these are reported"), 1)
        for rule_id in ("aws-public-ecs-dynamodb-table-topology-disruption", "aws-public-ecs-secret-access"):
            self.assertEqual(high.count(f"`{rule_id}`"), 1)
        # A fail-closed finding on a different boundary renders on its own.
        self.assertIn("#### Workload role carries sensitive permissions", high)

    def test_summary_counts_worst_case_findings(self) -> None:
        summary = _section(render_markdown(_result()), "## Summary", "## Analysis Coverage")
        self.assertIn(
            f"- Reported at worst case: `12` (waiting on 1 value only known after apply: `{ROLE_POLICY}`)",
            summary,
        )

    def test_reports_without_unknown_inputs_are_unchanged(self) -> None:
        markdown = render_markdown(TfStride(provider="aws").analyze_plan(FIXTURES_DIR / "aws" / FIXTURE))
        self.assertNotIn("Reported at worst case", markdown)
        self.assertNotIn("only known after apply", markdown)

    def test_a_single_worst_case_finding_keeps_its_full_entry(self) -> None:
        result = analyze_with_unknown(
            "sample_azure_identity_plan.json",
            {"azurerm_role_assignment.storage_owner": ["role_definition_name"]},
            provider="azure",
        )
        markdown = render_markdown(result)
        self.assertNotIn("findings depend on", markdown)
        self.assertIn("  - unknown inputs: azurerm_role_assignment.storage_owner.role_definition_name", markdown)


class WorstCaseCliTests(unittest.TestCase):
    def test_gate_failure_names_the_inputs_it_waits_on(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            plan_path = Path(tmp_dir) / "plan.json"
            plan_path.write_text(json.dumps(_unknown_role_policy_payload()), encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                exit_code = main([str(plan_path), "--provider", "aws", "--fail-on", "high", "--quiet"])

        self.assertNotEqual(exit_code, 0)
        self.assertIn(
            f"Note: 12 of these are reported at their worst case because 1 input(s) are only known after apply "
            f"({ROLE_POLICY})",
            stderr.getvalue(),
        )


if __name__ == "__main__":
    unittest.main()
