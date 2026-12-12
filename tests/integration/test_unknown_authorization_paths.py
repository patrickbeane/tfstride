from __future__ import annotations

import glob
import unittest

from tests.helpers.paths import FIXTURES_DIR
from tests.helpers.unknown_plans import analyze_with_unknown, findings_for, undecided
from tfstride.app import TfStride
from tfstride.models import AnalysisResult, BoundaryType, Severity


def _unknown_boundaries(result: AnalysisResult) -> dict[tuple[str, str], tuple[str, ...]]:
    return {
        (boundary.source, boundary.target): boundary.unknown_inputs
        for boundary in result.trust_boundaries
        if boundary.authorization == "unknown"
    }


def _aws_with_unknown_inline_policy(fixture: str, role: str) -> AnalysisResult:
    return analyze_with_unknown(fixture, {role: ["inline_policy"]}, provider="aws")


class UnknownAuthorizationBoundaryTests(unittest.TestCase):
    def test_checked_in_fixtures_build_no_unknown_authorization_boundaries(self) -> None:
        # None of the fixtures leaves a policy or binding unknown between a workload and
        # a data store, so their reports are unchanged by this state.
        for fixture in sorted(glob.glob(str(FIXTURES_DIR / "*" / "*.json"))):
            with self.subTest(fixture=fixture.rsplit("/", 2)[-2:]):
                self.assertEqual(_unknown_boundaries(TfStride().analyze_plan(fixture)), {})

    def test_unknown_aws_role_policy_may_reach_secrets_and_buckets(self) -> None:
        result = _aws_with_unknown_inline_policy("sample_aws_ecs_fargate_plan.json", "aws_iam_role.task")

        boundaries = _unknown_boundaries(result)
        self.assertEqual(
            boundaries[("aws_ecs_service.app", "aws_secretsmanager_secret.app")],
            ("aws_iam_role.task.inline_policy",),
        )
        boundary = next(
            item
            for item in result.trust_boundaries
            if (item.source, item.target) == ("aws_ecs_service.app", "aws_secretsmanager_secret.app")
        )
        self.assertEqual(boundary.boundary_type, BoundaryType.WORKLOAD_TO_DATA_STORE)
        self.assertIn("only known after apply", boundary.rationale)

    def test_aws_transitive_path_through_unknown_policy_is_undecided(self) -> None:
        # The path's severity does not depend on the policy and is at most medium, so
        # it is reported as an observation rather than failing closed.
        rule_id = "aws-private-data-transitive-exposure"
        result = _aws_with_unknown_inline_policy("sample_aws_ecs_fargate_plan.json", "aws_iam_role.task")

        self.assertFalse(
            any(
                "aws_secretsmanager_secret.app" in finding.affected_resources
                for finding in findings_for(result, rule_id)
            )
        )
        observation = undecided(result)[rule_id]
        self.assertIn("aws_secretsmanager_secret.app", observation["affected_resources"])
        self.assertEqual(observation["unknown_inputs"], ["aws_iam_role.task.inline_policy"])

    def test_gcp_public_workload_path_through_unknown_binding_fails_closed(self) -> None:
        rule_id = "gcp-public-workload-sensitive-data-access"
        cases = (
            ("sample_gcp_plan.json", "google_bigquery_dataset_iam_binding.analytics_viewers", "members"),
            ("sample_gcp_plan.json", "google_bigquery_dataset_iam_binding.analytics_viewers", "role"),
            ("sample_gcp_serverless_plan.json", "google_secret_manager_secret_iam_member.function_accessor", "member"),
        )
        for fixture, binding, attribute in cases:
            with self.subTest(binding=binding, attribute=attribute):
                result = analyze_with_unknown(fixture, {binding: [attribute]})

                finding = next(
                    item
                    for item in findings_for(result, rule_id)
                    if any(f"{binding}.{attribute}" in value for e in item.evidence for value in e.values)
                )
                self.assertEqual(finding.severity, Severity.HIGH)
                self.assertIn("only known after apply", finding.rationale)
                self.assertTrue(
                    any(inputs == (f"{binding}.{attribute}",) for inputs in _unknown_boundaries(result).values())
                )

    def test_established_data_paths_decide_the_gcp_finding(self) -> None:
        # The Cloud Run service keeps its own exact secret path when another workload's
        # binding is unknown, so its finding carries no unknown-input evidence.
        rule_id = "gcp-public-workload-sensitive-data-access"
        result = analyze_with_unknown(
            "sample_gcp_serverless_plan.json",
            {"google_secret_manager_secret_iam_member.function_accessor": ["member"]},
        )

        cloud_run = next(
            item
            for item in findings_for(result, rule_id)
            if item.affected_resources[0] == "google_cloud_run_v2_service.api"
        )
        self.assertNotIn("unknown_inputs", {item.key for item in cloud_run.evidence})

    def test_gcp_service_account_key_with_unknown_grants_fails_closed(self) -> None:
        rule_id = "gcp-service-account-key-effective-access"
        binding = "google_bigquery_dataset_iam_binding.analytics_viewers"
        for attribute in ("members", "role"):
            with self.subTest(attribute=attribute):
                known = findings_for(TfStride().analyze_plan(FIXTURES_DIR / "gcp" / "sample_gcp_plan.json"), rule_id)
                result = analyze_with_unknown("sample_gcp_plan.json", {binding: [attribute]})

                self.assertTrue(known)
                finding = findings_for(result, rule_id)[0]
                evidence = {item.key: item.values for item in finding.evidence}
                self.assertEqual(finding.severity, Severity.HIGH)
                self.assertEqual(evidence["unknown_inputs"], [f"{binding}.{attribute}"])
                self.assertEqual(evidence["possible_grant_sources"], [binding])


if __name__ == "__main__":
    unittest.main()
