from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tests.helpers.paths import FIXTURES_DIR
from tests.providers.gcp.normalizer_support import _terraform_resource
from tfstride.app import TfStride
from tfstride.models import AnalysisResult, Finding, Severity
from tfstride.providers.gcp.iam_resource_normalizers import (
    normalize_artifact_registry_repository_iam_binding,
    normalize_artifact_registry_repository_iam_member,
)
from tfstride.providers.gcp.metadata import GcpResourceMetadata
from tfstride.providers.gcp.serverless_normalizers import (
    normalize_cloud_run_v2_service_iam_member,
    normalize_cloudfunctions_function_iam_binding,
    normalize_cloudfunctions_function_iam_member,
)


class GcpUnknownBindingNormalizationTests(unittest.TestCase):
    def test_serverless_members_keep_bindings_with_unknown_member_or_role(self) -> None:
        cases = (
            (normalize_cloud_run_v2_service_iam_member, "google_cloud_run_v2_service_iam_member", "name"),
            (
                normalize_cloudfunctions_function_iam_member,
                "google_cloudfunctions_function_iam_member",
                "cloud_function",
            ),
        )
        for normalize, resource_type, target_key in cases:
            for unknown, expected in (
                ({"member": True}, {"role": "roles/run.invoker", "members": [], "members_state": "unknown"}),
                ({"role": True}, {"role": None, "members": ["allUsers"], "role_state": "unknown"}),
            ):
                with self.subTest(resource_type=resource_type, unknown=unknown):
                    values = {target_key: "svc", "role": "roles/run.invoker", "member": "allUsers"}
                    for key in unknown:
                        values.pop(key)

                    normalized = normalize(
                        _terraform_resource(f"{resource_type}.pending", resource_type, values, unknown_values=unknown)
                    )

                    self.assertEqual(normalized.get_metadata_field(GcpResourceMetadata.IAM_BINDINGS), [expected])

    def test_serverless_binding_keeps_binding_with_unknown_members(self) -> None:
        normalized = normalize_cloudfunctions_function_iam_binding(
            _terraform_resource(
                "google_cloudfunctions_function_iam_binding.pending",
                "google_cloudfunctions_function_iam_binding",
                {"cloud_function": "fn", "role": "roles/cloudfunctions.invoker"},
                unknown_values={"members": True},
            )
        )

        self.assertEqual(
            normalized.get_metadata_field(GcpResourceMetadata.IAM_BINDINGS),
            [{"role": "roles/cloudfunctions.invoker", "members": [], "members_state": "unknown"}],
        )

    def test_artifact_registry_keeps_bindings_with_unknown_member_or_members(self) -> None:
        member = normalize_artifact_registry_repository_iam_member(
            _terraform_resource(
                "google_artifact_registry_repository_iam_member.pending",
                "google_artifact_registry_repository_iam_member",
                {"repository": "repo", "role": "roles/artifactregistry.reader"},
                unknown_values={"member": True},
            )
        )
        binding = normalize_artifact_registry_repository_iam_binding(
            _terraform_resource(
                "google_artifact_registry_repository_iam_binding.pending",
                "google_artifact_registry_repository_iam_binding",
                {"repository": "repo", "members": ["allUsers"]},
                unknown_values={"role": True},
            )
        )

        self.assertEqual(
            member.get_metadata_field(GcpResourceMetadata.IAM_BINDINGS),
            [{"role": "roles/artifactregistry.reader", "members": [], "members_state": "unknown"}],
        )
        self.assertEqual(
            binding.get_metadata_field(GcpResourceMetadata.IAM_BINDINGS),
            [{"role": None, "members": ["allUsers"], "role_state": "unknown"}],
        )

    def test_known_serverless_bindings_are_unchanged(self) -> None:
        normalized = normalize_cloud_run_v2_service_iam_member(
            _terraform_resource(
                "google_cloud_run_v2_service_iam_member.public",
                "google_cloud_run_v2_service_iam_member",
                {"name": "svc", "role": "roles/run.invoker", "member": "allUsers"},
            )
        )

        self.assertEqual(
            normalized.get_metadata_field(GcpResourceMetadata.IAM_BINDINGS),
            [{"role": "roles/run.invoker", "members": ["allUsers"]}],
        )


NIGHTMARE = "sample_gcp_nightmare_plan.json"
BASELINE = "sample_gcp_baseline_plan.json"


def analyze_with_unknown(
    fixture: str,
    unknown: dict[str, list[str]],
    *,
    expressions: dict[str, dict[str, Any]] | None = None,
) -> AnalysisResult:
    """Analyze a GCP fixture with the given attributes of each address made unknown.

    `expressions` adds configuration expressions per address, as Terraform emits them
    for references to other resources.
    """
    payload = json.loads((FIXTURES_DIR / "gcp" / fixture).read_text(encoding="utf-8"))
    if expressions:
        # Real plans list every resource in `configuration`; references only resolve to
        # resources that appear there.
        entries = payload.setdefault("configuration", {}).setdefault("root_module", {}).setdefault("resources", [])
        configured = {entry["address"]: entry for entry in entries}
        for item in payload["planned_values"]["root_module"]["resources"]:
            if item["address"] not in configured:
                configured[item["address"]] = {
                    "address": item["address"],
                    "mode": "managed",
                    "type": item["type"],
                    "name": item["name"],
                }
                entries.append(configured[item["address"]])
        for address, resource_expressions in expressions.items():
            configured[address].setdefault("expressions", {}).update(resource_expressions)
    resources = {item["address"]: item for item in payload["planned_values"]["root_module"]["resources"]}
    changes = payload.setdefault("resource_changes", []) or []
    payload["resource_changes"] = changes
    for address, attributes in unknown.items():
        for attribute in attributes:
            resources[address]["values"].pop(attribute, None)
        changes.append(
            {
                "address": address,
                "change": {"actions": ["create"], "after_unknown": dict.fromkeys(attributes, True)},
            }
        )
    with tempfile.TemporaryDirectory() as tmp_dir:
        plan_path = Path(tmp_dir) / "plan.json"
        plan_path.write_text(json.dumps(payload), encoding="utf-8")
        return TfStride(provider="gcp").analyze_plan(plan_path)


def undecided(result: AnalysisResult) -> dict[str, dict[str, Any]]:
    return {
        observation.observation_id.removesuffix("-input-unknown"): {
            "affected_resources": observation.affected_resources,
            **{item.key: item.values for item in observation.evidence},
        }
        for observation in result.observations
        if observation.observation_id.endswith("-input-unknown")
    }


def findings_for(result: AnalysisResult, rule_id: str) -> list[Finding]:
    return [finding for finding in result.findings if finding.rule_id == rule_id]


class GcpUnknownBindingObserveTests(unittest.TestCase):
    def test_unknown_member_on_resource_bindings_reports_public_access_rules_as_undecided(self) -> None:
        cases = (
            (
                "gcp-pubsub-public-access",
                "google_pubsub_topic_iam_member.public_publisher",
                ["member"],
                "google_pubsub_topic_iam_member.public_publisher.member",
            ),
            (
                "gcp-bigquery-public-access",
                "google_bigquery_dataset_iam_binding.analytics_viewers",
                ["members"],
                "google_bigquery_dataset_iam_binding.analytics_viewers.members",
            ),
            (
                "gcp-sensitive-resource-iam-external-access",
                "google_secret_manager_secret_iam_member.public_accessor",
                ["member"],
                "google_secret_manager_secret_iam_member.public_accessor.member",
            ),
            (
                "gcp-gcs-public-access",
                "google_storage_bucket_iam_member.public_logs_reader",
                ["member"],
                "google_storage_bucket_iam_member.public_logs_reader.member",
            ),
            (
                "gcp-cloud-run-public-invoker",
                "google_cloud_run_v2_service_iam_member.public_invoker",
                ["member"],
                "google_cloud_run_v2_service_iam_member.public_invoker.member",
            ),
            (
                "gcp-cloud-functions-public-invoker",
                "google_cloudfunctions_function_iam_member.public_invoker",
                ["member"],
                "google_cloudfunctions_function_iam_member.public_invoker.member",
            ),
        )
        for rule_id, address, attributes, unknown_input in cases:
            with self.subTest(rule_id=rule_id):
                known = findings_for(TfStride().analyze_plan(FIXTURES_DIR / "gcp" / NIGHTMARE), rule_id)
                result = analyze_with_unknown(NIGHTMARE, {address: attributes})

                self.assertLess(len(findings_for(result, rule_id)), len(known))
                observation = undecided(result)[rule_id]
                self.assertIn(address, observation["affected_resources"])
                self.assertEqual(observation["unknown_inputs"], [unknown_input])

    def test_unknown_role_with_non_broad_known_members_stays_quiet(self) -> None:
        # The KMS decrypter's member is a foreign-project service account, not a public
        # principal, so an unknown role cannot make the key publicly readable.
        result = analyze_with_unknown(
            NIGHTMARE,
            {"google_kms_crypto_key_iam_member.partner_decrypter": ["role"]},
        )

        self.assertNotIn("gcp-pubsub-public-access", undecided(result))
        self.assertIn("gcp-sensitive-resource-iam-external-access", undecided(result))

    def test_public_access_prevention_keeps_worst_case_severity_with_unknown_member(self) -> None:
        rule_id = "gcp-gcs-public-access-prevention-not-enforced"
        address = "google_storage_bucket_iam_member.public_logs_reader"
        known = findings_for(TfStride().analyze_plan(FIXTURES_DIR / "gcp" / NIGHTMARE), rule_id)
        result = analyze_with_unknown(NIGHTMARE, {address: ["member"]})

        public_bucket = next(finding for finding in known if finding.severity is Severity.MEDIUM)
        finding = next(
            item
            for item in findings_for(result, rule_id)
            if item.affected_resources == public_bucket.affected_resources
        )
        self.assertEqual(finding.severity, public_bucket.severity)
        self.assertEqual(
            {item.key: item.values for item in finding.evidence}["unknown_inputs"],
            [f"{address}.member"],
        )
        self.assertNotIn(rule_id, undecided(result))

    def test_privileged_role_with_unknown_member_is_still_reported(self) -> None:
        rule_id = "gcp-project-iam-privileged-role"
        result = analyze_with_unknown(NIGHTMARE, {"google_project_iam_member.public_owner": ["member"]})

        finding = next(
            item
            for item in findings_for(result, rule_id)
            if item.affected_resources == ["google_project_iam_member.public_owner"]
        )
        evidence = {item.key: item.values for item in finding.evidence}
        self.assertEqual(finding.severity, Severity.HIGH)
        self.assertEqual(evidence["iam_binding"], ["member=<unknown until apply>", "role=roles/owner"])
        self.assertEqual(evidence["unknown_inputs"], ["google_project_iam_member.public_owner.member"])
        self.assertNotIn(rule_id, undecided(result))
        self.assertEqual(
            undecided(result)["gcp-project-iam-broad-principal"]["unknown_inputs"],
            ["google_project_iam_member.public_owner.member"],
        )

    def test_unknown_role_reports_privileged_role_rules_as_undecided(self) -> None:
        cases = (
            ("gcp-project-iam-privileged-role", "google_project_iam_member.public_owner"),
            ("gcp-org-folder-iam-privileged-role", "google_folder_iam_member.folder_admin"),
        )
        for rule_id, address in cases:
            with self.subTest(rule_id=rule_id):
                result = analyze_with_unknown(NIGHTMARE, {address: ["role"]})

                self.assertFalse(
                    any(finding.affected_resources == [address] for finding in findings_for(result, rule_id))
                )
                self.assertEqual(undecided(result)[rule_id]["unknown_inputs"], [f"{address}.role"])

    def test_unknown_custom_role_permissions_report_privileged_role_as_undecided(self) -> None:
        rule_id = "gcp-project-iam-privileged-role"
        known = findings_for(TfStride().analyze_plan(FIXTURES_DIR / "gcp" / BASELINE), rule_id)
        result = analyze_with_unknown(BASELINE, {"google_project_iam_custom_role.deploy_admin": ["permissions"]})

        self.assertEqual(
            [finding.affected_resources for finding in known], [["google_project_iam_member.deploy_admin"]]
        )
        self.assertEqual(findings_for(result, rule_id), [])
        observation = undecided(result)[rule_id]
        self.assertEqual(observation["affected_resources"], ["google_project_iam_member.deploy_admin"])
        self.assertEqual(observation["unknown_inputs"], ["google_project_iam_custom_role.deploy_admin.permissions"])

    def test_fully_known_fixtures_report_no_undecided_iam_rules(self) -> None:
        for fixture in (NIGHTMARE, BASELINE, "sample_gcp_plan.json", "sample_gcp_serverless_plan.json"):
            with self.subTest(fixture=fixture):
                self.assertEqual(undecided(TfStride().analyze_plan(FIXTURES_DIR / "gcp" / fixture)), {})


BLAST_RADIUS = "gcp-inherited-iam-blast-radius"
SENSITIVE_ACCESS = "gcp-inherited-iam-sensitive-resource-access"
SERVICE_ACCOUNT_EMAIL = {"references": ["google_service_account.web.email", "google_service_account.web"]}


def _inherited(result: AnalysisResult, rule_id: str, source: str) -> Finding | None:
    return next((item for item in findings_for(result, rule_id) if item.affected_resources[0] == source), None)


class GcpInPlanServiceAccountMemberTests(unittest.TestCase):
    def test_in_plan_service_account_member_does_not_leave_public_access_undecided(self) -> None:
        source = "google_pubsub_topic_iam_member.public_publisher"
        result = analyze_with_unknown(
            NIGHTMARE,
            {source: ["member"], "google_service_account.web": ["email", "member"]},
            expressions={source: {"member": SERVICE_ACCOUNT_EMAIL}},
        )

        self.assertNotIn("gcp-pubsub-public-access", undecided(result))
        self.assertFalse(
            any(source in finding.affected_resources for finding in findings_for(result, "gcp-pubsub-public-access"))
        )

    def test_unknown_member_referencing_a_non_service_account_stays_unknown(self) -> None:
        source = "google_pubsub_topic_iam_member.public_publisher"
        result = analyze_with_unknown(
            NIGHTMARE,
            {source: ["member"]},
            expressions={
                source: {"member": {"references": ["google_pubsub_topic.events.name", "google_pubsub_topic.events"]}}
            },
        )

        self.assertEqual(
            undecided(result)["gcp-pubsub-public-access"]["unknown_inputs"],
            [f"{source}.member"],
        )


class GcpUnknownInheritedGrantTests(unittest.TestCase):
    def test_known_privileged_role_with_unknown_member_is_decided_at_worst_case_severity(self) -> None:
        source = "google_project_iam_member.public_owner"
        result = analyze_with_unknown(NIGHTMARE, {source: ["member"]})

        for rule_id in (BLAST_RADIUS, SENSITIVE_ACCESS):
            with self.subTest(rule_id=rule_id):
                finding = _inherited(result, rule_id, source)
                assert finding is not None
                evidence = {item.key: item.values for item in finding.evidence}
                self.assertEqual(finding.severity, Severity.HIGH)
                self.assertIn("member=<unknown until apply>", evidence["iam_binding"])
                self.assertEqual(evidence["unknown_inputs"], [f"{source}.member"])

    def test_unknown_member_on_non_privileged_grant_fails_closed(self) -> None:
        # roles/viewer alone does not decide blast radius; an unknown member could be
        # allUsers, and that worst case is high.
        source = "google_project_iam_member.web_viewer"
        known = _inherited(TfStride().analyze_plan(FIXTURES_DIR / "gcp" / "sample_gcp_plan.json"), BLAST_RADIUS, source)
        result = analyze_with_unknown("sample_gcp_plan.json", {source: ["member"]})

        finding = _inherited(result, BLAST_RADIUS, source)
        assert known is not None and finding is not None
        self.assertEqual(known.severity, Severity.MEDIUM)
        self.assertEqual(finding.severity, Severity.HIGH)
        self.assertEqual({item.key: item.values for item in finding.evidence}["unknown_inputs"], [f"{source}.member"])

    def test_unknown_role_fails_closed_for_both_inherited_rules(self) -> None:
        source = "google_project_iam_member.web_viewer"
        result = analyze_with_unknown("sample_gcp_plan.json", {source: ["role"]})

        for rule_id in (BLAST_RADIUS, SENSITIVE_ACCESS):
            with self.subTest(rule_id=rule_id):
                finding = _inherited(result, rule_id, source)
                assert finding is not None
                self.assertEqual(finding.severity, Severity.HIGH)
                self.assertIn(
                    "role=<unknown until apply>", {item.key: item.values for item in finding.evidence}["iam_binding"]
                )

    def test_unknown_member_from_an_in_plan_service_account_is_not_treated_as_public(self) -> None:
        # `serviceAccount:${google_service_account.web.email}` is unknown on first apply but
        # can never be allUsers, a domain, or a foreign-project identity.
        source = "google_project_iam_member.web_viewer"
        result = analyze_with_unknown(
            "sample_gcp_plan.json",
            {source: ["member"], "google_service_account.web": ["email", "member"]},
            expressions={source: {"member": SERVICE_ACCOUNT_EMAIL}},
        )

        self.assertIsNone(_inherited(result, BLAST_RADIUS, source))
        self.assertNotIn(BLAST_RADIUS, undecided(result))

    def test_first_apply_service_account_binding_stays_quiet(self) -> None:
        result = TfStride().analyze_plan(FIXTURES_DIR / "gcp" / "sample_gcp_first_apply_symbolic_plan.json")

        self.assertIsNone(_inherited(result, BLAST_RADIUS, "google_project_iam_binding.runtime"))
        self.assertEqual(undecided(result), {})


class GcpPublicWorkloadUnknownInvokerTests(unittest.TestCase):
    rule_id = "gcp-public-workload-sensitive-data-access"

    def test_unknown_invoker_on_public_ingress_fails_closed_for_data_paths(self) -> None:
        cases = (
            ("google_cloud_run_v2_service.api", "google_cloud_run_v2_service_iam_member.public_invoker"),
            ("google_cloudfunctions_function.worker", "google_cloudfunctions_function_iam_member.public_invoker"),
        )
        for workload, invoker in cases:
            with self.subTest(workload=workload):
                result = analyze_with_unknown("sample_gcp_serverless_plan.json", {invoker: ["member"]})

                finding = next(
                    item for item in findings_for(result, self.rule_id) if item.affected_resources[0] == workload
                )
                evidence = {item.key: item.values for item in finding.evidence}
                self.assertEqual(finding.severity, Severity.HIGH)
                self.assertEqual(evidence["unknown_inputs"], [f"{invoker}.member"])
                self.assertIn(invoker, finding.affected_resources)
                self.assertIn("only known after apply", finding.rationale)
                self.assertNotIn(self.rule_id, undecided(result))

    def test_known_public_workloads_have_no_unknown_input_evidence(self) -> None:
        result = TfStride().analyze_plan(FIXTURES_DIR / "gcp" / "sample_gcp_serverless_plan.json")

        for finding in findings_for(result, self.rule_id):
            with self.subTest(workload=finding.affected_resources[0]):
                self.assertNotIn("unknown_inputs", {item.key for item in finding.evidence})


if __name__ == "__main__":
    unittest.main()
