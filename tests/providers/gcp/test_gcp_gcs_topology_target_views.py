"""Pin the per-bucket IAM facts that the bucket-topology stage shares across workloads."""

from __future__ import annotations

import json
import unittest

from tests.helpers.gcp_gcs_plan import (
    CUSTOM_ROLE,
    PROJECT,
    _bucket,
    _bucket_grant,
    _project_grant,
    _workload,
    service_account_member,
)
from tests.providers.gcp.normalizer_support import _terraform_resource
from tfstride.models import TerraformResource
from tfstride.providers.gcp.gcs_grant_evaluation import GcsGrantConstraintContext
from tfstride.providers.gcp.normalizer import GcpNormalizer
from tfstride.providers.gcp.resource_decoration.cloud_run_gcs_bucket_topology_destruction_paths import (
    _bucket_targets,
    _iam_resources,
    _target_iam_views,
    _TargetIamView,
)
from tfstride.providers.gcp.resource_facts import gcp_facts
from tfstride.providers.gcp.resource_index import GcpDecorationContext, GcpResourceIndexBuilder
from tfstride.providers.gcp.resource_types import GcpResourceType

_CUSTOM_ROLE_REFERENCE = "google_project_iam_custom_role.storage_operator.name"
_BUCKET_SCOPE = f"projects/_/buckets/{PROJECT}-b0"


def _custom_role() -> TerraformResource:
    return _terraform_resource(
        "google_project_iam_custom_role.storage_operator",
        GcpResourceType.PROJECT_IAM_CUSTOM_ROLE,
        {
            "project": PROJECT,
            "role_id": "storageOperator",
            "name": CUSTOM_ROLE,
            "stage": "GA",
            "deleted": False,
            "permissions": ["storage.objects.get", "storage.buckets.delete"],
        },
    )


def _binding(
    name: str,
    role: str,
    *,
    bucket: int = 0,
    unknown: dict[str, object] | None = None,
) -> TerraformResource:
    return _terraform_resource(
        f"google_storage_bucket_iam_binding.{name}",
        GcpResourceType.STORAGE_BUCKET_IAM_BINDING,
        {
            "bucket": f"google_storage_bucket.b{bucket}.name",
            "role": role,
            "members": [service_account_member(0)],
        },
        unknown_values=unknown,
    )


def _policy(name: str, *, bucket: int = 0) -> TerraformResource:
    policy = {"bindings": [{"role": "roles/storage.admin", "members": [service_account_member(0)]}]}
    return _terraform_resource(
        f"google_storage_bucket_iam_policy.{name}",
        GcpResourceType.STORAGE_BUCKET_IAM_POLICY,
        {"bucket": f"google_storage_bucket.b{bucket}.name", "policy_data": json.dumps(policy)},
    )


def _views(resources: list[TerraformResource]) -> dict[str, _TargetIamView]:
    inventory = GcpNormalizer().normalize(resources)
    normalized = list(inventory.resources)
    targets, _ = _bucket_targets(normalized)
    grant_context = GcsGrantConstraintContext.build(normalized)
    context = GcpDecorationContext(GcpResourceIndexBuilder().build(normalized))
    views = _target_iam_views(targets, _iam_resources(normalized), context, grant_context.custom_roles)
    return {view.target.resource.address: view for view in views}


def _w0_results(resources: list[TerraformResource]) -> tuple[int, list[str]]:
    inventory = GcpNormalizer().normalize(resources)
    workload = inventory.get_by_address("google_cloud_run_v2_service.w0")
    assert workload is not None
    facts = gcp_facts(workload)
    return (
        len(facts.cloud_run_gcs_bucket_topology_destruction_paths),
        facts.cloud_run_gcs_bucket_topology_destruction_path_uncertainties,
    )


class GcpGcsTopologyTargetViewTests(unittest.TestCase):
    def test_each_target_has_a_view_over_every_iam_resource_in_order(self) -> None:
        views = _views(
            [
                _workload(0),
                _bucket(0),
                _bucket(1),
                _bucket_grant("first", 0, 0, "roles/storage.admin"),
                _project_grant("project", 0, "roles/storage.admin"),
                _bucket_grant("second", 0, 1, "roles/storage.admin"),
            ]
        )

        self.assertEqual(set(views), {"google_storage_bucket.b0", "google_storage_bucket.b1"})
        for address, view in views.items():
            with self.subTest(bucket=address):
                self.assertEqual(
                    [scoped.facts.resource.address for scoped in view.scoped_resources],
                    [
                        "google_storage_bucket_iam_member.first",
                        "google_project_iam_member.project",
                        "google_storage_bucket_iam_member.second",
                    ],
                )

    def test_scopes_are_evaluated_relative_to_each_bucket(self) -> None:
        views = _views(
            [
                _workload(0),
                _bucket(0),
                _bucket(1),
                _bucket_grant("on_b0", 0, 0, "roles/storage.admin"),
                _project_grant("project", 0, "roles/storage.admin"),
            ]
        )

        def scopes(address: str) -> dict[str, tuple[str | None, str | None]]:
            return {
                scoped.facts.resource.address: (scoped.scope_type, scoped.scope)
                for scoped in views[address].scoped_resources
            }

        self.assertEqual(
            scopes("google_storage_bucket.b0"),
            {
                "google_storage_bucket_iam_member.on_b0": ("bucket", _BUCKET_SCOPE),
                "google_project_iam_member.project": ("project", PROJECT),
            },
        )
        self.assertEqual(
            scopes("google_storage_bucket.b1"),
            {
                "google_storage_bucket_iam_member.on_b0": (None, None),
                "google_project_iam_member.project": ("project", PROJECT),
            },
        )

    def test_resource_facts_carry_bindings_mode_and_roles(self) -> None:
        views = _views([_workload(0), _bucket(0), _binding("managed", "roles/storage.admin")])

        facts = views["google_storage_bucket.b0"].scoped_resources[0].facts
        self.assertEqual(facts.management_mode, "authoritative_role_binding")
        self.assertEqual(facts.roles, ("role:roles/storage.admin",))
        self.assertFalse(facts.has_unresolved_role)
        self.assertEqual([binding["role"] for binding in facts.bindings], ["roles/storage.admin"])

    def test_overlapping_binding_and_member_make_the_role_ambiguous(self) -> None:
        view = _views(
            [
                _workload(0),
                _bucket(0),
                _binding("managed", "roles/storage.objectAdmin"),
                _bucket_grant("extra", 0, 0, "roles/storage.objectAdmin"),
            ]
        )["google_storage_bucket.b0"]

        self.assertEqual(view.ambiguous_roles, {("bucket", _BUCKET_SCOPE, "role:roles/storage.objectAdmin")})
        self.assertEqual(view.ambiguous_scopes, frozenset())
        self.assertTrue(any("is ambiguous because" in message for message in view.manager_uncertainties))

    def test_managers_without_a_matching_role_leave_the_bucket_clean(self) -> None:
        view = _views(
            [
                _workload(0),
                _bucket(0),
                _binding("managed", "roles/storage.objectViewer"),
                _bucket_grant("extra", 0, 0, "roles/storage.objectAdmin"),
            ]
        )["google_storage_bucket.b0"]

        self.assertEqual(view.ambiguous_roles, frozenset())
        self.assertEqual(view.ambiguous_scopes, frozenset())
        self.assertEqual(view.manager_uncertainties, ())

    def test_authoritative_binding_on_another_bucket_is_treated_as_an_unresolved_manager(self) -> None:
        # Current behavior, not an endorsement: a manager that names a different bucket by Terraform
        # address reports "bucket target is unresolved" here, so it counts as a potential overlapping
        # manager on every other bucket and makes that bucket's role unresolved too.
        views = _views(
            [
                _workload(0),
                _bucket(0),
                _bucket(1),
                _binding("managed", "roles/storage.objectAdmin", bucket=0),
                _bucket_grant("other", 0, 1, "roles/storage.objectAdmin"),
            ]
        )

        elsewhere = views["google_storage_bucket.b1"]
        managed = elsewhere.scoped_resources[0]
        self.assertEqual((managed.scope_type, managed.scope), (None, None))
        self.assertEqual(managed.scope_uncertainty, "bucket target is unresolved")
        self.assertEqual(
            elsewhere.ambiguous_roles,
            {("bucket", f"projects/_/buckets/{PROJECT}-b1", "role:roles/storage.objectAdmin")},
        )

    def test_authoritative_policy_overlapping_another_manager_makes_the_scope_ambiguous(self) -> None:
        view = _views(
            [_workload(0), _bucket(0), _policy("authoritative"), _bucket_grant("extra", 0, 0, "roles/storage.admin")]
        )["google_storage_bucket.b0"]

        self.assertEqual(view.ambiguous_scopes, {("bucket", _BUCKET_SCOPE)})
        self.assertTrue(
            any(
                "authoritative policy and other Terraform IAM managers overlap" in m for m in view.manager_uncertainties
            )
        )

    def test_authoritative_binding_with_an_unresolved_role_makes_the_scope_unresolved(self) -> None:
        view = _views([_workload(0), _bucket(0), _binding("unknown_role", "", unknown={"role": True})])[
            "google_storage_bucket.b0"
        ]

        self.assertTrue(view.scoped_resources[0].facts.has_unresolved_role)
        self.assertEqual(view.ambiguous_scopes, {("bucket", _BUCKET_SCOPE)})
        self.assertTrue(any("may be an overlapping authoritative IAM manager" in m for m in view.manager_uncertainties))

    def test_custom_role_aliases_are_reconciled_into_one_ambiguous_role(self) -> None:
        view = _views(
            [
                _workload(0),
                _bucket(0),
                _custom_role(),
                _binding("managed", _CUSTOM_ROLE_REFERENCE),
                _bucket_grant("extra", 0, 0, CUSTOM_ROLE),
            ]
        )["google_storage_bucket.b0"]

        self.assertEqual(len(view.ambiguous_roles), 1)
        ((scope_type, scope, role),) = view.ambiguous_roles
        self.assertEqual((scope_type, scope), ("bucket", _BUCKET_SCOPE))
        self.assertIn("storage_operator", role)

    def test_alias_overlap_suppresses_the_destruction_path_and_reports_the_ambiguity(self) -> None:
        member_only = [_workload(0), _bucket(0), _custom_role(), _bucket_grant("extra", 0, 0, CUSTOM_ROLE)]
        paths, uncertainties = _w0_results(member_only)
        self.assertEqual(paths, 1)
        self.assertEqual(uncertainties, [])

        paths, uncertainties = _w0_results([*member_only, _binding("managed", _CUSTOM_ROLE_REFERENCE)])
        self.assertEqual(paths, 0)
        self.assertEqual(len(uncertainties), 1)
        self.assertIn("is ambiguous because authoritative role bindings overlap", uncertainties[0])


if __name__ == "__main__":
    unittest.main()
