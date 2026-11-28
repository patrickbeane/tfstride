"""Pin the per-bucket IAM facts that the bucket-topology stage shares across workloads."""

from __future__ import annotations

import copy
import json
import unittest
from unittest.mock import patch

from tests.helpers.gcp_gcs_plan import (
    CASES,
    CUSTOM_ROLE,
    PROJECT,
    _bucket,
    _bucket_grant,
    _project_grant,
    _workload,
    build_gcs_candidate_resources,
    build_gcs_case,
    service_account_member,
)
from tests.providers.gcp.normalizer_support import _terraform_resource
from tests.providers.gcp.test_gcp_gcs_topology_workload_independence import _overlapping_manager_resources
from tfstride.models import NormalizedResource, TerraformResource
from tfstride.providers.gcp.gcs_grant_evaluation import GcsGrantConstraintContext
from tfstride.providers.gcp.metadata import GcpResourceMetadata
from tfstride.providers.gcp.normalizer import GcpNormalizer
from tfstride.providers.gcp.resource_decoration import cloud_run_gcs_bucket_topology_destruction_paths as topology
from tfstride.providers.gcp.resource_decoration.cloud_run_gcs_bucket_topology_destruction_paths import (
    CurrentCloudRunGcsBucketTopologyDestructionPaths,
    _bucket_targets,
    _iam_resources,
    _target_iam_views,
    _TargetIamView,
    current_cloud_run_gcs_bucket_topology_destruction_paths,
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


_TOPOLOGY = "tfstride.providers.gcp.resource_decoration.cloud_run_gcs_bucket_topology_destruction_paths"


def _revalidation(
    resources: list[TerraformResource],
) -> tuple[
    CurrentCloudRunGcsBucketTopologyDestructionPaths,
    GcsGrantConstraintContext,
    GcpDecorationContext,
    list[NormalizedResource],
    list[NormalizedResource],
    list[NormalizedResource],
]:
    inventory = GcpNormalizer().normalize(resources)
    normalized = list(inventory.resources)
    grant_context = GcsGrantConstraintContext.build(normalized)
    context = GcpDecorationContext(grant_context.index)
    workloads = [item for item in normalized if item.resource_type == GcpResourceType.CLOUD_RUN_V2_SERVICE]
    buckets = list(inventory.by_type(GcpResourceType.STORAGE_BUCKET))
    resolver = CurrentCloudRunGcsBucketTopologyDestructionPaths(normalized, context, grant_context)
    return resolver, grant_context, context, normalized, workloads, buckets


class GcpGcsTopologyRevalidationReuseTests(unittest.TestCase):
    def _assert_matches_one_off_recomputation(self, resources: list[TerraformResource]) -> int:
        resolver, grant_context, context, normalized, workloads, buckets = _revalidation(resources)
        pairs = [(workload, bucket) for workload in workloads for bucket in buckets]
        produced = 0
        for order in (pairs, list(reversed(pairs)), pairs):
            for workload, bucket in order:
                expected = current_cloud_run_gcs_bucket_topology_destruction_paths(
                    workload, bucket, normalized, context, grant_context=grant_context
                )
                produced += len(expected)
                with self.subTest(workload=workload.address, bucket=bucket.address):
                    self.assertEqual(resolver.paths(workload, bucket), expected)
        return produced

    def test_shared_resolver_matches_one_off_recomputation_for_every_pair(self) -> None:
        produced = 0
        for case in CASES:
            with self.subTest(case=case):
                produced += self._assert_matches_one_off_recomputation(build_gcs_case(case))
        produced += self._assert_matches_one_off_recomputation(_overlapping_manager_resources())
        produced += self._assert_matches_one_off_recomputation(build_gcs_candidate_resources(4, 3))

        self.assertGreater(produced, 0)

    def test_bucket_facts_are_computed_once_per_bucket_however_many_workloads_ask(self) -> None:
        resolver, _, _, normalized, workloads, buckets = _revalidation(build_gcs_candidate_resources(5, 4))
        iam_resources = [item for item in normalized if item.resource_type.endswith("_iam_member")]

        with (
            patch(f"{_TOPOLOGY}._target_iam_view", wraps=topology._target_iam_view) as views,
            patch(f"{_TOPOLOGY}._iam_resource_facts", wraps=topology._iam_resource_facts) as facts,
        ):
            for _ in range(2):
                for workload in workloads:
                    for bucket in buckets:
                        resolver.paths(workload, bucket)

        self.assertEqual(views.call_count, len(buckets))
        self.assertEqual(facts.call_count, len(iam_resources))

    def test_a_different_bucket_object_at_the_same_address_is_recomputed(self) -> None:
        resolver, _, _, _, workloads, buckets = _revalidation(build_gcs_candidate_resources(2, 2))
        workload = workloads[0]
        bucket = buckets[0]
        before = resolver.paths(workload, bucket)
        self.assertTrue(before)

        renamed = copy.deepcopy(bucket)
        gcp_facts(renamed).set(GcpResourceMetadata.BUCKET_NAME, "renamed-bucket")
        self.assertNotEqual(resolver.paths(workload, renamed), before)
        self.assertEqual(resolver.paths(workload, bucket), before)

    def test_non_workloads_and_non_buckets_have_no_paths(self) -> None:
        resolver, _, _, normalized, workloads, buckets = _revalidation(build_gcs_candidate_resources(1, 1))
        other = next(item for item in normalized if item.resource_type.endswith("_iam_member"))

        self.assertEqual(resolver.paths(other, buckets[0]), [])
        self.assertEqual(resolver.paths(workloads[0], other), [])


if __name__ == "__main__":
    unittest.main()
