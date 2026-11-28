"""A long-lived grant context must answer every (principal, bucket) query like a fresh one.

Project and ancestor grant selection depend on the bucket and the inventory, not on the principal asking.
These cases query one context repeatedly, in several orders, across buckets in different projects and
folders, with overlapping, conditional, unresolved and authoritative managers, and compare every answer
with a context built just for that query.
"""

from __future__ import annotations

import copy
import json
import unittest
from collections.abc import Sequence
from typing import Any, cast
from unittest.mock import patch

from tests.providers.gcp.normalizer_support import _terraform_resource
from tfstride.models import NormalizedResource, TerraformResource
from tfstride.providers.gcp.gcs_grant_evaluation import GcsGrantConstraintContext
from tfstride.providers.gcp.gcs_project_grants import ancestor_grant_sources, project_grant_sources
from tfstride.providers.gcp.metadata import GcpResourceMetadata
from tfstride.providers.gcp.normalizer import GcpNormalizer
from tfstride.providers.gcp.resource_facts import gcp_facts
from tfstride.providers.gcp.resource_types import GcpResourceType

_P1 = "tfstride-demo"
_P2 = "tfstride-other"
_VIEWER = "roles/storage.objectViewer"
_CREATOR = "roles/storage.objectCreator"
_ADMIN = "roles/storage.admin"
_A = "serviceAccount:a@tfstride-demo.iam.gserviceaccount.com"
_B = "serviceAccount:b@tfstride-demo.iam.gserviceaccount.com"
_C = "serviceAccount:c@tfstride-demo.iam.gserviceaccount.com"
_PRINCIPALS = (_A, _B, _C)


def _project(address: str, project_id: str, folder_id: str) -> TerraformResource:
    return _terraform_resource(address, GcpResourceType.PROJECT, {"project_id": project_id, "folder_id": folder_id})


def _folder(address: str, name: str, parent: str) -> TerraformResource:
    return _terraform_resource(address, GcpResourceType.FOLDER, {"name": name, "parent": parent})


def _bucket(index: int, project: str) -> TerraformResource:
    return _terraform_resource(
        f"google_storage_bucket.b{index}",
        GcpResourceType.STORAGE_BUCKET,
        {"name": f"{project}-b{index}", "project": project, "location": "US"},
    )


def _project_manager(
    kind: str,
    name: str,
    project: str,
    role: str,
    members: Sequence[str],
    *,
    unknown: dict[str, object] | None = None,
) -> TerraformResource:
    resource_type = f"google_project_iam_{kind}"
    values: dict[str, object] = {"project": project}
    if kind == "member":
        values |= {"role": role, "member": members[0]}
    elif kind == "binding":
        values |= {"role": role, "members": list(members)}
    else:
        values["policy_data"] = json.dumps({"bindings": [{"role": role, "members": list(members)}]})
    return _terraform_resource(f"{resource_type}.{name}", resource_type, values, unknown_values=unknown)


def _ancestor_manager(
    kind: str, name: str, scope: str, role: str, members: Sequence[str], *, condition: dict[str, str] | None = None
) -> TerraformResource:
    family = "google_folder_iam" if scope.startswith("folders/") else "google_organization_iam"
    field = "folder" if family == "google_folder_iam" else "org_id"
    values: dict[str, object] = {field: scope}
    if kind == "member":
        values |= {"role": role, "member": members[0]}
    elif kind == "binding":
        values |= {"role": role, "members": list(members)}
    else:
        binding: dict[str, object] = {"role": role, "members": list(members)}
        values["policy_data"] = json.dumps({"bindings": [binding]})
    if condition and kind != "policy":
        values["condition"] = [condition]
    return _terraform_resource(f"{family}_{kind}.{name}", f"{family}_{kind}", values)


def _inventory() -> list[TerraformResource]:
    return [
        # P1 sits in folders/200 -> folders/100 -> organizations/10; P2 in folders/300 -> organizations/10.
        _project("google_project.p1", _P1, "200"),
        _project("google_project.p2", _P2, "300"),
        _folder("google_folder.child", "folders/200", "folders/100"),
        _folder("google_folder.parent", "folders/100", "organizations/10"),
        _folder("google_folder.other", "folders/300", "organizations/10"),
        _bucket(0, _P1),
        _bucket(1, _P1),
        _bucket(2, _P2),
        # Project scope: independent grants, plus a binding that overlaps A's member for the same role.
        _project_manager("member", "p1_a", _P1, _VIEWER, [_A]),
        _project_manager("binding", "p1_c_viewer", _P1, _VIEWER, [_C]),
        _project_manager("binding", "p1_b_creator", _P1, _CREATOR, [_B]),
        _project_manager("member", "p2_a", _P2, _CREATOR, [_A]),
        _project_manager("policy", "p2_policy", _P2, _ADMIN, [_B]),
        # A project manager whose project cannot be determined.
        _project_manager("member", "unknown_project", "", _VIEWER, [_C], unknown={"project": True}),
        # Ancestor scope.
        _ancestor_manager("member", "child_a", "folders/200", _ADMIN, [_A]),
        _ancestor_manager("member", "parent_b", "folders/100", _CREATOR, [_B]),
        _ancestor_manager("member", "org_c", "organizations/10", _VIEWER, [_C]),
        _ancestor_manager("binding", "other_folder", "folders/300", _VIEWER, [_A, _B]),
        _ancestor_manager("policy", "parent_policy", "folders/100", _ADMIN, [_C]),
    ]


def _normalized(resources: list[TerraformResource]) -> tuple[GcsGrantConstraintContext, list[NormalizedResource]]:
    inventory = GcpNormalizer().normalize(resources)
    buckets = list(inventory.by_type(GcpResourceType.STORAGE_BUCKET))
    return GcsGrantConstraintContext.build(inventory.resources), buckets


def _answer(context: GcsGrantConstraintContext, principal: str, bucket: NormalizedResource) -> Any:
    grants, problems = context.bindings(principal, bucket)
    return json.dumps({"grants": grants, "problems": problems}, sort_keys=True, default=str)


class GcpGcsInheritedGrantReuseTests(unittest.TestCase):
    def test_scenario_exercises_grants_problems_and_distinct_answers_per_bucket(self) -> None:
        context, buckets = _normalized(_inventory())

        results = {
            (principal, bucket.address): context.bindings(principal, bucket)
            for principal in _PRINCIPALS
            for bucket in buckets
        }

        self.assertTrue(any(grants for grants, _ in results.values()))
        self.assertTrue(any(problems for _, problems in results.values()))
        self.assertTrue(
            any("overlapping authoritative project IAM managers" in p for _, ps in results.values() for p in ps)
        )
        self.assertTrue(any("ancestor" in p for _, ps in results.values() for p in ps))
        # Buckets in different projects see different grants for the same principal.
        self.assertNotEqual(results[(_A, "google_storage_bucket.b0")], results[(_A, "google_storage_bucket.b2")])
        # Buckets in the same project see the same project-scope sources.
        project_sources = {
            bucket: sorted(str(grant["source"]) for grant in results[(_A, bucket)][0] if "grant_project" in grant)
            for bucket in ("google_storage_bucket.b0", "google_storage_bucket.b1")
        }
        self.assertEqual(project_sources["google_storage_bucket.b0"], project_sources["google_storage_bucket.b1"])

    def test_a_reused_context_matches_a_fresh_context_for_every_query_in_any_order(self) -> None:
        resources = _inventory()
        reused, buckets = _normalized(resources)
        queries = [(principal, bucket) for principal in _PRINCIPALS for bucket in buckets]
        orders = {
            "forward": queries,
            "reversed": list(reversed(queries)),
            "by bucket": sorted(queries, key=lambda query: (query[1].address, query[0])),
            "repeated": [*queries, *reversed(queries), *queries],
        }

        for order_name, order in orders.items():
            for principal, bucket in order:
                fresh, fresh_buckets = _normalized(resources)
                fresh_bucket = next(item for item in fresh_buckets if item.address == bucket.address)
                with self.subTest(order=order_name, principal=principal, bucket=bucket.address):
                    self.assertEqual(_answer(reused, principal, bucket), _answer(fresh, principal, fresh_bucket))

    def test_answers_do_not_depend_on_resource_order(self) -> None:
        resources = _inventory()
        shuffled = [*reversed(resources[8:]), *resources[:8]]
        context, buckets = _normalized(resources)
        shuffled_context, shuffled_buckets = _normalized(shuffled)

        for principal in _PRINCIPALS:
            for bucket in buckets:
                other = next(item for item in shuffled_buckets if item.address == bucket.address)
                with self.subTest(principal=principal, bucket=bucket.address):
                    self.assertEqual(
                        sorted(context.bindings(principal, bucket)[1]),
                        sorted(shuffled_context.bindings(principal, other)[1]),
                    )
                    self.assertEqual(
                        sorted(str(grant["source"]) for grant in context.bindings(principal, bucket)[0]),
                        sorted(str(grant["source"]) for grant in shuffled_context.bindings(principal, other)[0]),
                    )

    def test_returned_grants_are_independent_of_later_queries(self) -> None:
        resources = _inventory()
        context, buckets = _normalized(resources)
        scopes_tampered: set[str] = set()

        for principal in _PRINCIPALS:
            for bucket in buckets:
                grants, _ = context.bindings(principal, bucket)
                for grant in grants:
                    scopes_tampered.add(str(grant["source"]).split(".")[0])
                    members = cast("list[object] | None", grant.get("members"))
                    if members is not None:
                        members.append("tampered")
                    grant["condition"] = {"title": "tampered"}
                    grant["role"] = "tampered"

        fresh, fresh_buckets = _normalized(resources)
        for principal in _PRINCIPALS:
            for bucket in buckets:
                fresh_bucket = next(item for item in fresh_buckets if item.address == bucket.address)
                with self.subTest(principal=principal, bucket=bucket.address):
                    self.assertEqual(_answer(context, principal, bucket), _answer(fresh, principal, fresh_bucket))
        # The scenario must hand out grants from project, folder and organization scopes.
        self.assertTrue(
            {"google_project_iam_binding", "google_folder_iam_member", "google_organization_iam_member"}
            <= scopes_tampered
        )


class GcpGcsInheritedSelectionReuseTests(unittest.TestCase):
    def test_inherited_sources_are_selected_once_per_bucket_however_many_principals_ask(self) -> None:
        context, buckets = _normalized(_inventory())
        module = "tfstride.providers.gcp.gcs_grant_evaluation"

        with (
            patch(f"{module}.project_grant_sources", wraps=project_grant_sources) as project_selection,
            patch(f"{module}.ancestor_grant_sources", wraps=ancestor_grant_sources) as ancestor_selection,
        ):
            for _ in range(3):
                for principal in (*_PRINCIPALS, "user:nobody@example.com"):
                    for bucket in buckets:
                        context.bindings(principal, bucket)

        self.assertEqual(project_selection.call_count, len(buckets))
        self.assertEqual(ancestor_selection.call_count, len(buckets))

    def test_a_different_bucket_object_at_the_same_address_is_reselected(self) -> None:
        context, buckets = _normalized(_inventory())
        bucket = next(item for item in buckets if item.address == "google_storage_bucket.b0")
        before_grants, before_problems = context.bindings(_B, bucket)

        moved = copy.deepcopy(bucket)
        gcp_facts(moved).set(GcpResourceMetadata.PROJECT, _P2)
        after_grants, after_problems = context.bindings(_B, moved)
        again_grants, again_problems = context.bindings(_B, bucket)

        def project_sources(grants: list[dict[str, object]]) -> set[object]:
            return {grant["source"] for grant in grants if grant.get("grant_project")}

        # In P1, B holds a clean project grant. Moved into P2, the authoritative policy overlaps it instead.
        self.assertEqual(project_sources(before_grants), {"google_project_iam_binding.p1_b_creator"})
        self.assertEqual(project_sources(after_grants), set())
        self.assertTrue(any("google_project_iam_policy.p2_policy" in problem for problem in after_problems))
        self.assertEqual(
            json.dumps([again_grants, again_problems], sort_keys=True, default=str),
            json.dumps([before_grants, before_problems], sort_keys=True, default=str),
        )


if __name__ == "__main__":
    unittest.main()
