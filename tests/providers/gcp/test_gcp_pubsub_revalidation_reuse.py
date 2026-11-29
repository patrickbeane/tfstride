"""The message-disruption rule shares per-evaluation indexes across every path it revalidates.

Revalidating a cached path needs the resource index, the custom-role index, project organizations, and
the manager ambiguities of the path's subscription. None of them depends on the workload or path, so a
project-wide grant that fans out to many subscriptions must not rebuild them once per path.
"""

from __future__ import annotations

import copy
import unittest
from unittest.mock import patch

from tests.providers.gcp.test_gcp_pubsub_message_disruption_findings_snapshot import _evaluate, _public_plan
from tfstride.models import NormalizedResource, ResourceInventory
from tfstride.providers.gcp import cloud_run_pubsub_rules as rules
from tfstride.providers.gcp.metadata import GcpResourceMetadata
from tfstride.providers.gcp.normalizer import GcpNormalizer
from tfstride.providers.gcp.resource_facts import gcp_facts
from tfstride.providers.gcp.resource_index import GcpResourceIndexBuilder
from tfstride.providers.gcp.resource_types import GcpResourceType


def _inventory(scale: int) -> ResourceInventory:
    return GcpNormalizer().normalize(_public_plan(scale))


def _revalidated_paths(inventory: ResourceInventory) -> int:
    return sum(
        len(gcp_facts(resource).cloud_run_pubsub_message_removal_paths)
        for resource in inventory.resources
        if resource.resource_type == GcpResourceType.CLOUD_RUN_V2_SERVICE
    )


class GcpPubsubRevalidationReuseTests(unittest.TestCase):
    def test_indexes_are_built_once_however_many_paths_are_revalidated(self) -> None:
        paths_by_scale: list[int] = []
        for scale in (12, 24, 48):
            inventory = _inventory(scale)
            with (
                self.subTest(scale=scale),
                patch.object(
                    GcpResourceIndexBuilder, "build", autospec=True, side_effect=GcpResourceIndexBuilder.build
                ) as resource_indexes,
                patch.object(rules, "build_gcp_custom_role_index", wraps=rules.build_gcp_custom_role_index) as roles,
            ):
                findings = _evaluate(inventory)

                self.assertTrue(findings)
                self.assertEqual(resource_indexes.call_count, 1)
                self.assertEqual(roles.call_count, 1)
            paths_by_scale.append(_revalidated_paths(inventory))

        # Project-wide grants fan out, so revalidated paths grow faster than the plan does.
        self.assertGreater(paths_by_scale[0], 12)
        self.assertGreater(paths_by_scale[2] / paths_by_scale[0], 4)

    def test_manager_ambiguity_is_computed_once_per_subscription(self) -> None:
        inventory = _inventory(24)
        subscriptions = sum(
            1 for resource in inventory.resources if resource.resource_type == GcpResourceType.PUBSUB_SUBSCRIPTION
        )

        with patch.object(rules, "_iam_manager_ambiguities", wraps=rules._iam_manager_ambiguities) as ambiguities:
            _evaluate(inventory)

        self.assertGreater(_revalidated_paths(inventory), subscriptions)
        self.assertGreater(ambiguities.call_count, 0)
        self.assertLessEqual(ambiguities.call_count, subscriptions)

    def test_each_evaluation_builds_its_own_indexes_and_observes_changes(self) -> None:
        inventory = _inventory(12)
        with patch.object(
            GcpResourceIndexBuilder, "build", autospec=True, side_effect=GcpResourceIndexBuilder.build
        ) as resource_indexes:
            first = _evaluate(inventory)
            _evaluate(inventory)

        self.assertEqual(resource_indexes.call_count, 2)
        for resource in inventory.resources:
            if resource.resource_type == GcpResourceType.PUBSUB_SUBSCRIPTION:
                gcp_facts(resource).set(GcpResourceMetadata.PUBSUB_SUBSCRIPTION_DELIVERY_MODE, "push")
        self.assertLess(len(_evaluate(inventory)), len(first))


class GcpPubsubRevalidationContextTests(unittest.TestCase):
    def test_nothing_is_built_until_it_is_needed(self) -> None:
        inventory = _inventory(12)
        with (
            patch.object(
                GcpResourceIndexBuilder, "build", autospec=True, side_effect=GcpResourceIndexBuilder.build
            ) as resource_indexes,
            patch.object(rules, "build_gcp_custom_role_index", wraps=rules.build_gcp_custom_role_index) as roles,
        ):
            revalidation = rules._MessageRemovalRevalidation(list(inventory.resources))
            self.assertEqual((resource_indexes.call_count, roles.call_count), (0, 0))

            self.assertIs(revalidation.custom_roles, revalidation.custom_roles)
            self.assertEqual((resource_indexes.call_count, roles.call_count), (0, 1))

            self.assertIs(revalidation.decoration_context, revalidation.decoration_context)
            self.assertEqual((resource_indexes.call_count, roles.call_count), (1, 1))

    def test_memoized_ambiguities_equal_uncached_results_for_every_subscription(self) -> None:
        inventory = _inventory(24)
        revalidation = rules._MessageRemovalRevalidation(list(inventory.resources))
        subscriptions = [
            resource
            for resource in inventory.resources
            if resource.resource_type == GcpResourceType.PUBSUB_SUBSCRIPTION
        ]
        answers: set[tuple[object, object]] = set()

        for _ in range(2):
            for subscription in subscriptions:
                ambiguous_scopes, ambiguous_roles, _ = rules._iam_manager_ambiguities(
                    subscription,
                    "tfstride-demo",
                    revalidation.iam_resources,
                    revalidation.decoration_context,
                    revalidation.custom_roles,
                )
                memoized = revalidation.ambiguities(subscription, "tfstride-demo")
                with self.subTest(subscription=subscription.address):
                    self.assertEqual(memoized, (frozenset(ambiguous_scopes), frozenset(ambiguous_roles)))
                answers.add(memoized)

        # The plan mixes overlapping and independent managers, so a shared answer would be wrong.
        self.assertGreater(len(answers), 1)
        self.assertTrue(any(scopes or roles for scopes, roles in answers))

    def test_a_different_subscription_object_at_the_same_address_is_recomputed(self) -> None:
        inventory = _inventory(12)
        revalidation = rules._MessageRemovalRevalidation(list(inventory.resources))
        subscriptions = [
            resource
            for resource in inventory.resources
            if resource.resource_type == GcpResourceType.PUBSUB_SUBSCRIPTION
        ]
        subscription = subscriptions[0]

        with patch.object(rules, "_iam_manager_ambiguities", wraps=rules._iam_manager_ambiguities) as ambiguities:
            first = revalidation.ambiguities(subscription, "tfstride-demo")
            self.assertEqual(revalidation.ambiguities(subscription, "tfstride-demo"), first)
            self.assertEqual(ambiguities.call_count, 1)

            copied: NormalizedResource = copy.deepcopy(subscription)
            revalidation.ambiguities(copied, "tfstride-demo")
            self.assertEqual(ambiguities.call_count, 2)

            revalidation.ambiguities(copied, "another-project")
            self.assertEqual(ambiguities.call_count, 3)


if __name__ == "__main__":
    unittest.main()
