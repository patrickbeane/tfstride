from __future__ import annotations

import unittest
from dataclasses import replace

from tests.helpers.paths import FIXTURES_DIR
from tfstride.analysis.coverage import build_analysis_coverage
from tfstride.analysis.rule_registry import RulePolicy
from tfstride.app import TfStride
from tfstride.models import (
    NormalizedResource,
    ResourceCategory,
    ResourceInventory,
    Severity,
    TerraformReferenceProvenance,
    TerraformReferenceResolution,
    TerraformReferenceResolutionState,
)
from tfstride.resource_metadata import InventoryMetadata


class _RaisesOnDeepcopy:
    def __deepcopy__(self, _memo: object) -> object:
        raise AssertionError("coverage should not snapshot unrelated metadata")


class AnalysisCoverageTests(unittest.TestCase):
    def test_build_analysis_coverage_summarizes_resources_rules_and_unresolved_references(self) -> None:
        resource = NormalizedResource(
            address="aws_instance.app",
            provider="aws",
            resource_type="aws_instance",
            name="app",
            category=ResourceCategory.COMPUTE,
            metadata={
                "unresolved_instance_profiles": ["missing-profile"],
                "unresolved_role_references": ["missing-role"],
            },
        )
        metadata = {}
        InventoryMetadata.TOTAL_INPUT_RESOURCES.set(metadata, 2)
        InventoryMetadata.PROVIDER_RESOURCE_COUNT.set(metadata, 2)
        InventoryMetadata.UNSUPPORTED_RESOURCE_TYPES.set(
            metadata,
            {"aws_cloudwatch_log_group": 1},
        )
        inventory = ResourceInventory(
            provider="aws",
            resources=[resource],
            unsupported_resources=["aws_cloudwatch_log_group.app"],
            plan_time_unknown_resources=1,
            metadata=metadata,
        )
        coverage = build_analysis_coverage(
            inventory,
            rule_policy=RulePolicy(
                enabled_rule_ids=frozenset({"aws-s3-public-access"}),
                severity_overrides={"aws-s3-public-access": Severity.LOW},
            ),
        )

        self.assertEqual(coverage.resources.total_resources, 2)
        self.assertEqual(coverage.resources.provider_resources, 2)
        self.assertEqual(coverage.resources.normalized_resources, 1)
        self.assertEqual(coverage.resources.unsupported_resources, 1)
        self.assertEqual(coverage.resources.plan_time_unknown_resources, 1)
        self.assertEqual(coverage.resources.unsupported_resource_types, {"aws_cloudwatch_log_group": 1})
        self.assertEqual(coverage.rules.enabled_rules, ["aws-s3-public-access"])
        self.assertIn("aws-public-compute-broad-ingress", coverage.rules.disabled_rules)
        self.assertEqual(coverage.rules.severity_overrides, {"aws-s3-public-access": Severity.LOW})
        self.assertEqual(coverage.references.unresolved_reference_count, 2)
        self.assertEqual(len(coverage.references.unresolved_references), 1)
        self.assertEqual(coverage.references.unresolved_references[0].resource, "aws_instance.app")
        self.assertEqual(
            coverage.references.unresolved_references[0].references,
            {
                "unresolved_instance_profiles": ["missing-profile"],
                "unresolved_role_references": ["missing-role"],
            },
        )

    def test_reference_resolution_states_remain_distinct_from_unresolved_metadata(self) -> None:
        resource = NormalizedResource(
            address="aws_ecs_service.app",
            provider="aws",
            resource_type="aws_ecs_service",
            name="app",
            category=ResourceCategory.COMPUTE,
            reference_resolutions=(
                TerraformReferenceResolution(
                    path=("target_group",),
                    state=TerraformReferenceResolutionState.SYMBOLIC,
                    provenance=TerraformReferenceProvenance.CONFIGURATION_REFERENCE,
                ),
                TerraformReferenceResolution(
                    path=("security_groups",),
                    state=TerraformReferenceResolutionState.AMBIGUOUS,
                    provenance=TerraformReferenceProvenance.CONFIGURATION_REFERENCE,
                ),
                TerraformReferenceResolution(
                    path=("task_role",),
                    state=TerraformReferenceResolutionState.UNRESOLVED,
                    provenance=TerraformReferenceProvenance.CONFIGURATION_REFERENCE,
                ),
                TerraformReferenceResolution(
                    path=("network",),
                    state=TerraformReferenceResolutionState.UNSUPPORTED,
                    provenance=TerraformReferenceProvenance.CONFIGURATION_REFERENCE,
                ),
                TerraformReferenceResolution(
                    path=("listener",),
                    state=TerraformReferenceResolutionState.SYMBOLIC,
                    provenance=TerraformReferenceProvenance.CONFIGURATION_REFERENCE,
                ),
            ),
        )
        # A consumer consulted the target group reference; nothing consulted the listener.
        resource.mark_reference_consumed(("target_group",))

        coverage = build_analysis_coverage(ResourceInventory(provider="aws", resources=[resource]))

        self.assertEqual(coverage.resources.plan_time_unknown_resources, 0)
        self.assertEqual(coverage.references.symbolically_resolved_relationships, 1)
        self.assertEqual(coverage.references.ambiguous_symbolic_relationships, 1)
        self.assertEqual(coverage.references.unresolved_symbolic_relationships, 1)
        self.assertEqual(coverage.references.unsupported_symbolic_relationships, 1)
        self.assertEqual(coverage.references.unconsumed_symbolic_relationships, 1)
        self.assertEqual(coverage.references.unresolved_reference_count, 0)
        self.assertEqual(coverage.references.unresolved_references, [])

    def test_reference_coverage_does_not_snapshot_unrelated_metadata(self) -> None:
        resource = NormalizedResource(
            address="aws_instance.app",
            provider="aws",
            resource_type="aws_instance",
            name="app",
            category=ResourceCategory.COMPUTE,
            metadata={"unresolved_role_references": ["missing-role"]},
        )
        resource._metadata["expensive_metadata"] = _RaisesOnDeepcopy()
        inventory = ResourceInventory(provider="aws", resources=[resource])

        coverage = build_analysis_coverage(inventory)

        self.assertEqual(coverage.references.unresolved_reference_count, 1)
        self.assertEqual(
            coverage.references.unresolved_references[0].references,
            {"unresolved_role_references": ["missing-role"]},
        )


class ReferenceConsumptionTests(unittest.TestCase):
    def test_consumption_is_shared_with_detached_copies(self) -> None:
        resource = NormalizedResource(
            address="aws_iam_role.app",
            provider="aws",
            resource_type="aws_iam_role",
            name="app",
            category=ResourceCategory.IAM,
        )
        copy = replace(resource)

        copy.mark_reference_consumed(("inline_policy", 0, "policy"))

        self.assertTrue(resource.reference_consumed(("inline_policy", 0, "policy")))
        self.assertFalse(resource.reference_consumed(("assume_role_policy",)))

    def test_first_apply_fixture_symbolic_relationships_are_consumed(self) -> None:
        # Regression guard: every symbolic relationship the first-apply fixtures model
        # must be used by some consumer, except the known unused one below.
        known_unused = {("azurerm_role_definition.storage_reader", ("assignable_scopes",))}
        for provider in ("aws", "azure", "gcp"):
            fixture = FIXTURES_DIR / provider / f"sample_{provider}_first_apply_symbolic_plan.json"
            with self.subTest(provider=provider):
                result = TfStride().analyze_plan(fixture)
                unused = {
                    (resource.address, resolution.path)
                    for resource in result.inventory.resources
                    for resolution in resource.reference_resolutions
                    if resolution.state is TerraformReferenceResolutionState.SYMBOLIC
                    and not resource.reference_consumed(resolution.path)
                }
                self.assertEqual(unused - known_unused, set())
                self.assertEqual(
                    result.analysis_coverage.references.unconsumed_symbolic_relationships,
                    len(unused),
                )


if __name__ == "__main__":
    unittest.main()
