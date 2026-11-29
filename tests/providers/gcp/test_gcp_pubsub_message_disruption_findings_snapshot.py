"""Snapshot the Pub/Sub message-disruption rule's findings on a scaled mixed-authority plan.

The rule revalidates every cached acknowledgement path against the current resources before it reports
a finding. This test records the exact findings (with a digest of each full finding) for the plan as
decorated and for several changes applied after decoration, so changing how revalidation obtains its
indexes must reproduce today's output exactly, including which workloads lose their finding when
grants, roles, or delivery settings change. Regenerate the snapshot only for a deliberate behavior
change:

    python -m tests.providers.gcp.test_gcp_pubsub_message_disruption_findings_snapshot --write
"""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from collections.abc import Callable
from typing import Any

from tests.helpers.gcp_pubsub_plan import build_pubsub_plan
from tests.helpers.paths import GOLDEN_DIR
from tfstride.analysis.rule_registry import RulePolicy
from tfstride.analysis.stride_rules import StrideRuleEngine
from tfstride.analysis.trust_boundaries import detect_trust_boundaries
from tfstride.models import Finding, ResourceInventory, TerraformResource
from tfstride.providers.gcp.metadata import GcpResourceMetadata
from tfstride.providers.gcp.normalizer import GcpNormalizer
from tfstride.providers.gcp.resource_facts import gcp_facts
from tfstride.providers.gcp.resource_types import GcpResourceType

SNAPSHOT_PATH = GOLDEN_DIR / "gcp_pubsub_message_disruption_findings_snapshot.json"
SNAPSHOT_SCALE = 24
_RULE_ID = "gcp-public-cloud-run-pubsub-message-disruption"
_OTHER_MEMBER = "serviceAccount:nobody@example.com"


def _public_plan(scale: int) -> list[TerraformResource]:
    resources = build_pubsub_plan(scale)
    for resource in resources:
        if resource.resource_type == GcpResourceType.CLOUD_RUN_V2_SERVICE:
            resource.values.update({"ingress": "INGRESS_TRAFFIC_ALL", "invoker_iam_disabled": True})
    return resources


def _of_type(inventory: ResourceInventory, *types: str) -> list[Any]:
    return [resource for resource in inventory.resources if resource.resource_type in types]


def _remove_grants(inventory: ResourceInventory) -> None:
    for resource in _of_type(
        inventory,
        GcpResourceType.PUBSUB_SUBSCRIPTION_IAM_MEMBER,
        GcpResourceType.PUBSUB_SUBSCRIPTION_IAM_BINDING,
        GcpResourceType.PROJECT_IAM_MEMBER,
        GcpResourceType.PROJECT_IAM_BINDING,
    ):
        facts = gcp_facts(resource)
        facts.set(GcpResourceMetadata.IAM_BINDINGS, [])
        facts.set(GcpResourceMetadata.IAM_ROLE, None)
        facts.set(GcpResourceMetadata.IAM_MEMBER, None)


def _regrant_to_another_member(inventory: ResourceInventory) -> None:
    for resource in _of_type(
        inventory, GcpResourceType.PUBSUB_SUBSCRIPTION_IAM_MEMBER, GcpResourceType.PROJECT_IAM_MEMBER
    ):
        facts = gcp_facts(resource)
        bindings = facts.bindings
        for binding in bindings:
            binding["members"] = [_OTHER_MEMBER]
        facts.set(GcpResourceMetadata.IAM_BINDINGS, bindings)
        facts.set(GcpResourceMetadata.IAM_MEMBER, _OTHER_MEMBER)


def _push_delivery(inventory: ResourceInventory, *, every: int = 1) -> None:
    for position, resource in enumerate(_of_type(inventory, GcpResourceType.PUBSUB_SUBSCRIPTION)):
        if position % every == 0:
            gcp_facts(resource).set(GcpResourceMetadata.PUBSUB_SUBSCRIPTION_DELIVERY_MODE, "push")


def _remove_role_permissions(inventory: ResourceInventory) -> None:
    for resource in _of_type(inventory, GcpResourceType.PROJECT_IAM_CUSTOM_ROLE):
        gcp_facts(resource).set(GcpResourceMetadata.CUSTOM_ROLE_PERMISSIONS, [])


def _move_role_to_another_project(inventory: ResourceInventory) -> None:
    for resource in _of_type(inventory, GcpResourceType.PROJECT_IAM_CUSTOM_ROLE):
        gcp_facts(resource).set(GcpResourceMetadata.PROJECT, "other-project")


_VARIANTS: dict[str, Callable[[ResourceInventory], None]] = {
    "as_decorated": lambda inventory: None,
    "grants_removed": _remove_grants,
    "grants_moved_to_another_member": _regrant_to_another_member,
    "delivery_changed_to_push": _push_delivery,
    "delivery_changed_to_push_on_alternate_subscriptions": lambda inventory: _push_delivery(inventory, every=2),
    "custom_role_permissions_removed": _remove_role_permissions,
    "custom_role_moved_to_another_project": _move_role_to_another_project,
}


def _digest(finding: Finding) -> str:
    payload = {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "affected_resources": finding.affected_resources,
        "trust_boundary_id": finding.trust_boundary_id,
        "rationale": finding.rationale,
        "evidence": [(item.key, list(item.values)) for item in finding.evidence],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _evaluate(inventory: ResourceInventory) -> list[Finding]:
    return StrideRuleEngine().evaluate(
        inventory,
        detect_trust_boundaries(inventory),
        rule_policy=RulePolicy(enabled_rule_ids=frozenset({_RULE_ID})),
    )


def build_snapshot(scale: int = SNAPSHOT_SCALE) -> dict[str, Any]:
    variants: dict[str, Any] = {}
    for name, change in _VARIANTS.items():
        inventory = GcpNormalizer().normalize(_public_plan(scale))
        change(inventory)
        variants[name] = [
            {"affected_resources": finding.affected_resources, "sha256": _digest(finding)}
            for finding in _evaluate(inventory)
        ]
    return {"scale": scale, "rule_id": _RULE_ID, "variants": variants}


def _render(snapshot: dict[str, Any]) -> str:
    return json.dumps(snapshot, indent=1, sort_keys=True) + "\n"


class GcpPubsubMessageDisruptionFindingsSnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.snapshot = build_snapshot()

    def test_findings_match_the_recorded_snapshot(self) -> None:
        expected = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
        self.assertEqual(self.snapshot, expected)

    def test_every_change_after_decoration_is_observed_by_revalidation(self) -> None:
        variants = self.snapshot["variants"]
        decorated = variants["as_decorated"]
        self.assertGreater(len(decorated), 3)
        for name in (
            "grants_removed",
            "grants_moved_to_another_member",
            "delivery_changed_to_push",
            "custom_role_permissions_removed",
        ):
            with self.subTest(change=name):
                self.assertLess(len(variants[name]), len(decorated))
        self.assertEqual(variants["grants_removed"], [])
        self.assertEqual(variants["delivery_changed_to_push"], [])

    def test_a_partial_change_removes_only_the_affected_workloads_findings(self) -> None:
        variants = self.snapshot["variants"]
        decorated = {item["affected_resources"][0] for item in variants["as_decorated"]}
        partial = {
            item["affected_resources"][0] for item in variants["delivery_changed_to_push_on_alternate_subscriptions"]
        }

        # A workload with several paths can keep a finding listing fewer subscriptions, so compare by workload.
        self.assertTrue(partial)
        self.assertLess(len(partial), len(decorated))
        self.assertLessEqual(partial, decorated)


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        SNAPSHOT_PATH.write_text(_render(build_snapshot()), encoding="utf-8")
        print(f"wrote {SNAPSHOT_PATH}")
    else:
        unittest.main()
