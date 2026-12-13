from __future__ import annotations

import glob
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tests.helpers.paths import FIXTURES_DIR
from tests.helpers.unknown_plans import analyze_with_unknown, findings_for, undecided
from tfstride.app import TfStride
from tfstride.models import AnalysisResult, Finding

IDENTITY_PRINCIPAL_REFERENCES = [
    "azurerm_user_assigned_identity.deploy.principal_id",
    "azurerm_user_assigned_identity.deploy",
]
WEB_APP_PRINCIPAL_REFERENCES = [
    "azurerm_linux_web_app.orders.identity[0].principal_id",
    "azurerm_linux_web_app.orders.identity[0]",
    "azurerm_linux_web_app.orders.identity",
    "azurerm_linux_web_app.orders",
]


def _known(fixture: str) -> AnalysisResult:
    return TfStride(provider="azure").analyze_plan(FIXTURES_DIR / "azure" / fixture)


def _finding_keys(result: AnalysisResult) -> set[tuple[str, str, tuple[str, ...]]]:
    return {
        (finding.rule_id, finding.severity.value, tuple(sorted(finding.affected_resources)))
        for finding in result.findings
    }


def _principal_expressions(assignments: list[str], references: list[str]) -> dict[str, dict[str, Any]]:
    return {address: {"principal_id": {"references": references}} for address in assignments}


def _analyze_payload(payload: dict[str, Any]) -> AnalysisResult:
    with tempfile.TemporaryDirectory() as tmp_dir:
        plan_path = Path(tmp_dir) / "plan.json"
        plan_path.write_text(json.dumps(payload), encoding="utf-8")
        return TfStride(provider="azure").analyze_plan(plan_path)


class AzureFirstApplyPrincipalTests(unittest.TestCase):
    def test_new_user_assigned_identity_keeps_its_role_assignments(self) -> None:
        # Both the identity's principal id and the assignments' principal ids are only
        # known after apply; the configuration reference still names the identity.
        assignments = ["azurerm_role_assignment.storage_owner", "azurerm_role_assignment.subscription_owner"]
        result = analyze_with_unknown(
            "sample_azure_identity_plan.json",
            {
                **{address: ["principal_id"] for address in assignments},
                "azurerm_user_assigned_identity.deploy": ["principal_id"],
            },
            expressions=_principal_expressions(assignments, IDENTITY_PRINCIPAL_REFERENCES),
            provider="azure",
        )

        self.assertEqual(_finding_keys(result), _finding_keys(_known("sample_azure_identity_plan.json")))
        self.assertIn("azure-managed-identity-broad-rbac", {finding.rule_id for finding in result.findings})
        self.assertIn(
            "azure-public-workload-sensitive-resource-access", {finding.rule_id for finding in result.findings}
        )

    def test_new_system_assigned_identity_keeps_its_role_assignments(self) -> None:
        fixture = "sample_azure_key_vault_audit_disruption_plan.json"
        payload = json.loads((FIXTURES_DIR / "azure" / fixture).read_text(encoding="utf-8"))
        resources = {item["address"]: item for item in payload["planned_values"]["root_module"]["resources"]}
        resources["azurerm_linux_web_app.orders"]["values"]["identity"][0].pop("principal_id")
        resources["azurerm_role_assignment.monitoring"]["values"].pop("principal_id")
        payload["resource_changes"] = [
            {
                "address": "azurerm_linux_web_app.orders",
                "change": {"actions": ["create"], "after_unknown": {"identity": [{"principal_id": True}]}},
            },
            {
                "address": "azurerm_role_assignment.monitoring",
                "change": {"actions": ["create"], "after_unknown": {"principal_id": True}},
            },
        ]
        payload["configuration"] = {
            "root_module": {
                "resources": [
                    {
                        "address": address,
                        "mode": "managed",
                        "type": item["type"],
                        "name": item["name"],
                        **(
                            {"expressions": {"principal_id": {"references": WEB_APP_PRINCIPAL_REFERENCES}}}
                            if address == "azurerm_role_assignment.monitoring"
                            else {}
                        ),
                    }
                    for address, item in resources.items()
                ]
            }
        }

        result = _analyze_payload(payload)

        broad = [finding for finding in result.findings if finding.rule_id == "azure-managed-identity-broad-rbac"]
        self.assertEqual(len(broad), 1)
        self.assertIn("azurerm_role_assignment.monitoring", broad[0].affected_resources)
        self.assertIn("azurerm_linux_web_app.orders", broad[0].affected_resources)


BROAD_RBAC = "azure-managed-identity-broad-rbac"
PUBLIC_SENSITIVE = "azure-public-workload-sensitive-resource-access"
KEY_VAULT_PRIVILEGED = "azure-key-vault-privileged-access"
ROLE_ASSIGNMENT_RULES = (BROAD_RBAC, PUBLIC_SENSITIVE, KEY_VAULT_PRIVILEGED)


def _unknown_inputs(finding: Finding) -> list[str] | None:
    return {item.key: item.values for item in finding.evidence}.get("unknown_inputs")


class AzureUnknownRoleAssignmentInputTests(unittest.TestCase):
    def test_checked_in_fixtures_record_no_undecided_role_assignment_rules(self) -> None:
        for fixture in sorted(glob.glob(str(FIXTURES_DIR / "azure" / "*.json"))):
            with self.subTest(fixture=fixture.rsplit("/", 1)[-1]):
                result = TfStride(provider="azure").analyze_plan(fixture)
                self.assertFalse(set(undecided(result)) & set(ROLE_ASSIGNMENT_RULES))
                for finding in result.findings:
                    if finding.rule_id in ROLE_ASSIGNMENT_RULES:
                        self.assertIsNone(_unknown_inputs(finding))

    def test_public_workload_path_through_unknown_grant_fails_closed(self) -> None:
        for attribute in ("role_definition_name", "scope"):
            with self.subTest(attribute=attribute):
                result = analyze_with_unknown(
                    "sample_azure_identity_plan.json",
                    {"azurerm_role_assignment.storage_owner": [attribute]},
                    provider="azure",
                )

                (finding,) = findings_for(result, PUBLIC_SENSITIVE)
                self.assertEqual(finding.severity.value, "high")
                self.assertEqual(_unknown_inputs(finding), [f"azurerm_role_assignment.storage_owner.{attribute}"])
                self.assertIn("only known after apply", finding.rationale)
                self.assertIn("azurerm_linux_virtual_machine.web", finding.affected_resources)

    def test_established_broad_grant_decides_the_finding(self) -> None:
        # The identity's subscription Owner grant is broad on its own, so the unknown role
        # of its other grant does not change or annotate the finding.
        result = analyze_with_unknown(
            "sample_azure_identity_plan.json",
            {"azurerm_role_assignment.storage_owner": ["role_definition_name"]},
            provider="azure",
        )

        (finding,) = findings_for(result, BROAD_RBAC)
        self.assertEqual(finding.severity.value, "high")
        self.assertIsNone(_unknown_inputs(finding))
        self.assertIn("azurerm_role_assignment.subscription_owner", finding.affected_resources)

    def test_unknown_scope_is_evaluated_as_the_subscription(self) -> None:
        # Reader is not broad on its own; at subscription scope it would be.
        payload = json.loads((FIXTURES_DIR / "azure" / "sample_azure_nightmare_plan.json").read_text(encoding="utf-8"))
        resources = {item["address"]: item for item in payload["planned_values"]["root_module"]["resources"]}
        assignment = resources["azurerm_role_assignment.storage_owner"]["values"]
        assignment["role_definition_name"] = "Reader"
        assignment.pop("scope")
        payload["resource_changes"] = [
            {
                "address": "azurerm_role_assignment.storage_owner",
                "change": {"actions": ["create"], "after_unknown": {"scope": True}},
            }
        ]
        result = _analyze_payload(payload)

        (finding,) = findings_for(result, BROAD_RBAC)
        self.assertEqual(finding.severity.value, "high")
        self.assertEqual(_unknown_inputs(finding), ["azurerm_role_assignment.storage_owner.scope"])

    def test_unresolved_principal_is_observed_not_attributed(self) -> None:
        # With no reference to an identity in the plan, there is no identity to report
        # against, so both identity rules name the assignment as undecided.
        result = analyze_with_unknown(
            "sample_azure_nightmare_plan.json",
            {"azurerm_role_assignment.storage_owner": ["principal_id"]},
            provider="azure",
        )

        self.assertEqual(findings_for(result, BROAD_RBAC), [])
        self.assertEqual(findings_for(result, PUBLIC_SENSITIVE), [])
        observations = undecided(result)
        for rule_id in (BROAD_RBAC, PUBLIC_SENSITIVE):
            self.assertEqual(observations[rule_id]["affected_resources"], ["azurerm_role_assignment.storage_owner"])
            self.assertEqual(
                observations[rule_id]["unknown_inputs"], ["azurerm_role_assignment.storage_owner.principal_id"]
            )

    def test_unknown_principal_with_a_non_broad_grant_is_not_observed(self) -> None:
        payload = json.loads((FIXTURES_DIR / "azure" / "sample_azure_nightmare_plan.json").read_text(encoding="utf-8"))
        resources = {item["address"]: item for item in payload["planned_values"]["root_module"]["resources"]}
        assignment = resources["azurerm_role_assignment.storage_owner"]["values"]
        assignment["role_definition_name"] = "Reader"
        assignment.pop("principal_id")
        payload["resource_changes"] = [
            {
                "address": "azurerm_role_assignment.storage_owner",
                "change": {"actions": ["create"], "after_unknown": {"principal_id": True}},
            }
        ]

        self.assertFalse(set(undecided(_analyze_payload(payload))) & {BROAD_RBAC, PUBLIC_SENSITIVE})

    def test_vault_scoped_grant_with_unknown_role_fails_closed(self) -> None:
        payload = json.loads((FIXTURES_DIR / "azure" / "sample_azure_key_vault_plan.json").read_text(encoding="utf-8"))
        root = payload["planned_values"]["root_module"]
        # Drop the access policy so the role assignment is the vault's only privileged grant.
        root["resources"] = [item for item in root["resources"] if item["type"] != "azurerm_key_vault_access_policy"]
        assignment = next(
            item for item in root["resources"] if item["address"] == "azurerm_role_assignment.key_vault_admin"
        )
        assignment["values"].pop("role_definition_name")
        payload["resource_changes"] = [
            {
                "address": "azurerm_role_assignment.key_vault_admin",
                "change": {"actions": ["create"], "after_unknown": {"role_definition_name": True}},
            }
        ]

        (finding,) = findings_for(_analyze_payload(payload), KEY_VAULT_PRIVILEGED)
        self.assertEqual(finding.severity.value, "high")
        self.assertEqual(_unknown_inputs(finding), ["azurerm_role_assignment.key_vault_admin.role_definition_name"])
        self.assertIn("azurerm_role_assignment.key_vault_admin", finding.affected_resources)

    def test_unknown_vault_scope_is_observed(self) -> None:
        result = analyze_with_unknown(
            "sample_azure_key_vault_plan.json",
            {"azurerm_role_assignment.key_vault_admin": ["scope"]},
            provider="azure",
        )

        observation = undecided(result)[KEY_VAULT_PRIVILEGED]
        self.assertEqual(observation["affected_resources"], ["azurerm_role_assignment.key_vault_admin"])
        self.assertEqual(observation["unknown_inputs"], ["azurerm_role_assignment.key_vault_admin.scope"])


if __name__ == "__main__":
    unittest.main()
