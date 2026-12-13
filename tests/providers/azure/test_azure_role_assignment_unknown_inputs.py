from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tests.helpers.paths import FIXTURES_DIR
from tests.helpers.unknown_plans import analyze_with_unknown
from tfstride.app import TfStride
from tfstride.models import AnalysisResult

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


if __name__ == "__main__":
    unittest.main()
