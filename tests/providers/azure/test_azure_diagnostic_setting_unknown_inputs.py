from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tests.helpers.paths import FIXTURES_DIR
from tests.helpers.unknown_plans import analyze_with_unknown, findings_for
from tfstride.app import TfStride
from tfstride.models import AnalysisResult, Finding

FIXTURE = "sample_azure_key_vault_audit_disruption_plan.json"
RULE_ID = "azure-public-app-service-diagnostic-setting-disruption"


def _unknown_inputs(finding: Finding) -> list[str] | None:
    return {item.key: item.values for item in finding.evidence}.get("unknown_inputs")


def _analyze_payload(payload: dict[str, Any]) -> AnalysisResult:
    with tempfile.TemporaryDirectory() as tmp_dir:
        plan_path = Path(tmp_dir) / "plan.json"
        plan_path.write_text(json.dumps(payload), encoding="utf-8")
        return TfStride(provider="azure").analyze_plan(plan_path)


class AzureDiagnosticSettingUnknownInputTests(unittest.TestCase):
    def test_checked_in_fixture_path_is_established(self) -> None:
        (finding,) = findings_for(TfStride(provider="azure").analyze_plan(FIXTURES_DIR / "azure" / FIXTURE), RULE_ID)
        self.assertIsNone(_unknown_inputs(finding))

    def test_unknown_assignment_scope_fails_closed(self) -> None:
        result = analyze_with_unknown(FIXTURE, {"azurerm_role_assignment.monitoring": ["scope"]}, provider="azure")

        (finding,) = findings_for(result, RULE_ID)
        self.assertEqual(finding.severity.value, "high")
        self.assertEqual(_unknown_inputs(finding), ["azurerm_role_assignment.monitoring.scope"])
        self.assertIn("only known after apply", finding.rationale)
        for address in (
            "azurerm_linux_web_app.orders",
            "azurerm_monitor_diagnostic_setting.key_vault_audit",
            "azurerm_role_assignment.monitoring",
        ):
            self.assertIn(address, finding.affected_resources)

    def test_computed_role_id_next_to_a_known_name_stays_established(self) -> None:
        result = analyze_with_unknown(
            FIXTURE, {"azurerm_role_assignment.monitoring": ["role_definition_id"]}, provider="azure"
        )

        (finding,) = findings_for(result, RULE_ID)
        self.assertIsNone(_unknown_inputs(finding))

    def test_undecided_assignment_does_not_withdraw_an_established_grant(self) -> None:
        payload = json.loads((FIXTURES_DIR / "azure" / FIXTURE).read_text(encoding="utf-8"))
        resources = payload["planned_values"]["root_module"]["resources"]
        known = next(item for item in resources if item["address"] == "azurerm_role_assignment.monitoring")
        extra = copy.deepcopy(known)
        extra["address"] = "azurerm_role_assignment.extra"
        extra["name"] = "extra"
        extra["values"].pop("scope")
        resources.append(extra)
        payload["resource_changes"] = [
            {
                "address": "azurerm_role_assignment.extra",
                "change": {"actions": ["create"], "after_unknown": {"scope": True}},
            }
        ]

        (finding,) = findings_for(_analyze_payload(payload), RULE_ID)
        self.assertIsNone(_unknown_inputs(finding))
        self.assertIn("azurerm_role_assignment.monitoring", finding.affected_resources)

    def test_new_system_assigned_identity_keeps_the_established_path(self) -> None:
        # First apply: the web app's principal id and the assignment's principal id are
        # both only known after apply; the configuration reference names the web app.
        payload = json.loads((FIXTURES_DIR / "azure" / FIXTURE).read_text(encoding="utf-8"))
        resources = payload["planned_values"]["root_module"]["resources"]
        by_address = {item["address"]: item for item in resources}
        by_address["azurerm_linux_web_app.orders"]["values"]["identity"][0].pop("principal_id")
        by_address["azurerm_role_assignment.monitoring"]["values"].pop("principal_id")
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
        references = [
            "azurerm_linux_web_app.orders.identity[0].principal_id",
            "azurerm_linux_web_app.orders.identity[0]",
            "azurerm_linux_web_app.orders.identity",
            "azurerm_linux_web_app.orders",
        ]
        payload["configuration"] = {
            "root_module": {
                "resources": [
                    {
                        "address": item["address"],
                        "mode": "managed",
                        "type": item["type"],
                        "name": item["name"],
                        **(
                            {"expressions": {"principal_id": {"references": references}}}
                            if item["address"] == "azurerm_role_assignment.monitoring"
                            else {}
                        ),
                    }
                    for item in resources
                ]
            }
        }

        (finding,) = findings_for(_analyze_payload(payload), RULE_ID)
        self.assertIsNone(_unknown_inputs(finding))
        self.assertIn("azurerm_role_assignment.monitoring", finding.affected_resources)


if __name__ == "__main__":
    unittest.main()
