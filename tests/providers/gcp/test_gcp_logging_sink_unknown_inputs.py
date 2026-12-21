from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tests.helpers.paths import FIXTURES_DIR
from tests.helpers.unknown_plans import analyze_with_unknown, findings_for
from tfstride.app import TfStride
from tfstride.models import AnalysisResult, Finding

FIXTURE = "sample_gcp_cloud_run_logging_sink_plan.json"
RULE_ID = "gcp-public-cloud-run-logging-sink-disruption"
GRANT = "google_project_iam_member.run_logging_admin"
INVOKER = "google_cloud_run_v2_service_iam_member.public_invoker"


def _unknown_inputs(finding: Finding) -> list[str] | None:
    return {item.key: item.values for item in finding.evidence}.get("unknown_inputs")


def _analyze_payload(payload: dict[str, Any]) -> AnalysisResult:
    with tempfile.TemporaryDirectory() as tmp_dir:
        plan_path = Path(tmp_dir) / "plan.json"
        plan_path.write_text(json.dumps(payload), encoding="utf-8")
        return TfStride(provider="gcp").analyze_plan(plan_path)


class GcpLoggingSinkUnknownInputTests(unittest.TestCase):
    def test_checked_in_fixture_path_is_established(self) -> None:
        (finding,) = findings_for(TfStride(provider="gcp").analyze_plan(FIXTURES_DIR / "gcp" / FIXTURE), RULE_ID)
        self.assertIsNone(_unknown_inputs(finding))

    def test_unknown_project_grant_fails_closed(self) -> None:
        for attribute in ("member", "role"):
            with self.subTest(attribute=attribute):
                (finding,) = findings_for(analyze_with_unknown(FIXTURE, {GRANT: [attribute]}), RULE_ID)

                self.assertEqual(finding.severity.value, "high")
                self.assertEqual(_unknown_inputs(finding), [f"{GRANT}.{attribute}"])
                self.assertIn("only known after apply", finding.rationale)
                self.assertIn(GRANT, finding.affected_resources)
                self.assertIn("google_logging_project_sink.audit", finding.affected_resources)

    def test_unknown_invoker_binding_fails_closed_on_an_established_grant(self) -> None:
        for attribute in ("member", "role"):
            with self.subTest(attribute=attribute):
                (finding,) = findings_for(analyze_with_unknown(FIXTURE, {INVOKER: [attribute]}), RULE_ID)

                self.assertEqual(finding.severity.value, "high")
                self.assertEqual(_unknown_inputs(finding), [f"{INVOKER}.{attribute}"])
                self.assertIn("invoker binding", finding.rationale)

    def test_unknown_grant_member_naming_another_service_account_does_not_open_the_path(self) -> None:
        payload = json.loads((FIXTURES_DIR / "gcp" / FIXTURE).read_text(encoding="utf-8"))
        resources = payload["planned_values"]["root_module"]["resources"]
        resources.append(
            {
                "address": "google_service_account.other",
                "mode": "managed",
                "type": "google_service_account",
                "name": "other",
                "provider_name": "registry.terraform.io/hashicorp/google",
                "values": {
                    "account_id": "other",
                    "project": "tfstride-demo",
                    "email": "other@tfstride-demo.iam.gserviceaccount.com",
                },
            }
        )
        grant = next(item for item in resources if item["address"] == GRANT)
        grant["values"].pop("member")
        payload["resource_changes"] = [
            {"address": GRANT, "change": {"actions": ["create"], "after_unknown": {"member": True}}}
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
                            {
                                "expressions": {
                                    "member": {
                                        "references": [
                                            "google_service_account.other.email",
                                            "google_service_account.other",
                                        ]
                                    }
                                }
                            }
                            if item["address"] == GRANT
                            else {}
                        ),
                    }
                    for item in resources
                ]
            }
        }

        self.assertEqual(findings_for(_analyze_payload(payload), RULE_ID), [])


if __name__ == "__main__":
    unittest.main()
