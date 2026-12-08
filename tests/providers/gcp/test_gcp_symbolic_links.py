from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tests.helpers.paths import FIXTURES_DIR
from tests.helpers.symbolic_plans import with_unknown_reference
from tfstride.app import TfStride
from tfstride.models import AnalysisResult

# (fixture, address, attribute, referenced target `<address>.<attribute>`)
LINKS: tuple[tuple[str, str, str, str], ...] = (
    (
        "sample_gcp_plan.json",
        "google_pubsub_topic_iam_member.public_publisher",
        "topic",
        "google_pubsub_topic.events.name",
    ),
    (
        "sample_gcp_plan.json",
        "google_storage_bucket_iam_member.public_logs_reader",
        "bucket",
        "google_storage_bucket.logs.name",
    ),
    (
        "sample_gcp_plan.json",
        "google_kms_crypto_key_iam_member.partner_decrypter",
        "crypto_key_id",
        "google_kms_crypto_key.customer.id",
    ),
    (
        "sample_gcp_plan.json",
        "google_secret_manager_secret_iam_member.public_accessor",
        "secret_id",
        "google_secret_manager_secret.api_key.secret_id",
    ),
    (
        "sample_gcp_serverless_plan.json",
        "google_cloudfunctions_function_iam_member.public_invoker",
        "cloud_function",
        "google_cloudfunctions_function.worker.name",
    ),
    (
        "sample_gcp_plan.json",
        "google_service_account_key.web",
        "service_account_id",
        "google_service_account.web.name",
    ),
)


def _load(fixture: str) -> dict[str, Any]:
    return json.loads((FIXTURES_DIR / "gcp" / fixture).read_text(encoding="utf-8"))


def _analyze(payload: dict[str, Any]) -> AnalysisResult:
    with tempfile.TemporaryDirectory() as tmp_dir:
        plan_path = Path(tmp_dir) / "plan.json"
        plan_path.write_text(json.dumps(payload), encoding="utf-8")
        return TfStride(provider="gcp").analyze_plan(plan_path)


def _finding_keys(result: AnalysisResult) -> set[tuple[str, str, tuple[str, ...]]]:
    return {
        (finding.rule_id, finding.severity.value, tuple(sorted(finding.affected_resources)))
        for finding in result.findings
    }


class GcpSymbolicLinkTests(unittest.TestCase):
    def test_symbolic_iam_targets_reproduce_the_known_analysis(self) -> None:
        for fixture, address, attribute, target in LINKS:
            with self.subTest(address=address, attribute=attribute):
                payload = _load(fixture)
                known = _analyze(payload)
                result = _analyze(
                    with_unknown_reference(payload, address, (attribute,), [target, target.rsplit(".", 1)[0]])
                )

                self.assertEqual(_finding_keys(result), _finding_keys(known))
                references = result.analysis_coverage.references
                self.assertEqual(references.symbolically_resolved_relationships, 1)
                self.assertEqual(references.unconsumed_symbolic_relationships, 0)


if __name__ == "__main__":
    unittest.main()
