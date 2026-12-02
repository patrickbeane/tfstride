from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from tests.helpers.paths import FIXTURES_DIR
from tfstride.cli import (
    COVERAGE_GATE_EXIT_CODE,
    INPUT_ERROR_EXIT_CODE,
    POLICY_VIOLATION_EXIT_CODE,
    RULE_CATALOG_KIND,
    RULE_CATALOG_VERSION,
    main,
)
from tfstride.config import CONFIG_FILENAME
from tfstride.filtering import (
    FindingFilterLoadError,
    load_baseline_fingerprints,
    load_suppressions,
)

FIXTURE_PATH = FIXTURES_DIR / "aws" / "sample_aws_plan.json"
BASELINE_FIXTURE_PATH = FIXTURES_DIR / "aws" / "sample_aws_baseline_plan.json"
SAFE_FIXTURE_PATH = FIXTURES_DIR / "aws" / "sample_aws_safe_plan.json"
GCP_FIXTURE_PATH = FIXTURES_DIR / "gcp" / "sample_gcp_plan.json"
AZURE_SAFE_FIXTURE_PATH = FIXTURES_DIR / "azure" / "sample_azure_safe_plan.json"
CROSS_ACCOUNT_TRUST_UNCONSTRAINED_FIXTURE_PATH = (
    FIXTURES_DIR / "aws" / "sample_aws_cross_account_trust_unconstrained_plan.json"
)


class CliTests(unittest.TestCase):
    def test_cli_lists_rules_without_plan(self) -> None:
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
            exit_code = main(["--list-rules"])

        output = stdout_buffer.getvalue()

        self.assertEqual(exit_code, 0)
        self.assertEqual("", stderr_buffer.getvalue())
        self.assertIn("tfSTRIDE Rules", output)
        self.assertIn("- aws-public-compute-broad-ingress", output)
        self.assertIn("  STRIDE: Spoofing", output)
        self.assertIn("  Enabled by default: yes", output)
        self.assertIn("  Severity factors: internet_exposure, lateral_movement, blast_radius", output)
        self.assertIn("  Mitigation: Restrict ingress to expected client ports", output)
        self.assertIn("- aws-role-trust-missing-narrowing", output)
        self.assertIn("- gcp-sensitive-resource-iam-external-access", output)
        self.assertIn("- gcp-pubsub-public-access", output)
        self.assertIn("- gcp-bigquery-public-access", output)
        self.assertIn("- gcp-cloud-sql-public-authorized-network", output)
        self.assertIn("- gcp-cloud-sql-backup-disabled", output)
        self.assertIn("- gcp-cloud-sql-public-ip-without-private-network", output)
        self.assertIn("- gcp-cloud-sql-ssl-not-required", output)
        self.assertIn("- gcp-cloud-sql-point-in-time-recovery-disabled", output)
        self.assertIn("- gcp-cloud-sql-deletion-protection-disabled", output)
        self.assertIn("- gcp-gcs-public-access", output)
        self.assertIn("- gcp-gcs-uniform-bucket-level-access-disabled", output)
        self.assertIn("- gcp-gcs-public-access-prevention-not-enforced", output)
        self.assertIn("- gcp-gcs-versioning-disabled", output)
        self.assertIn("- gcp-gcs-customer-managed-encryption-missing", output)
        self.assertIn("- gcp-public-compute-broad-ingress", output)
        self.assertIn("- gcp-compute-os-login-disabled", output)
        self.assertIn("- gcp-gke-public-control-plane", output)
        self.assertIn("- gcp-gke-broad-authorized-networks", output)
        self.assertIn("- gcp-gke-workload-identity-disabled", output)
        self.assertIn("- gcp-gke-legacy-metadata-endpoints-enabled", output)
        self.assertIn("- gcp-gke-broad-node-service-account", output)
        self.assertIn("- gcp-cloud-run-public-invoker", output)
        self.assertIn("- gcp-cloud-functions-public-invoker", output)
        self.assertIn("- gcp-public-workload-sensitive-data-access", output)
        self.assertIn("- gcp-service-account-iam-broad-principal", output)
        self.assertIn("- gcp-service-account-iam-privileged-role", output)
        self.assertIn("- gcp-service-account-key-hygiene", output)
        self.assertIn("- gcp-service-account-key-effective-access", output)
        self.assertIn("- gcp-org-folder-iam-broad-principal", output)
        self.assertIn("- gcp-org-folder-iam-privileged-role", output)
        self.assertIn("- gcp-project-iam-broad-principal", output)
        self.assertIn("- gcp-project-iam-privileged-role", output)
        self.assertIn("- gcp-inherited-iam-sensitive-resource-access", output)
        self.assertIn("- gcp-inherited-iam-blast-radius", output)
        self.assertTrue(output.endswith("\n"))

    def test_cli_lists_rules_as_json_without_plan(self) -> None:
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
            exit_code = main(["--list-rules", "--json"])

        payload = json.loads(stdout_buffer.getvalue())
        first_rule = payload["rules"][0]

        self.assertEqual(exit_code, 0)
        self.assertEqual("", stderr_buffer.getvalue())
        self.assertEqual(payload["kind"], RULE_CATALOG_KIND)
        self.assertEqual(payload["version"], RULE_CATALOG_VERSION)
        self.assertGreater(len(payload["rules"]), 0)
        self.assertEqual(first_rule["rule_id"], "aws-public-compute-broad-ingress")
        self.assertEqual(first_rule["title"], "Internet-exposed compute service permits overly broad ingress")
        self.assertEqual(first_rule["category"], "Spoofing")
        self.assertIs(first_rule["enabled_by_default"], True)
        self.assertEqual(first_rule["tags"], ["aws", "network", "compute", "internet"])
        self.assertEqual(first_rule["severity_factors"], ["internet_exposure", "lateral_movement", "blast_radius"])
        self.assertIn("Restrict ingress to expected client ports", first_rule["recommended_mitigation"])

    def test_cli_rejects_json_without_list_rules(self) -> None:
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
            with self.assertRaises(SystemExit) as raised:
                main([str(SAFE_FIXTURE_PATH), "--json"])

        self.assertEqual(raised.exception.code, 2)
        self.assertEqual("", stdout_buffer.getvalue())
        self.assertIn("argument --json: only valid with --list-rules", stderr_buffer.getvalue())

    def test_cli_writes_markdown_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            output_path = Path(tmp_dir) / "report.md"
            exit_code = main([str(FIXTURE_PATH), "--output", str(output_path), "--title", "Sample Threat Model"])

            self.assertEqual(exit_code, 0)
            report = output_path.read_text(encoding="utf-8")

        self.assertIn("# Sample Threat Model", report)
        self.assertIn("Database is reachable from overly permissive sources", report)

    def test_cli_fail_on_threshold_returns_policy_exit_code(self) -> None:
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
            exit_code = main([str(FIXTURE_PATH), "--fail-on", "high"])

        self.assertEqual(exit_code, POLICY_VIOLATION_EXIT_CODE)
        self.assertIn("## Findings", stdout_buffer.getvalue())
        self.assertIn("Policy gate failed", stderr_buffer.getvalue())
        self.assertIn("4 high", stderr_buffer.getvalue())

    def test_cli_fail_on_high_does_not_fail_safe_fixture(self) -> None:
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
            exit_code = main([str(SAFE_FIXTURE_PATH), "--fail-on", "high"])

        self.assertEqual(exit_code, 0)
        self.assertIn("## Findings", stdout_buffer.getvalue())
        self.assertEqual("", stderr_buffer.getvalue())

    def test_cli_fail_on_threshold_still_writes_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            output_path = Path(tmp_dir) / "report.md"
            stderr_buffer = io.StringIO()

            with redirect_stderr(stderr_buffer):
                exit_code = main([str(FIXTURE_PATH), "--output", str(output_path), "--fail-on", "medium"])

            self.assertEqual(exit_code, POLICY_VIOLATION_EXIT_CODE)
            self.assertTrue(output_path.exists())
            self.assertIn("Policy gate failed", stderr_buffer.getvalue())
            self.assertIn("10 medium", stderr_buffer.getvalue())

    def test_cli_can_write_sarif_alongside_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            output_path = Path(tmp_dir) / "report.md"
            sarif_output_path = Path(tmp_dir) / "report.sarif"

            exit_code = main(
                [
                    str(FIXTURE_PATH),
                    "--output",
                    str(output_path),
                    "--sarif-output",
                    str(sarif_output_path),
                ]
            )

            self.assertEqual(exit_code, 0)
            self.assertTrue(output_path.exists())
            self.assertTrue(sarif_output_path.exists())

            sarif_payload = json.loads(sarif_output_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif_payload["version"], "2.1.0")
            self.assertEqual(sarif_payload["runs"][0]["tool"]["driver"]["name"], "tfstride")

    def test_cli_can_write_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            json_output_path = Path(tmp_dir) / "report.json"

            exit_code = main(
                [
                    str(FIXTURE_PATH),
                    "--quiet",
                    "--json-output",
                    str(json_output_path),
                ]
            )

            self.assertEqual(exit_code, 0)
            self.assertTrue(json_output_path.exists())

            payload = json.loads(json_output_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["tool"]["name"], "tfstride")
            self.assertEqual(payload["summary"]["active_findings"], 15)
            self.assertEqual(payload["summary"]["total_findings"], 15)
            self.assertEqual(len(payload["findings"]), 15)
            self.assertEqual(payload["findings"][0]["fingerprint"].split(":")[0], "sha256")

    def test_cli_provider_option_can_select_gcp_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            json_output_path = Path(tmp_dir) / "report.json"

            exit_code = main(
                [
                    str(GCP_FIXTURE_PATH),
                    "--provider",
                    "gcp",
                    "--quiet",
                    "--json-output",
                    str(json_output_path),
                ]
            )

            report = json.loads(json_output_path.read_text(encoding="utf-8"))

        self.assertEqual(exit_code, 0)
        self.assertEqual(report["inventory"]["provider"], "gcp")
        self.assertEqual(len(report["inventory"]["resources"]), 23)
        self.assertEqual(report["inventory"]["unsupported_resources"], [])
        self.assertEqual(report["summary"]["active_findings"], 26)
        self.assertIn("GCP support covers a curated set", report["limitations"][0])

    def test_cli_provider_option_can_select_azure_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            json_output_path = Path(tmp_dir) / "report.json"

            exit_code = main(
                [
                    str(AZURE_SAFE_FIXTURE_PATH),
                    "--provider",
                    "azure",
                    "--quiet",
                    "--json-output",
                    str(json_output_path),
                ]
            )

            report = json.loads(json_output_path.read_text(encoding="utf-8"))

        self.assertEqual(exit_code, 0)
        self.assertEqual(report["inventory"]["provider"], "azure")
        self.assertEqual(len(report["inventory"]["resources"]), 4)
        self.assertEqual(report["inventory"]["unsupported_resources"], [])
        self.assertEqual(report["summary"]["active_findings"], 0)
        self.assertIn("Azure support covers a curated AzureRM set", report["limitations"][0])

    def test_cli_reports_mixed_provider_plans_as_input_error(self) -> None:
        payload = {
            "terraform_version": "1.8.5",
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_instance.web",
                            "mode": "managed",
                            "type": "aws_instance",
                            "name": "web",
                            "provider_name": "registry.terraform.io/hashicorp/aws",
                            "values": {},
                        },
                        {
                            "address": "google_storage_bucket.logs",
                            "mode": "managed",
                            "type": "google_storage_bucket",
                            "name": "logs",
                            "provider_name": "registry.terraform.io/hashicorp/google",
                            "values": {},
                        },
                    ]
                }
            },
        }

        with tempfile.TemporaryDirectory() as tmp_dir:
            plan_path = Path(tmp_dir) / "plan.json"
            plan_path.write_text(json.dumps(payload), encoding="utf-8")
            stdout_buffer = io.StringIO()
            stderr_buffer = io.StringIO()

            with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                exit_code = main([str(plan_path), "--quiet"])

        self.assertEqual(exit_code, INPUT_ERROR_EXIT_CODE)
        self.assertEqual("", stdout_buffer.getvalue())
        self.assertIn("multiple registered providers", stderr_buffer.getvalue())

    def test_cli_quiet_suppresses_stdout_but_preserves_success_exit_code(self) -> None:
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
            exit_code = main([str(SAFE_FIXTURE_PATH), "--quiet"])

        self.assertEqual(exit_code, 0)
        self.assertEqual("", stdout_buffer.getvalue())
        self.assertEqual("", stderr_buffer.getvalue())

    def test_cli_quiet_still_emits_policy_gate_failure_on_stderr(self) -> None:
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
            exit_code = main([str(FIXTURE_PATH), "--quiet", "--fail-on", "high"])

        self.assertEqual(exit_code, POLICY_VIOLATION_EXIT_CODE)
        self.assertEqual("", stdout_buffer.getvalue())
        self.assertIn("Policy gate failed", stderr_buffer.getvalue())

    def test_cli_can_write_and_reuse_baseline_for_new_findings_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            baseline_path = Path(tmp_dir) / "baseline.json"
            stderr_buffer = io.StringIO()

            first_exit_code = main([str(FIXTURE_PATH), "--quiet", "--baseline-output", str(baseline_path)])
            self.assertEqual(first_exit_code, 0)
            self.assertTrue(baseline_path.exists())

            baseline_payload = json.loads(baseline_path.read_text(encoding="utf-8"))
            self.assertEqual(len(baseline_payload["findings"]), 15)

            with redirect_stderr(stderr_buffer):
                second_exit_code = main(
                    [
                        str(FIXTURE_PATH),
                        "--quiet",
                        "--fail-on",
                        "high",
                        "--baseline",
                        str(baseline_path),
                    ]
                )

        self.assertEqual(second_exit_code, 0)
        self.assertEqual("", stderr_buffer.getvalue())

    def test_cli_applies_suppressions_once_before_baseline_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            suppressions_path = Path(tmp_dir) / "suppressions.json"
            baseline_path = Path(tmp_dir) / "baseline.json"
            json_output_path = Path(tmp_dir) / "report.json"
            suppressions_path.write_text(
                json.dumps(
                    {
                        "version": "1.0",
                        "suppressions": [
                            {
                                "id": "accept-database-ingress",
                                "rule_id": "aws-database-permissive-ingress",
                                "reason": "Accepted for test coverage.",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            first_exit_code = main(
                [
                    str(FIXTURE_PATH),
                    "--quiet",
                    "--suppressions",
                    str(suppressions_path),
                    "--baseline-output",
                    str(baseline_path),
                ]
            )
            second_exit_code = main(
                [
                    str(FIXTURE_PATH),
                    "--quiet",
                    "--suppressions",
                    str(suppressions_path),
                    "--baseline",
                    str(baseline_path),
                    "--json-output",
                    str(json_output_path),
                ]
            )

            payload = json.loads(json_output_path.read_text(encoding="utf-8"))

        self.assertEqual(first_exit_code, 0)
        self.assertEqual(second_exit_code, 0)
        self.assertEqual(payload["summary"]["total_findings"], 15)
        self.assertEqual(payload["summary"]["active_findings"], 0)
        self.assertEqual(payload["summary"]["suppressed_findings"], 1)
        self.assertEqual(payload["summary"]["baselined_findings"], 14)
        self.assertEqual(len(payload["suppressed_findings"]), 1)
        self.assertEqual(len(payload["baselined_findings"]), 14)

    def test_cli_suppressions_can_filter_findings_before_policy_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            suppressions_path = Path(tmp_dir) / "suppressions.json"
            suppressions_path.write_text(
                json.dumps(
                    {
                        "version": "1.0",
                        "suppressions": [
                            {
                                "id": "accept-trust-expansion",
                                "rule_id": "aws-role-trust-expansion",
                                "reason": "Legacy cross-account trust is accepted for this fixture.",
                            },
                            {
                                "id": "accept-missing-narrowing",
                                "rule_id": "aws-role-trust-missing-narrowing",
                                "reason": "Legacy cross-account trust is accepted for this fixture.",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            stderr_buffer = io.StringIO()

            with redirect_stderr(stderr_buffer):
                exit_code = main(
                    [
                        str(CROSS_ACCOUNT_TRUST_UNCONSTRAINED_FIXTURE_PATH),
                        "--quiet",
                        "--fail-on",
                        "medium",
                        "--suppressions",
                        str(suppressions_path),
                    ]
                )

        self.assertEqual(exit_code, 0)
        self.assertEqual("", stderr_buffer.getvalue())

    def _run_with_plan(self, resources: list[dict[str, object]], *args: str) -> tuple[int, str]:
        payload = {
            "format_version": "1.2",
            "terraform_version": "1.8.5",
            "planned_values": {"root_module": {"resources": resources}},
        }
        stderr_buffer = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp_dir:
            plan_path = Path(tmp_dir) / "plan.json"
            plan_path.write_text(json.dumps(payload), encoding="utf-8")

            with redirect_stdout(io.StringIO()), redirect_stderr(stderr_buffer):
                exit_code = main([str(plan_path), "--quiet", *args])
        return exit_code, stderr_buffer.getvalue()

    @staticmethod
    def _unsupported_resource(resource_type: str = "aws_foo_bar") -> dict[str, object]:
        return {
            "address": f"{resource_type}.x",
            "mode": "managed",
            "type": resource_type,
            "name": "x",
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "values": {},
        }

    @staticmethod
    def _provider_resource(resource_type: str, provider: str) -> dict[str, object]:
        return {
            "address": f"{resource_type}.x",
            "mode": "managed",
            "type": resource_type,
            "name": "x",
            "provider_name": f"registry.terraform.io/hashicorp/{provider}",
            "values": {},
        }

    def _mixed_plan_resources(self) -> list[dict[str, object]]:
        return [
            self._provider_resource("aws_s3_bucket", "aws"),
            self._provider_resource("google_storage_bucket", "google"),
            self._provider_resource("google_pubsub_topic", "google"),
        ]

    def test_cli_warns_when_explicit_provider_skips_other_provider_resources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            json_path = Path(tmp_dir) / "report.json"
            markdown_path = Path(tmp_dir) / "report.md"
            exit_code, stderr = self._run_with_plan(
                self._mixed_plan_resources(),
                "--provider",
                "aws",
                "--json-output",
                str(json_path),
                "--output",
                str(markdown_path),
            )
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            markdown = markdown_path.read_text(encoding="utf-8")

        self.assertEqual(exit_code, 0)
        self.assertIn("Warning: plan contains resources for other providers", stderr)
        self.assertIn("`aws` run (2 gcp)", stderr)
        self.assertEqual(payload["analysis_coverage"]["resources"]["other_provider_resources"], {"gcp": 2})
        self.assertIn("> **Warning:** 2 `gcp` resource(s) in this plan belong to other providers", markdown)
        self.assertIn("- Other-provider resources not analyzed in this run:\n  - `gcp`: `2`", markdown)

    def test_cli_coverage_gate_fails_on_other_provider_resources_when_requested(self) -> None:
        exit_code, stderr = self._run_with_plan(
            self._mixed_plan_resources(), "--provider", "gcp", "--fail-on-coverage", "other-provider-resources"
        )

        self.assertEqual(exit_code, COVERAGE_GATE_EXIT_CODE)
        self.assertIn(
            "Coverage gate failed (other-provider-resources): "
            "resources for other providers were not analyzed in this run: aws (1)",
            stderr,
        )

    def test_cli_unsupported_resources_gate_ignores_other_provider_resources(self) -> None:
        exit_code, stderr = self._run_with_plan(
            self._mixed_plan_resources(), "--provider", "aws", "--fail-on-coverage", "unsupported-resources"
        )

        self.assertEqual(exit_code, 0)
        self.assertNotIn("Coverage gate failed", stderr)

    def test_cli_does_not_warn_for_single_provider_or_non_cloud_resources(self) -> None:
        resources = [
            self._provider_resource("aws_s3_bucket", "aws"),
            self._provider_resource("kubernetes_namespace", "kubernetes"),
            self._provider_resource("random_id", "random"),
        ]
        for args in ((), ("--provider", "aws"), ("--fail-on-coverage", "other-provider-resources")):
            with self.subTest(args=args):
                exit_code, stderr = self._run_with_plan(resources, *args)

                self.assertEqual(exit_code, 0)
                self.assertEqual("", stderr)

    def test_cli_coverage_gate_is_off_by_default(self) -> None:
        exit_code, stderr = self._run_with_plan([self._unsupported_resource()], "--fail-on", "high")

        self.assertEqual(exit_code, 0)
        self.assertEqual("", stderr)

    def test_cli_coverage_gate_fails_empty_plan(self) -> None:
        exit_code, stderr = self._run_with_plan([], "--fail-on-coverage", "no-resources")

        self.assertEqual(exit_code, COVERAGE_GATE_EXIT_CODE)
        self.assertIn("Coverage gate failed", stderr)
        self.assertIn("no resources were analyzed", stderr)

    def test_cli_coverage_gate_fails_unsupported_only_plan_without_fail_on(self) -> None:
        exit_code, stderr = self._run_with_plan(
            [self._unsupported_resource()], "--fail-on-coverage", "unsupported-resources"
        )

        self.assertEqual(exit_code, COVERAGE_GATE_EXIT_CODE)
        self.assertIn("aws_foo_bar (1)", stderr)

    def test_cli_coverage_gate_allows_listed_unsupported_types(self) -> None:
        exit_code, stderr = self._run_with_plan(
            [self._unsupported_resource()],
            "--fail-on-coverage",
            "unsupported-resources",
            "--allow-unsupported-type",
            "aws_foo_bar",
        )

        self.assertEqual(exit_code, 0)
        self.assertEqual("", stderr)

    def test_cli_coverage_gate_passes_for_fully_analyzed_plan(self) -> None:
        stderr_buffer = io.StringIO()

        with redirect_stdout(io.StringIO()), redirect_stderr(stderr_buffer):
            exit_code = main(
                [
                    str(SAFE_FIXTURE_PATH),
                    "--quiet",
                    "--fail-on",
                    "high",
                    "--fail-on-coverage",
                    "no-resources",
                    "--fail-on-coverage",
                    "unsupported-resources",
                ]
            )

        self.assertEqual(exit_code, 0)
        self.assertEqual("", stderr_buffer.getvalue())

    def test_cli_findings_gate_takes_precedence_and_both_failures_are_reported(self) -> None:
        resources = [
            {
                "address": "aws_s3_bucket.public",
                "mode": "managed",
                "type": "aws_s3_bucket",
                "name": "public",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "values": {"bucket": "public", "acl": "public-read"},
            },
            self._unsupported_resource(),
        ]

        exit_code, stderr = self._run_with_plan(
            resources, "--fail-on", "low", "--fail-on-coverage", "unsupported-resources"
        )

        self.assertEqual(exit_code, POLICY_VIOLATION_EXIT_CODE)
        self.assertIn("Policy gate failed", stderr)
        self.assertIn("Coverage gate failed", stderr)

    @staticmethod
    def _supported_resource() -> dict[str, object]:
        return {
            "address": "aws_s3_bucket.logs",
            "mode": "managed",
            "type": "aws_s3_bucket",
            "name": "logs",
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "values": {"bucket": "logs"},
        }

    def _run_with_config(self, config_toml: str, resources: list[dict[str, object]], *args: str) -> tuple[int, str]:
        payload = {
            "terraform_version": "1.8.5",
            "planned_values": {"root_module": {"resources": resources}},
        }
        stderr_buffer = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp_dir:
            plan_path = Path(tmp_dir) / "plan.json"
            plan_path.write_text(json.dumps(payload), encoding="utf-8")
            config_path = Path(tmp_dir) / CONFIG_FILENAME
            config_path.write_text(config_toml, encoding="utf-8")

            with redirect_stdout(io.StringIO()), redirect_stderr(stderr_buffer):
                exit_code = main([str(plan_path), "--quiet", "--config", str(config_path), *args])
        return exit_code, stderr_buffer.getvalue()

    def test_cli_coverage_gate_reads_project_config(self) -> None:
        config = '[coverage]\nfail_on = ["unsupported-resources"]\n'

        exit_code, stderr = self._run_with_config(config, [self._unsupported_resource()])

        self.assertEqual(exit_code, COVERAGE_GATE_EXIT_CODE)
        self.assertIn("unsupported-resources", stderr)

    def test_cli_fail_on_coverage_flag_replaces_configured_checks(self) -> None:
        # The mixed plan fails `unsupported-resources` but passes `no-resources`, so the exit
        # code distinguishes replacement (0) from merging (4).
        config = '[coverage]\nfail_on = ["unsupported-resources"]\n'
        resources = [self._supported_resource(), self._unsupported_resource()]

        configured_exit_code, _ = self._run_with_config(config, resources)
        replaced_exit_code, replaced_stderr = self._run_with_config(
            config, resources, "--fail-on-coverage", "no-resources"
        )

        self.assertEqual(configured_exit_code, COVERAGE_GATE_EXIT_CODE)
        self.assertEqual(replaced_exit_code, 0)
        self.assertEqual("", replaced_stderr)

    def test_cli_allow_unsupported_type_flag_replaces_configured_allowlist(self) -> None:
        config = '[coverage]\nfail_on = ["unsupported-resources"]\nallow_unsupported_types = ["aws_foo_bar"]\n'
        resources = [self._unsupported_resource("aws_foo_bar")]

        configured_exit_code, _ = self._run_with_config(config, resources)
        replaced_exit_code, replaced_stderr = self._run_with_config(
            config, resources, "--allow-unsupported-type", "aws_other"
        )

        self.assertEqual(configured_exit_code, 0)
        self.assertEqual(replaced_exit_code, COVERAGE_GATE_EXIT_CODE)
        self.assertIn("aws_foo_bar (1)", replaced_stderr)

    def test_cli_allowlisting_every_unsupported_type_does_not_satisfy_no_resources(self) -> None:
        exit_code, stderr = self._run_with_plan(
            [self._unsupported_resource()],
            "--fail-on-coverage",
            "no-resources",
            "--fail-on-coverage",
            "unsupported-resources",
            "--allow-unsupported-type",
            "aws_foo_bar",
        )

        self.assertEqual(exit_code, COVERAGE_GATE_EXIT_CODE)
        self.assertIn("(no-resources)", stderr)
        self.assertNotIn("(unsupported-resources)", stderr)

    def test_cli_rejects_unknown_coverage_check(self) -> None:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as context:
                main([str(SAFE_FIXTURE_PATH), "--fail-on-coverage", "everything"])

        self.assertEqual(context.exception.code, 2)

    def test_cli_rejects_non_plan_json_with_input_error_exit_code(self) -> None:
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with tempfile.TemporaryDirectory() as tmp_dir:
            invalid_plan_path = Path(tmp_dir) / "not-a-plan.json"
            invalid_plan_path.write_text('{"planned_values":{"root_module":{"resources":[]}}}', encoding="utf-8")

            with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                exit_code = main([str(invalid_plan_path), "--quiet"])

        self.assertEqual(exit_code, INPUT_ERROR_EXIT_CODE)
        self.assertEqual("", stdout_buffer.getvalue())
        self.assertIn("Input error:", stderr_buffer.getvalue())
        self.assertIn("missing `terraform_version`", stderr_buffer.getvalue())

    def test_cli_rejects_errored_and_unsupported_plans_with_input_error_exit_code(self) -> None:
        cases = (
            ({"errored": True}, "errored"),
            ({"complete": False}, "incomplete"),
            ({"format_version": "99.0"}, "format_version"),
        )
        for extra, expected_message in cases:
            with self.subTest(extra=extra):
                stdout_buffer = io.StringIO()
                stderr_buffer = io.StringIO()
                payload = {
                    "terraform_version": "1.8.5",
                    "planned_values": {"root_module": {"resources": []}},
                    **extra,
                }

                with tempfile.TemporaryDirectory() as tmp_dir:
                    plan_path = Path(tmp_dir) / "plan.json"
                    plan_path.write_text(json.dumps(payload), encoding="utf-8")

                    with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                        exit_code = main([str(plan_path), "--quiet", "--fail-on", "high"])

                self.assertEqual(exit_code, INPUT_ERROR_EXIT_CODE)
                self.assertEqual("", stdout_buffer.getvalue())
                self.assertIn("Input error:", stderr_buffer.getvalue())
                self.assertIn(expected_message, stderr_buffer.getvalue())

    def test_cli_rejects_invalid_suppressions_file_with_input_error_exit_code(self) -> None:
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with tempfile.TemporaryDirectory() as tmp_dir:
            suppressions_path = Path(tmp_dir) / "suppressions.json"
            suppressions_path.write_text('{"suppressions":[{"reason":"missing selectors"}]}', encoding="utf-8")

            with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                exit_code = main([str(FIXTURE_PATH), "--quiet", "--suppressions", str(suppressions_path)])

        self.assertEqual(exit_code, INPUT_ERROR_EXIT_CODE)
        self.assertEqual("", stdout_buffer.getvalue())
        self.assertIn("Input error:", stderr_buffer.getvalue())
        self.assertIn("must define at least one selector", stderr_buffer.getvalue())

    def test_cli_rejects_suppression_with_misspelled_selector_instead_of_widening_it(self) -> None:
        # `resouce` would otherwise be ignored, leaving a rule-wide suppression that
        # silently hides the rule's findings on every resource from the policy gate.
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with tempfile.TemporaryDirectory() as tmp_dir:
            suppressions_path = Path(tmp_dir) / "suppressions.json"
            suppressions_path.write_text(
                json.dumps(
                    {
                        "version": "1.0",
                        "suppressions": [
                            {
                                "rule_id": "aws-database-permissive-ingress",
                                "resouce": "aws_db_instance.app",
                                "reason": "Only this database is accepted.",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                exit_code = main(
                    [
                        str(FIXTURE_PATH),
                        "--quiet",
                        "--fail-on",
                        "low",
                        "--suppressions",
                        str(suppressions_path),
                    ]
                )

        self.assertEqual(exit_code, INPUT_ERROR_EXIT_CODE)
        self.assertEqual("", stdout_buffer.getvalue())
        self.assertIn("Input error:", stderr_buffer.getvalue())
        self.assertIn("unknown key(s) `resouce`", stderr_buffer.getvalue())

    def test_cli_rejects_directory_and_undecodable_plans_with_input_error_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            undecodable_plan_path = Path(tmp_dir) / "plan.json"
            undecodable_plan_path.write_bytes(b"\xff\xfe not utf-8 \x00")
            cases = (
                (str(Path(tmp_dir)), "directory"),
                (str(undecodable_plan_path), "decode"),
            )

            for plan_path, expected_message in cases:
                with self.subTest(plan_path=plan_path):
                    stdout_buffer = io.StringIO()
                    stderr_buffer = io.StringIO()

                    with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                        exit_code = main([plan_path, "--quiet"])

                    self.assertEqual(exit_code, INPUT_ERROR_EXIT_CODE)
                    self.assertEqual("", stdout_buffer.getvalue())
                    self.assertIn("Input error:", stderr_buffer.getvalue())
                    self.assertIn(expected_message, stderr_buffer.getvalue())

    def test_cli_rejects_directory_suppressions_with_input_error_exit_code(self) -> None:
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with tempfile.TemporaryDirectory() as tmp_dir:
            with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                exit_code = main([str(FIXTURE_PATH), "--quiet", "--suppressions", str(Path(tmp_dir))])

        self.assertEqual(exit_code, INPUT_ERROR_EXIT_CODE)
        self.assertEqual("", stdout_buffer.getvalue())
        self.assertIn("Input error:", stderr_buffer.getvalue())
        self.assertIn("directory", stderr_buffer.getvalue())

    def test_cli_reports_unwritable_output_paths_with_input_error_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            missing_parent = str(Path(tmp_dir) / "missing" / "report.json")
            cases = (
                ["--output", str(Path(tmp_dir))],
                ["--json-output", missing_parent],
                ["--sarif-output", missing_parent],
                ["--baseline-output", missing_parent],
            )

            for extra_args in cases:
                with self.subTest(extra_args=extra_args):
                    stdout_buffer = io.StringIO()
                    stderr_buffer = io.StringIO()

                    with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                        exit_code = main([str(FIXTURE_PATH), "--quiet", *extra_args])

                    self.assertEqual(exit_code, INPUT_ERROR_EXIT_CODE)
                    self.assertEqual("", stdout_buffer.getvalue())
                    self.assertIn("Input error:", stderr_buffer.getvalue())

    def test_cli_reports_permission_failures_with_input_error_exit_code(self) -> None:
        # Permission failures are mocked so the tests are reliable even when
        # running as root, where chmod-based restrictions have no effect.
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with mock.patch.object(Path, "read_text", side_effect=PermissionError("denied")):
            with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                read_exit_code = main([str(FIXTURE_PATH), "--quiet"])

        self.assertEqual(read_exit_code, INPUT_ERROR_EXIT_CODE)
        self.assertEqual("", stdout_buffer.getvalue())
        self.assertIn("Input error:", stderr_buffer.getvalue())
        self.assertIn("denied", stderr_buffer.getvalue())

        with tempfile.TemporaryDirectory() as tmp_dir:
            output_path = Path(tmp_dir) / "report.md"
            stdout_buffer = io.StringIO()
            stderr_buffer = io.StringIO()

            with mock.patch.object(Path, "write_text", side_effect=PermissionError("denied")):
                with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                    write_exit_code = main([str(FIXTURE_PATH), "--output", str(output_path)])

        self.assertEqual(write_exit_code, INPUT_ERROR_EXIT_CODE)
        self.assertEqual("", stdout_buffer.getvalue())
        self.assertIn("Input error:", stderr_buffer.getvalue())
        self.assertIn("denied", stderr_buffer.getvalue())

    def test_filter_loaders_accept_missing_or_current_format_versions(self) -> None:
        baseline_payloads = [
            {"findings": [{"fingerprint": "sha256:one"}]},
            {"version": "1.0", "findings": [{"fingerprint": "sha256:one"}]},
        ]
        suppression_payloads = [
            {"suppressions": [{"id": "s1", "rule_id": "aws-iam-wildcard-permissions", "reason": "accepted"}]},
            {
                "version": "1.0",
                "suppressions": [{"id": "s1", "rule_id": "aws-iam-wildcard-permissions", "reason": "accepted"}],
            },
        ]

        with tempfile.TemporaryDirectory() as tmp_dir:
            for index, payload in enumerate(baseline_payloads):
                with self.subTest(kind="baseline", index=index):
                    baseline_path = Path(tmp_dir) / f"baseline-{index}.json"
                    baseline_path.write_text(json.dumps(payload), encoding="utf-8")

                    self.assertEqual(load_baseline_fingerprints(baseline_path), {"sha256:one"})

            for index, payload in enumerate(suppression_payloads):
                with self.subTest(kind="suppressions", index=index):
                    suppressions_path = Path(tmp_dir) / f"suppressions-{index}.json"
                    suppressions_path.write_text(json.dumps(payload), encoding="utf-8")

                    suppressions = load_suppressions(suppressions_path)

                    self.assertEqual(len(suppressions), 1)
                    self.assertEqual(suppressions[0].rule_id, "aws-iam-wildcard-permissions")

    def test_load_suppressions_accepts_every_documented_entry_key(self) -> None:
        entry = {
            "id": "accept-all-selectors",
            "reason": "accepted",
            "fingerprint": "sha256:one",
            "rule_id": "aws-iam-wildcard-permissions",
            "resource": "aws_iam_role.app",
            "trust_boundary_id": "boundary-1",
            "severity": "high",
            "title": "Some title",
        }

        with tempfile.TemporaryDirectory() as tmp_dir:
            suppressions_path = Path(tmp_dir) / "suppressions.json"
            suppressions_path.write_text(json.dumps({"suppressions": [entry]}), encoding="utf-8")

            suppressions = load_suppressions(suppressions_path)

        self.assertEqual(len(suppressions), 1)
        self.assertEqual(suppressions[0].suppression_id, "accept-all-selectors")
        self.assertEqual(suppressions[0].resource, "aws_iam_role.app")

    def test_load_suppressions_rejects_unknown_entry_keys(self) -> None:
        entries = (
            ({"rule_id": "aws-iam-wildcard-permissions", "resouce": "aws_iam_role.app", "reason": "x"}, "`resouce`"),
            (
                {"rule_id": "aws-iam-wildcard-permissions", "fingerprints": ["sha256:one"], "reason": "x"},
                "`fingerprints`",
            ),
            ({"rule_id": "aws-iam-wildcard-permissions", "expires": "2027-01-01", "reason": "x"}, "`expires`"),
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            for index, (entry, expected_key) in enumerate(entries):
                with self.subTest(entry=entry):
                    suppressions_path = Path(tmp_dir) / f"suppressions-{index}.json"
                    suppressions_path.write_text(json.dumps({"suppressions": [entry]}), encoding="utf-8")

                    with self.assertRaises(FindingFilterLoadError) as context:
                        load_suppressions(suppressions_path)

                    self.assertIn("Suppression at index 0 has unknown key(s)", str(context.exception))
                    self.assertIn(expected_key, str(context.exception))

    def test_load_suppressions_rejects_unknown_rule_ids(self) -> None:
        payload = {
            "suppressions": [
                {"rule_id": "aws-iam-wildcard-permissions", "reason": "accepted"},
                {"rule_id": "aws-iam-wildcard-permission", "reason": "typo of a real rule"},
            ]
        }

        with tempfile.TemporaryDirectory() as tmp_dir:
            suppressions_path = Path(tmp_dir) / "suppressions.json"
            suppressions_path.write_text(json.dumps(payload), encoding="utf-8")

            with self.assertRaises(FindingFilterLoadError) as context:
                load_suppressions(suppressions_path)

        self.assertIn(
            "Suppression at index 1 references unknown rule ID `aws-iam-wildcard-permission`",
            str(context.exception),
        )

    def test_load_suppressions_accepts_rule_ids_from_any_provider(self) -> None:
        # One suppressions file may be shared across AWS, GCP, and Azure plans.
        payload = {
            "suppressions": [
                {"rule_id": "aws-iam-wildcard-permissions", "reason": "accepted"},
                {"rule_id": "gcp-pubsub-public-access", "reason": "accepted"},
            ]
        }

        with tempfile.TemporaryDirectory() as tmp_dir:
            suppressions_path = Path(tmp_dir) / "suppressions.json"
            suppressions_path.write_text(json.dumps(payload), encoding="utf-8")

            suppressions = load_suppressions(suppressions_path)

        self.assertEqual(
            [suppression.rule_id for suppression in suppressions],
            ["aws-iam-wildcard-permissions", "gcp-pubsub-public-access"],
        )

    def test_cli_rejects_suppression_for_unknown_rule_id_with_input_error_exit_code(self) -> None:
        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()

        with tempfile.TemporaryDirectory() as tmp_dir:
            suppressions_path = Path(tmp_dir) / "suppressions.json"
            suppressions_path.write_text(
                json.dumps({"suppressions": [{"rule_id": "aws-no-such-rule", "reason": "stale"}]}),
                encoding="utf-8",
            )

            with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                exit_code = main([str(FIXTURE_PATH), "--quiet", "--suppressions", str(suppressions_path)])

        self.assertEqual(exit_code, INPUT_ERROR_EXIT_CODE)
        self.assertEqual("", stdout_buffer.getvalue())
        self.assertIn("unknown rule ID `aws-no-such-rule`", stderr_buffer.getvalue())

    def test_filter_loaders_reject_unsupported_format_versions(self) -> None:
        payloads = [
            ("baseline", {"version": "2.0", "findings": []}, load_baseline_fingerprints),
            ("suppressions", {"version": "2.0", "suppressions": []}, load_suppressions),
        ]

        with tempfile.TemporaryDirectory() as tmp_dir:
            for label, payload, loader in payloads:
                with self.subTest(label=label):
                    path = Path(tmp_dir) / f"{label}.json"
                    path.write_text(json.dumps(payload), encoding="utf-8")

                    with self.assertRaises(FindingFilterLoadError) as context:
                        loader(path)

                    self.assertIn(f"Unsupported {label} version `2.0`", str(context.exception))

    def test_filter_loaders_reject_unreadable_files(self) -> None:
        loaders = (
            ("baseline", load_baseline_fingerprints),
            ("suppressions", load_suppressions),
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            undecodable_path = Path(tmp_dir) / "undecodable.json"
            undecodable_path.write_bytes(b"\xff\xfe not utf-8 \x00")
            readable_path = Path(tmp_dir) / "readable.json"
            readable_path.write_text("{}", encoding="utf-8")

            for label, loader in loaders:
                with self.subTest(label=label, case="directory"):
                    with self.assertRaises(FindingFilterLoadError) as context:
                        loader(Path(tmp_dir))

                    self.assertIn("directory", str(context.exception))

                with self.subTest(label=label, case="undecodable"):
                    with self.assertRaises(FindingFilterLoadError) as context:
                        loader(undecodable_path)

                    self.assertIn("decode", str(context.exception))

                with self.subTest(label=label, case="unreadable"):
                    # Permission failures are mocked so the test is reliable even
                    # when running as root, where chmod-based restrictions have no effect.
                    with (
                        mock.patch.object(Path, "read_text", side_effect=PermissionError("denied")),
                        self.assertRaises(FindingFilterLoadError) as context,
                    ):
                        loader(readable_path)

                    self.assertIn("denied", str(context.exception))

    def test_cli_auto_discovers_config_and_applies_fail_on_and_severity_overrides(self) -> None:
        stderr_buffer = io.StringIO()

        with tempfile.TemporaryDirectory() as tmp_dir:
            config_path = Path(tmp_dir) / CONFIG_FILENAME
            json_output_path = Path(tmp_dir) / "report.json"
            config_path.write_text(
                "\n".join(
                    [
                        'fail_on = "medium"',
                        "",
                        "[rules]",
                        'disable = ["aws-private-data-transitive-exposure", "aws-workload-s3-vpc-endpoint-missing", "aws-vpc-flow-logs-not-configured", "aws-public-alb-waf-missing"]',
                        "",
                        "[rules.severity_overrides]",
                        'aws-iam-wildcard-permissions = "low"',
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            current_working_directory = os.getcwd()
            try:
                os.chdir(tmp_dir)
                with redirect_stderr(stderr_buffer):
                    exit_code = main(
                        [
                            str(BASELINE_FIXTURE_PATH),
                            "--quiet",
                            "--json-output",
                            str(json_output_path),
                        ]
                    )
            finally:
                os.chdir(current_working_directory)

            payload = json.loads(json_output_path.read_text(encoding="utf-8"))

        self.assertEqual(exit_code, 0)
        self.assertEqual("", stderr_buffer.getvalue())
        self.assertEqual(payload["summary"]["severity_counts"], {"high": 0, "medium": 0, "low": 2})
        self.assertEqual(payload["findings"][0]["severity"], "low")
        self.assertEqual(payload["findings"][0]["severity_reasoning"]["computed_severity"], "medium")


if __name__ == "__main__":
    unittest.main()
