from __future__ import annotations

import unittest

from tests.providers.gcp.normalizer_support import _terraform_resource
from tfstride.providers.gcp.iam_resource_normalizers import (
    normalize_artifact_registry_repository_iam_binding,
    normalize_artifact_registry_repository_iam_member,
)
from tfstride.providers.gcp.metadata import GcpResourceMetadata
from tfstride.providers.gcp.serverless_normalizers import (
    normalize_cloud_run_v2_service_iam_member,
    normalize_cloudfunctions_function_iam_binding,
    normalize_cloudfunctions_function_iam_member,
)


class GcpUnknownBindingNormalizationTests(unittest.TestCase):
    def test_serverless_members_keep_bindings_with_unknown_member_or_role(self) -> None:
        cases = (
            (normalize_cloud_run_v2_service_iam_member, "google_cloud_run_v2_service_iam_member", "name"),
            (
                normalize_cloudfunctions_function_iam_member,
                "google_cloudfunctions_function_iam_member",
                "cloud_function",
            ),
        )
        for normalize, resource_type, target_key in cases:
            for unknown, expected in (
                ({"member": True}, {"role": "roles/run.invoker", "members": [], "members_state": "unknown"}),
                ({"role": True}, {"role": None, "members": ["allUsers"], "role_state": "unknown"}),
            ):
                with self.subTest(resource_type=resource_type, unknown=unknown):
                    values = {target_key: "svc", "role": "roles/run.invoker", "member": "allUsers"}
                    for key in unknown:
                        values.pop(key)

                    normalized = normalize(
                        _terraform_resource(f"{resource_type}.pending", resource_type, values, unknown_values=unknown)
                    )

                    self.assertEqual(normalized.get_metadata_field(GcpResourceMetadata.IAM_BINDINGS), [expected])

    def test_serverless_binding_keeps_binding_with_unknown_members(self) -> None:
        normalized = normalize_cloudfunctions_function_iam_binding(
            _terraform_resource(
                "google_cloudfunctions_function_iam_binding.pending",
                "google_cloudfunctions_function_iam_binding",
                {"cloud_function": "fn", "role": "roles/cloudfunctions.invoker"},
                unknown_values={"members": True},
            )
        )

        self.assertEqual(
            normalized.get_metadata_field(GcpResourceMetadata.IAM_BINDINGS),
            [{"role": "roles/cloudfunctions.invoker", "members": [], "members_state": "unknown"}],
        )

    def test_artifact_registry_keeps_bindings_with_unknown_member_or_members(self) -> None:
        member = normalize_artifact_registry_repository_iam_member(
            _terraform_resource(
                "google_artifact_registry_repository_iam_member.pending",
                "google_artifact_registry_repository_iam_member",
                {"repository": "repo", "role": "roles/artifactregistry.reader"},
                unknown_values={"member": True},
            )
        )
        binding = normalize_artifact_registry_repository_iam_binding(
            _terraform_resource(
                "google_artifact_registry_repository_iam_binding.pending",
                "google_artifact_registry_repository_iam_binding",
                {"repository": "repo", "members": ["allUsers"]},
                unknown_values={"role": True},
            )
        )

        self.assertEqual(
            member.get_metadata_field(GcpResourceMetadata.IAM_BINDINGS),
            [{"role": "roles/artifactregistry.reader", "members": [], "members_state": "unknown"}],
        )
        self.assertEqual(
            binding.get_metadata_field(GcpResourceMetadata.IAM_BINDINGS),
            [{"role": None, "members": ["allUsers"], "role_state": "unknown"}],
        )

    def test_known_serverless_bindings_are_unchanged(self) -> None:
        normalized = normalize_cloud_run_v2_service_iam_member(
            _terraform_resource(
                "google_cloud_run_v2_service_iam_member.public",
                "google_cloud_run_v2_service_iam_member",
                {"name": "svc", "role": "roles/run.invoker", "member": "allUsers"},
            )
        )

        self.assertEqual(
            normalized.get_metadata_field(GcpResourceMetadata.IAM_BINDINGS),
            [{"role": "roles/run.invoker", "members": ["allUsers"]}],
        )


if __name__ == "__main__":
    unittest.main()
