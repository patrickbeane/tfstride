from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from tfstride.analysis.finding_factory import FindingFactory
from tfstride.analysis.finding_helpers import (
    build_severity_reasoning,
    collect_evidence,
    evidence_item,
)
from tfstride.analysis.rule_definitions import RuleEvaluationContext
from tfstride.analysis.undecided import unknown_input_evidence
from tfstride.models import BoundaryType, Finding, NormalizedResource, Severity, TrustBoundary
from tfstride.providers.gcp.analysis_indexes import gcp_gcs_grant_context
from tfstride.providers.gcp.gcs_grant_evaluation import gcs_path_permissions
from tfstride.providers.gcp.resource_decoration.cloud_run_gcs_access_paths import current_cloud_run_gcs_access_paths
from tfstride.providers.gcp.resource_facts import gcp_facts
from tfstride.providers.gcp.resource_types import GCP_CLOUD_RUN_RESOURCE_TYPES, GcpResourceType
from tfstride.providers.gcp.serverless_rules import unknown_public_invoker_inputs

_CloudRunDataPath = tuple[NormalizedResource, TrustBoundary | None, dict[str, Any] | None]


class GcpPathChainRuleDetectors:
    def __init__(self, finding_factory: FindingFactory) -> None:
        self._finding_factory = finding_factory

    def detect_public_workload_sensitive_data_access(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        inventory = context.inventory
        paths_by_workload: dict[str, list[_CloudRunDataPath]] = {}
        grant_context = gcp_gcs_grant_context(context.analysis_indexes, inventory)
        gcs_paths: dict[str, Sequence[Mapping[str, Any]]] = {}
        # Serverless workloads with public ingress whose invoker binding is unknown. Every
        # other link of their paths is established, so they are scored as public.
        unknown_exposure: dict[str, tuple[list[str], list[str]]] = {}

        def exposed(workload: NormalizedResource) -> bool:
            if workload.public_exposure:
                return True
            if workload.address not in unknown_exposure:
                unknown_exposure[workload.address] = unknown_public_invoker_inputs(workload)
            return bool(unknown_exposure[workload.address][1])

        boundaries = [*context.boundary_index.values(), *context.unknown_authorization_boundaries.values()]
        for boundary in boundaries:
            if boundary.boundary_type != BoundaryType.WORKLOAD_TO_DATA_STORE:
                continue
            workload = inventory.get_by_address(boundary.source)
            data_store = inventory.get_by_address(boundary.target)
            if workload is None or data_store is None:
                continue
            if workload.provider != "gcp" or data_store.provider != "gcp":
                continue
            if data_store.data_sensitivity != "sensitive" or not exposed(workload):
                continue

            exact_cloud_run_path = _exact_cloud_run_secret_access_path(workload, data_store)
            if (
                workload.resource_type in GCP_CLOUD_RUN_RESOURCE_TYPES
                and data_store.resource_type == GcpResourceType.SECRET_MANAGER_SECRET
                and exact_cloud_run_path is None
                # An exact path is the proof an unknown binding cannot provide yet.
                and boundary.authorization == "established"
            ):
                continue
            if workload.resource_type in GCP_CLOUD_RUN_RESOURCE_TYPES and workload.address not in gcs_paths:
                gcs_paths[workload.address] = current_cloud_run_gcs_access_paths(
                    workload, inventory.resources, grant_context=grant_context
                )
            gcs_read_state = _exact_cloud_run_gcs_read_state(workload, data_store, gcs_paths.get(workload.address, ()))
            if gcs_read_state is False:
                continue
            paths_by_workload.setdefault(workload.address, []).append((data_store, boundary, exact_cloud_run_path))

        # Exact evaluated GCS read authority does not require a coarse topology
        # boundary. Inherited grants may have no such presentation edge at all.
        for workload in inventory.resources:
            if workload.resource_type not in GCP_CLOUD_RUN_RESOURCE_TYPES or not exposed(workload):
                continue
            if workload.address not in gcs_paths:
                gcs_paths[workload.address] = current_cloud_run_gcs_access_paths(
                    workload, inventory.resources, grant_context=grant_context
                )
            existing = {item[0].address for item in paths_by_workload.get(workload.address, ())}
            for path in gcs_paths[workload.address]:
                target = inventory.get_by_address(str(path.get("bucket_address")))
                if target is None or target.address in existing or target.data_sensitivity != "sensitive":
                    continue
                if _exact_cloud_run_gcs_read_state(workload, target, (path,)) is not True:
                    continue
                paths_by_workload.setdefault(workload.address, []).append((target, None, None))
                existing.add(target.address)

        for workload_address in sorted(paths_by_workload):
            workload = inventory.get_by_address(workload_address)
            if workload is None:
                continue
            all_paths = paths_by_workload[workload_address]
            # Known evidence decides first: a workload with any established data path is
            # reported from those paths alone. Otherwise its paths exist only because an
            # authorization input is unknown, and the finding is their worst case.
            established_paths = [
                item for item in all_paths if item[1] is None or item[1].authorization == "established"
            ]
            data_paths = sorted(established_paths or all_paths, key=lambda item: item[0].address)
            authorization_inputs = (
                []
                if established_paths
                else sorted({value for _, boundary, _ in data_paths if boundary for value in boundary.unknown_inputs})
            )
            data_store_addresses = [data_store.address for data_store, _, _ in data_paths]
            policy_sources = [
                source
                for data_store, _, exact_path in data_paths
                for source in _data_path_policy_sources(data_store, exact_path)
            ]
            inherited_gcs_paths = [
                path
                for path in gcs_paths.get(workload.address, ())
                if path.get("bucket_address") in data_store_addresses
                and (path.get("grant_scope") or path.get("custom_role_evidence"))
                and path.get("access_state") == "granted"
                and path.get("condition_state") == "not_configured"
                and "storage.objects.get" in gcs_path_permissions(path)
            ]
            policy_sources.extend(str(path["iam_resource_address"]) for path in inherited_gcs_paths)
            custom_role_sources = [
                str(custom["role_definition_address"])
                for path in inherited_gcs_paths
                if isinstance(custom := path.get("custom_role_evidence"), Mapping)
            ]
            policy_sources.extend(custom_role_sources)
            exposure_sources, exposure_inputs = (
                ([], []) if workload.public_exposure else unknown_exposure.get(workload.address, ([], []))
            )
            invoker_unknown = bool(exposure_inputs)
            exposure_inputs = [*exposure_inputs, *authorization_inputs]
            policy_sources.extend(exposure_sources)
            policy_sources = list(dict.fromkeys(policy_sources))
            cloud_run_secret_paths = [exact_path for _, _, exact_path in data_paths if exact_path is not None]
            workload_identities = gcp_facts(workload).identity_members
            severity_reasoning = build_severity_reasoning(
                internet_exposure=True,
                privilege_breadth=2 if len(data_store_addresses) > 1 else 1,
                data_sensitivity=2,
                lateral_movement=1,
                blast_radius=2 if len(data_store_addresses) > 1 else 1,
            )
            trust_boundary_id = (
                data_paths[0][1].identifier if len(data_paths) == 1 and data_paths[0][1] is not None else None
            )
            affected_resources = list(dict.fromkeys([workload.address, *data_store_addresses, *policy_sources]))
            if exposure_inputs and severity_reasoning.severity is not Severity.HIGH:
                context.undecided.record(
                    rule_id=rule_id,
                    affected_resources=affected_resources,
                    unknown_inputs=exposure_inputs,
                )
                continue
            exposure_description = (
                "has public ingress, and whether its invoker binding admits public callers is only known "
                "after apply. It is scored as internet-exposed until that is known. It"
                if invoker_unknown
                else "is internet-exposed and"
            )
            access_description = (
                "may be able to access, through IAM bindings only known after apply,"
                if authorization_inputs
                else "can access"
            )
            findings.append(
                self._finding_factory.build(
                    rule_id=rule_id,
                    severity=severity_reasoning.severity,
                    affected_resources=affected_resources,
                    trust_boundary_id=trust_boundary_id,
                    rationale=(
                        f"{workload.display_name} {exposure_description} runs with GCP workload identity "
                        f"{', '.join(workload_identities) or 'unknown service account'}. That identity {access_description} "
                        f"{', '.join(data_store.display_name for data_store, _, _ in data_paths)}. A compromise of the "
                        "public workload can therefore become direct access to sensitive GCP data services."
                    ),
                    evidence=collect_evidence(
                        evidence_item("public_exposure_reasons", workload.public_exposure_reasons),
                        unknown_input_evidence(exposure_inputs),
                        evidence_item("workload_identity", workload_identities),
                        evidence_item(
                            "workload_identity_scopes",
                            gcp_facts(workload).identity_scopes,
                        ),
                        evidence_item(
                            "data_access_path",
                            [
                                (
                                    f"{workload.address} identity is authorized for storage.objects.get on {data_store.address}"
                                    if boundary is None
                                    else f"{workload.address} reaches {data_store.address}"
                                )
                                for data_store, boundary, exact_path in data_paths
                                if exact_path is None
                            ],
                        ),
                        evidence_item(
                            "boundary_rationale",
                            [
                                boundary.rationale
                                for _, boundary, exact_path in data_paths
                                if exact_path is None and boundary is not None
                            ],
                        ),
                        evidence_item(
                            "cloud_run_secret_access_paths",
                            _cloud_run_secret_access_evidence(cloud_run_secret_paths),
                        ),
                        evidence_item(
                            "gcs_inherited_read_authority",
                            [
                                f"bucket={path['bucket_address']}; operation=storage.objects.get; "
                                f"source={path['iam_resource_address']}; grant_scope={path.get('grant_scope') or path.get('grant_project')}; "
                                f"grant_ancestry={','.join(path.get('grant_ancestry', []))}"
                                for path in inherited_gcs_paths
                            ],
                        ),
                        evidence_item("gcs_custom_role_definitions", custom_role_sources),
                        evidence_item("resource_policy_sources", policy_sources),
                    ),
                    severity_reasoning=severity_reasoning,
                )
            )
        return findings


def _exact_cloud_run_secret_access_path(
    workload: NormalizedResource,
    data_store: NormalizedResource,
) -> dict[str, Any] | None:
    if (
        workload.resource_type not in GCP_CLOUD_RUN_RESOURCE_TYPES
        or data_store.resource_type != GcpResourceType.SECRET_MANAGER_SECRET
    ):
        return None

    for path in gcp_facts(workload).cloud_run_secret_access_paths:
        if (
            path.get("secret_resource_address") == data_store.address
            and path.get("secret_target_resolution") == "resolved_in_plan"
            and path.get("access_state") == "granted"
            and path.get("condition_state") == "not_configured"
            and _has_nonempty_strings(
                path,
                "iam_resource_address",
                "role",
                "grant_scope_type",
                "grant_scope",
            )
        ):
            return path
    return None


def _exact_cloud_run_gcs_read_state(
    workload: NormalizedResource,
    data_store: NormalizedResource,
    paths: Sequence[Mapping[str, Any]],
) -> bool | None:
    if (
        workload.resource_type not in GCP_CLOUD_RUN_RESOURCE_TYPES
        or data_store.resource_type != GcpResourceType.STORAGE_BUCKET
    ):
        return None

    matching_paths = [path for path in paths if path.get("bucket_address") == data_store.address]
    # Topology/IAM boundaries cannot replace a missing or constrained grant.
    return any(
        path.get("access_state") == "granted"
        and path.get("condition_state") == "not_configured"
        and "storage.objects.get" in gcs_path_permissions(path)
        for path in matching_paths
    )


def _has_nonempty_strings(path: dict[str, Any], *keys: str) -> bool:
    return all(isinstance(path.get(key), str) and bool(path[key]) for key in keys)


def _data_path_policy_sources(
    data_store: NormalizedResource,
    exact_path: dict[str, Any] | None,
) -> list[str]:
    if exact_path is not None:
        iam_resource_address = exact_path.get("iam_resource_address")
        return [iam_resource_address] if isinstance(iam_resource_address, str) else []
    return gcp_facts(data_store).resource_policy_source_addresses


def _cloud_run_secret_access_evidence(paths: list[dict[str, Any]]) -> list[str]:
    return sorted(
        {
            "; ".join(
                (
                    f"secret_resource={path['secret_resource_address']}",
                    f"secret_reference={path.get('secret_reference') or 'unknown'}",
                    f"secret_version={path.get('secret_version') or 'unknown'}",
                    f"service_account={path.get('service_account_email') or 'unknown'}",
                    f"iam_resource={path['iam_resource_address']}",
                    f"role={path['role']}",
                    f"grant_scope={path['grant_scope_type']}:{path['grant_scope']}",
                    "access_state=granted",
                    "condition_state=not_configured",
                )
            )
            for path in paths
        }
    )
