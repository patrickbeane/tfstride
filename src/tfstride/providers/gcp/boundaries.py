from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from tfstride.analysis.boundaries.shared import (
    PublicPrivateSubnetBoundaryContributor,
    contribute_control_to_workload_boundary,
)
from tfstride.analysis.boundaries.types import BoundaryContributionContext
from tfstride.analysis.indexes import AnalysisIndexes
from tfstride.analysis.resource_concepts import (
    DATA_STORE_RESOURCE_TYPES,
    KEY_MANAGEMENT_RESOURCE_TYPES,
    WORKLOAD_RESOURCE_TYPES,
    has_provider_managed_egress_without_vpc,
    is_database_resource,
    is_key_management_resource,
    is_object_storage_resource,
    is_secret_store_resource,
)
from tfstride.analysis.role_helpers import resolve_workload_role
from tfstride.models import BoundaryType, NormalizedResource, ResourceInventory
from tfstride.providers.coercion import dedupe
from tfstride.providers.gcp.constants import GCP_PROJECT_IAM_RESOURCE_TYPES
from tfstride.providers.gcp.custom_role_index import custom_role_unknown_permissions_input
from tfstride.providers.gcp.custom_roles import (
    GcpCustomRoleIndex,
    build_gcp_custom_role_index,
    custom_role_allows_data_store_access,
)
from tfstride.providers.gcp.iam_access import scoped_unknown_bindings
from tfstride.providers.gcp.resource_facts import gcp_facts
from tfstride.providers.gcp.resource_index import build_gcp_network_reference_view
from tfstride.providers.gcp.resource_types import GcpResourceType
from tfstride.providers.gcp.resource_utils import binding_members, service_account_member


@dataclass(frozen=True, slots=True)
class _GcpDataStoreCandidateIndex:
    data_store_positions: Mapping[int, int]
    object_storage: tuple[NormalizedResource, ...]
    secret_stores: tuple[NormalizedResource, ...]
    key_management: tuple[NormalizedResource, ...]
    cloud_data_stores: tuple[NormalizedResource, ...]
    databases: tuple[NormalizedResource, ...]
    direct_internet_databases: tuple[NormalizedResource, ...]
    databases_by_vpc: Mapping[str, tuple[NormalizedResource, ...]]
    databases_missing_security_groups_by_vpc: Mapping[str, tuple[NormalizedResource, ...]]
    databases_by_trusted_workload_security_group: Mapping[str, tuple[NormalizedResource, ...]]
    project_iam_resources: tuple[NormalizedResource, ...]
    gcp_custom_roles: GcpCustomRoleIndex


class GcpBoundaryContributor:
    def contribute(self, context: BoundaryContributionContext) -> None:
        if context.inventory.provider != "gcp":
            return

        inventory = context.inventory
        resources = inventory.resources
        analysis_indexes = context.indexes
        PublicPrivateSubnetBoundaryContributor(
            build_gcp_network_reference_view(resources).subnet_network_scope
        ).contribute(context)

        data_store_candidates = _build_data_store_candidate_index(
            resources,
            analysis_indexes,
        )
        for workload in inventory.by_type(*WORKLOAD_RESOURCE_TYPES):
            attached_role = resolve_workload_role(workload, analysis_indexes.role_index)
            for data_store in _candidate_data_stores_for_workload(workload, data_store_candidates):
                reachability_rationale = _gcp_workload_reaches_data_store(
                    workload,
                    data_store,
                    analysis_indexes,
                    data_store_candidates,
                )
                if reachability_rationale:
                    context.add_boundary(
                        BoundaryType.WORKLOAD_TO_DATA_STORE,
                        workload.address,
                        data_store.address,
                        f"{workload.display_name} can interact with {data_store.display_name}.",
                        reachability_rationale,
                    )
                    continue
                unknown_inputs = _gcp_unknown_iam_access_inputs(workload, data_store, data_store_candidates, inventory)
                if unknown_inputs:
                    context.add_boundary(
                        BoundaryType.WORKLOAD_TO_DATA_STORE,
                        workload.address,
                        data_store.address,
                        f"{workload.display_name} may interact with {data_store.display_name}.",
                        (
                            f"An IAM binding that may grant {workload.display_name}'s service account access to "
                            f"{data_store.display_name} is only known after apply."
                        ),
                        unknown_inputs=unknown_inputs,
                    )
            contribute_control_to_workload_boundary(context, workload, attached_role)


def _build_data_store_candidate_index(
    resources: Sequence[NormalizedResource],
    indexes: AnalysisIndexes,
) -> _GcpDataStoreCandidateIndex:
    candidate_types = set(DATA_STORE_RESOURCE_TYPES) | set(KEY_MANAGEMENT_RESOURCE_TYPES)
    data_stores = [resource for resource in resources if resource.resource_type in candidate_types]
    direct_internet_databases: list[NormalizedResource] = []
    databases: list[NormalizedResource] = []
    object_storage: list[NormalizedResource] = []
    secret_stores: list[NormalizedResource] = []
    key_management: list[NormalizedResource] = []
    cloud_data_stores: list[NormalizedResource] = []
    databases_by_vpc: dict[str, list[NormalizedResource]] = {}
    databases_missing_security_groups_by_vpc: dict[str, list[NormalizedResource]] = {}
    databases_by_trusted_workload_security_group: dict[str, list[NormalizedResource]] = {}
    project_iam_resources: list[NormalizedResource] = []

    for resource in resources:
        if resource.resource_type in GCP_PROJECT_IAM_RESOURCE_TYPES:
            project_iam_resources.append(resource)

    for data_store in data_stores:
        if is_database_resource(data_store):
            databases.append(data_store)
            if data_store.direct_internet_reachable:
                direct_internet_databases.append(data_store)
            if data_store.vpc_id:
                databases_by_vpc.setdefault(data_store.vpc_id, []).append(data_store)
                if not data_store.security_group_ids:
                    databases_missing_security_groups_by_vpc.setdefault(
                        data_store.vpc_id,
                        [],
                    ).append(data_store)
            for trusted_group_id in _trusted_workload_security_group_ids(data_store, indexes):
                databases_by_trusted_workload_security_group.setdefault(
                    trusted_group_id,
                    [],
                ).append(data_store)
        elif is_object_storage_resource(data_store):
            object_storage.append(data_store)
        elif is_secret_store_resource(data_store):
            secret_stores.append(data_store)
        elif is_key_management_resource(data_store):
            key_management.append(data_store)
        else:
            cloud_data_stores.append(data_store)

    return _GcpDataStoreCandidateIndex(
        data_store_positions={id(resource): index for index, resource in enumerate(data_stores)},
        object_storage=tuple(object_storage),
        secret_stores=tuple(secret_stores),
        key_management=tuple(key_management),
        cloud_data_stores=tuple(cloud_data_stores),
        databases=tuple(databases),
        direct_internet_databases=tuple(direct_internet_databases),
        databases_by_vpc=_freeze_resource_groups_by_key(databases_by_vpc),
        databases_missing_security_groups_by_vpc=_freeze_resource_groups_by_key(
            databases_missing_security_groups_by_vpc
        ),
        databases_by_trusted_workload_security_group=_freeze_resource_groups_by_key(
            databases_by_trusted_workload_security_group
        ),
        project_iam_resources=tuple(project_iam_resources),
        gcp_custom_roles=build_gcp_custom_role_index(resources),
    )


def _candidate_data_stores_for_workload(
    workload: NormalizedResource,
    index: _GcpDataStoreCandidateIndex,
) -> tuple[NormalizedResource, ...]:
    candidates: dict[int, NormalizedResource] = {}

    def add_many(data_stores: Sequence[NormalizedResource]) -> None:
        for data_store in data_stores:
            candidates.setdefault(id(data_store), data_store)

    for security_group_id in workload.security_group_ids:
        add_many(index.databases_by_trusted_workload_security_group.get(security_group_id, ()))
    if _workload_has_general_egress_path(workload):
        add_many(index.direct_internet_databases)
    if workload.vpc_id:
        if workload.security_group_ids:
            add_many(index.databases_missing_security_groups_by_vpc.get(workload.vpc_id, ()))
        else:
            add_many(index.databases_by_vpc.get(workload.vpc_id, ()))
    if _gcp_workload_identity_members(workload):
        add_many(index.databases)
        add_many(index.object_storage)
        add_many(index.secret_stores)
        add_many(index.key_management)
        add_many(index.cloud_data_stores)

    return tuple(
        sorted(
            candidates.values(),
            key=lambda resource: index.data_store_positions[id(resource)],
        )
    )


def _trusted_workload_security_group_ids(
    data_store: NormalizedResource,
    indexes: AnalysisIndexes,
) -> set[str]:
    trusted_group_ids: set[str] = set()
    for security_group_id in data_store.security_group_ids:
        security_group = indexes.security_groups_by_reference.unique_candidate(security_group_id)
        if security_group is None:
            continue
        for rule in security_group.network_rules:
            if rule.direction == "ingress":
                trusted_group_ids.update(rule.referenced_security_group_ids)
    return trusted_group_ids


def _freeze_resource_groups_by_key(
    grouped: dict[str, list[NormalizedResource]],
) -> Mapping[str, tuple[NormalizedResource, ...]]:
    return {key: tuple(resources) for key, resources in grouped.items()}


_GCP_BROAD_DATA_ACCESS_ROLES = frozenset({"roles/owner", "roles/editor"})
_GCP_OBJECT_STORAGE_ACCESS_ROLES = frozenset(
    {
        "roles/storage.admin",
        "roles/storage.objectAdmin",
        "roles/storage.objectCreator",
        "roles/storage.objectUser",
        "roles/storage.objectViewer",
    }
)
_GCP_SECRET_ACCESS_ROLES = frozenset(
    {
        "roles/secretmanager.admin",
        "roles/secretmanager.secretAccessor",
    }
)
_GCP_KMS_ACCESS_ROLES = frozenset(
    {
        "roles/cloudkms.admin",
        "roles/cloudkms.cryptoKeyDecrypter",
        "roles/cloudkms.cryptoKeyEncrypterDecrypter",
    }
)
_GCP_CLOUD_SQL_ACCESS_ROLES = frozenset(
    {
        "roles/cloudsql.admin",
        "roles/cloudsql.client",
    }
)
_GCP_BIGQUERY_ACCESS_ROLES = frozenset(
    {
        "roles/bigquery.admin",
        "roles/bigquery.dataEditor",
        "roles/bigquery.dataOwner",
        "roles/bigquery.dataViewer",
        "roles/bigquery.user",
    }
)
_GCP_PUBSUB_ACCESS_ROLES = frozenset(
    {
        "roles/pubsub.admin",
        "roles/pubsub.editor",
        "roles/pubsub.publisher",
        "roles/pubsub.subscriber",
        "roles/pubsub.viewer",
    }
)


def _gcp_workload_reaches_data_store(
    workload: NormalizedResource,
    data_store: NormalizedResource,
    indexes: AnalysisIndexes,
    candidate_index: _GcpDataStoreCandidateIndex,
) -> str | None:
    iam_rationale = _gcp_iam_reachability_rationale(workload, data_store, candidate_index)
    if not is_database_resource(data_store):
        return iam_rationale

    network_rationale = _database_reachability_rationale(workload, data_store, indexes)
    if network_rationale and iam_rationale:
        return f"{network_rationale} {iam_rationale}"
    return network_rationale or iam_rationale


def _gcp_iam_reachability_rationale(
    workload: NormalizedResource,
    data_store: NormalizedResource,
    candidate_index: _GcpDataStoreCandidateIndex,
) -> str | None:
    if not _gcp_workload_scopes_allow_access(workload, data_store):
        return None
    access_grants = _gcp_matching_iam_access_grants(workload, data_store, candidate_index)
    if not access_grants:
        return None
    grant_text = "; ".join(access_grants[:3])
    if len(access_grants) > 3:
        grant_text = f"{grant_text}; and {len(access_grants) - 3} more grants"
    return (
        "GCP workloads cross into a higher-sensitivity data plane when their attached "
        f"service account is granted data access through IAM: {grant_text}."
    )


def _gcp_matching_iam_access_grants(
    workload: NormalizedResource,
    data_store: NormalizedResource,
    candidate_index: _GcpDataStoreCandidateIndex,
) -> list[str]:
    workload_members = set(_gcp_workload_identity_members(workload))
    if not workload_members:
        return []

    grants: list[str] = []
    for binding in gcp_facts(data_store).bindings:
        role = str(binding.get("role") or "")
        if not _gcp_role_allows_data_store_access(data_store, role, candidate_index.gcp_custom_roles):
            continue
        for member in sorted(workload_members.intersection(binding_members(binding))):
            source = str(binding.get("source") or data_store.address)
            grants.append(f"{source} grants {role} to {member}")

    data_store_project = gcp_facts(data_store).project
    for project_iam_resource in candidate_index.project_iam_resources:
        project_iam_facts = gcp_facts(project_iam_resource)
        if not data_store_project or project_iam_facts.project != data_store_project:
            continue
        for role, member in _project_iam_binding_members(project_iam_resource):
            if member not in workload_members or not _gcp_role_allows_data_store_access(
                data_store, role, candidate_index.gcp_custom_roles
            ):
                continue
            grants.append(f"{project_iam_resource.address} grants {role} to {member} at project scope")
    return dedupe(grants)


def _gcp_unknown_iam_access_inputs(
    workload: NormalizedResource,
    data_store: NormalizedResource,
    candidate_index: _GcpDataStoreCandidateIndex,
    inventory: ResourceInventory,
) -> list[str]:
    """Unknown inputs of IAM grants that could give the workload access to `data_store`.

    A grant counts when its role could allow access (known and allowing, unknown, or a
    custom role whose permissions are unknown) and its members could include the
    workload's service account (unknown, or a known identity that matches).
    """
    workload_members = set(_gcp_workload_identity_members(workload))
    if not workload_members or not _gcp_workload_scopes_allow_access(workload, data_store):
        return []
    custom_roles = candidate_index.gcp_custom_roles

    def role_inputs(role: str | None, role_unknown: bool) -> list[str] | None:
        if role_unknown:
            return []
        if _gcp_role_allows_data_store_access(data_store, role, custom_roles):
            return []
        unknown_permissions = custom_role_unknown_permissions_input(role, custom_roles)
        return [unknown_permissions] if unknown_permissions else None

    def members_match(members: Sequence[str], members_unknown: bool) -> bool:
        if members_unknown:
            return True
        return any(_member_identities(member, inventory) & workload_members for member in members)

    inputs: list[str] = []
    for binding in gcp_facts(data_store).unknown_bindings:
        extra = role_inputs(binding.get("role"), bool(binding.get("role_unknown")))
        if extra is None or not members_match(binding_members(binding), bool(binding.get("members_unknown"))):
            continue
        inputs.extend([*binding.get("unknown_inputs", []), *extra])

    data_store_project = gcp_facts(data_store).project
    for project_iam_resource in candidate_index.project_iam_resources:
        if not data_store_project or gcp_facts(project_iam_resource).project != data_store_project:
            continue
        for unknown in scoped_unknown_bindings(project_iam_resource):
            extra = role_inputs(unknown.role, unknown.role is None)
            if extra is None or not members_match(unknown.members, not unknown.members):
                continue
            inputs.extend([*unknown.inputs, *extra])
        for role, member in _project_iam_binding_members(project_iam_resource):
            unknown_permissions = custom_role_unknown_permissions_input(role, custom_roles)
            if unknown_permissions and _member_identities(member, inventory) & workload_members:
                inputs.append(unknown_permissions)

    for binding in gcp_facts(data_store).bindings:
        role = str(binding.get("role") or "")
        unknown_permissions = custom_role_unknown_permissions_input(role, custom_roles)
        if unknown_permissions and any(
            _member_identities(member, inventory) & workload_members for member in binding_members(binding)
        ):
            inputs.append(unknown_permissions)
    return dedupe(inputs)


def _member_identities(member: str, inventory: ResourceInventory) -> set[str]:
    """A member string plus the email identity of an in-plan service-account placeholder."""
    identities = {member}
    prefix = "serviceAccount:"
    if member.startswith(prefix):
        account = inventory.get_by_address(member.removeprefix(prefix))
        if account is not None and account.resource_type == GcpResourceType.SERVICE_ACCOUNT:
            email = gcp_facts(account).service_account_email
            identity = service_account_member(email) if email else None
            if identity:
                identities.add(identity)
    return identities


def _project_iam_binding_members(resource: NormalizedResource) -> list[tuple[str, str]]:
    bindings = gcp_facts(resource).bindings
    if not bindings:
        facts = gcp_facts(resource)
        role = facts.role
        member = facts.member
        if role and member:
            return [(role, member)]
        return []

    members: list[tuple[str, str]] = []
    for binding in bindings:
        role = str(binding.get("role") or "")
        for member in binding_members(binding):
            members.append((role, member))
    return members


def _gcp_workload_identity_members(workload: NormalizedResource) -> list[str]:
    return gcp_facts(workload).identity_members


def _gcp_workload_scopes_allow_access(
    workload: NormalizedResource,
    data_store: NormalizedResource,
) -> bool:
    scopes = {scope.lower() for scope in gcp_facts(workload).identity_scopes}
    if not scopes:
        return True
    if any(scope.endswith("/cloud-platform") or scope == "cloud-platform" for scope in scopes):
        return True
    if is_object_storage_resource(data_store):
        return any("devstorage" in scope for scope in scopes)
    if is_database_resource(data_store):
        return any("sqlservice.admin" in scope for scope in scopes)
    if data_store.resource_type in {"google_bigquery_dataset", "google_bigquery_table"}:
        return any("bigquery" in scope for scope in scopes)
    if data_store.resource_type in {"google_pubsub_subscription", "google_pubsub_topic"}:
        return any("pubsub" in scope for scope in scopes)
    return False


def _gcp_role_allows_data_store_access(
    resource: NormalizedResource,
    role: str | None,
    custom_roles: GcpCustomRoleIndex,
) -> bool:
    if role in _GCP_BROAD_DATA_ACCESS_ROLES:
        return True
    if is_object_storage_resource(resource) and role in _GCP_OBJECT_STORAGE_ACCESS_ROLES:
        return True
    if is_secret_store_resource(resource) and role in _GCP_SECRET_ACCESS_ROLES:
        return True
    if is_key_management_resource(resource) and role in _GCP_KMS_ACCESS_ROLES:
        return True
    if is_database_resource(resource) and role in _GCP_CLOUD_SQL_ACCESS_ROLES:
        return True
    if resource.resource_type in {"google_bigquery_dataset", "google_bigquery_table"}:
        return role in _GCP_BIGQUERY_ACCESS_ROLES or custom_role_allows_data_store_access(resource, role, custom_roles)
    if resource.resource_type in {"google_pubsub_subscription", "google_pubsub_topic"}:
        return role in _GCP_PUBSUB_ACCESS_ROLES or custom_role_allows_data_store_access(resource, role, custom_roles)
    return custom_role_allows_data_store_access(resource, role, custom_roles)


def _database_reachability_rationale(
    workload: NormalizedResource,
    data_store: NormalizedResource,
    indexes: AnalysisIndexes,
) -> str | None:
    if workload.vpc_id and data_store.vpc_id and workload.vpc_id != data_store.vpc_id:
        if not data_store.direct_internet_reachable:
            return None

    if _database_allows_workload_security_group(workload, data_store, indexes):
        return (
            "Application or function workloads cross into a higher-sensitivity data plane when "
            "database ingress security groups explicitly trust the workload security group."
        )

    if data_store.direct_internet_reachable and _workload_has_general_egress_path(workload):
        return (
            "Application or function workloads cross into a higher-sensitivity data plane when "
            "a directly internet-reachable database is reachable from a workload subnet with general egress."
        )

    if (not workload.security_group_ids or not data_store.security_group_ids) and (
        workload.vpc_id and data_store.vpc_id and workload.vpc_id == data_store.vpc_id
    ):
        return (
            "Application or function workloads cross into a higher-sensitivity data plane when "
            "they share a VPC with the database and the plan does not provide tighter security-group evidence."
        )
    return None


def _database_allows_workload_security_group(
    workload: NormalizedResource,
    data_store: NormalizedResource,
    indexes: AnalysisIndexes,
) -> bool:
    if not workload.security_group_ids or not data_store.security_group_ids:
        return False
    workload_group_ids = set(workload.security_group_ids)
    for security_group_id in data_store.security_group_ids:
        security_group = indexes.security_groups_by_reference.unique_candidate(security_group_id)
        if security_group is None:
            continue
        for rule in security_group.network_rules:
            if rule.direction != "ingress":
                continue
            if workload_group_ids.intersection(rule.referenced_security_group_ids):
                return True
    return False


def _workload_has_general_egress_path(workload: NormalizedResource) -> bool:
    if has_provider_managed_egress_without_vpc(workload):
        return True
    return workload.in_public_subnet or workload.has_nat_gateway_egress
