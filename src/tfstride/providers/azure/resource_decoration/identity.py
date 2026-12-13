from __future__ import annotations

import re
from collections.abc import Iterable

from tfstride.models import NormalizedResource
from tfstride.providers.azure.iam_assignment_posture import (
    build_azure_privileged_access_posture,
    serialize_privileged_access_posture,
)
from tfstride.providers.azure.resource_facts import AzureResourceFacts, azure_facts
from tfstride.providers.azure.resource_index import AzureDecorationContext
from tfstride.providers.azure.resource_types import (
    AZURE_APP_SERVICE_RESOURCE_TYPES,
    AZURE_COMPUTE_RESOURCE_TYPES,
    AzureResourceType,
)
from tfstride.providers.azure.role_assignment_unknowns import UNKNOWN_INPUTS_KEY, role_assignment_unknown_inputs
from tfstride.providers.resource_reference_index import (
    ResourceReferenceIndex,
    build_resource_reference_index,
)

_AZURE_WORKLOAD_RESOURCE_TYPES = AZURE_COMPUTE_RESOURCE_TYPES | AZURE_APP_SERVICE_RESOURCE_TYPES

_BROAD_BUILT_IN_ROLE_NAMES = frozenset(
    {
        "contributor",
        "key vault administrator",
        "key vault data access administrator",
        "owner",
        "storage account contributor",
        "storage blob data owner",
        "user access administrator",
    }
)
_SENSITIVE_SCOPE_RESOURCE_TYPES = frozenset(
    {
        AzureResourceType.KEY_VAULT,
        AzureResourceType.KEY_VAULT_CERTIFICATE,
        AzureResourceType.KEY_VAULT_KEY,
        AzureResourceType.KEY_VAULT_SECRET,
        AzureResourceType.STORAGE_ACCOUNT,
        AzureResourceType.STORAGE_CONTAINER,
    }
)
_SUBSCRIPTION_SCOPE_PATTERN = re.compile(r"^/subscriptions/[^/]+/?$", re.IGNORECASE)
_RESOURCE_GROUP_SCOPE_PATTERN = re.compile(r"^/subscriptions/[^/]+/resourcegroups/[^/]+/?$", re.IGNORECASE)


class DecorateManagedIdentityRoleAssignmentsStage:
    name = "decorate_managed_identity_role_assignments"

    def apply(self, resources: list[NormalizedResource], context: AzureDecorationContext) -> None:
        principal_index = _managed_identities_by_principal_id(resources)
        role_definition_index = _custom_role_definitions_by_reference(resources)
        for role_assignment in resources:
            if role_assignment.resource_type != AzureResourceType.ROLE_ASSIGNMENT:
                continue
            self._decorate_role_assignment(role_assignment, context, principal_index, role_definition_index)

    def _decorate_role_assignment(
        self,
        role_assignment: NormalizedResource,
        context: AzureDecorationContext,
        principal_index: ResourceReferenceIndex,
        role_definition_index: ResourceReferenceIndex,
    ) -> None:
        facts = azure_facts(role_assignment)
        scope = facts.role_assignment_scope
        target_resource = context.index.resolve(scope, source=role_assignment)
        if (
            target_resource is not None
            and target_resource.resource_type == AzureResourceType.STORAGE_CONTAINER
            and not _native_arm_scope(scope)
            and facts.role_assignment_target_resource_address != target_resource.address
        ):
            target_resource = None
        if target_resource is None and facts.role_assignment_target_resource_address:
            target_resource = context.index.resources_by_address.get(facts.role_assignment_target_resource_address)
        scope_kind = _classify_scope(scope)
        if scope_kind is None and target_resource is not None:
            scope_kind = "resource"

        role_definition = _resolved_role_definition(facts, context)
        if role_definition is None:
            role_definition = _resolve_custom_role_definition(
                facts.role_definition_id,
                role_definition_index,
            )
        if role_definition is not None:
            facts.set_resolved_role_definition_address(role_definition.address)
        elif _looks_like_role_definition_reference(facts.role_definition_id):
            facts.add_unresolved_resource_reference("role_definition", facts.role_definition_id)
        breadth_signals = _breadth_signals(
            role_definition_name=facts.role_definition_name,
            scope_kind=scope_kind,
            target_resource=target_resource,
            role_definition=role_definition,
        )
        breadth_mitigations = _custom_role_breadth_mitigations(role_definition)
        facts.set_role_assignment_scope_context(
            scope_kind=scope_kind,
            breadth_signals=breadth_signals,
            breadth_mitigations=breadth_mitigations,
            target_resource_address=target_resource.address if target_resource else None,
            target_resource_type=target_resource.resource_type if target_resource else None,
        )
        facts.set_key_vault_role_assignments(
            [
                _role_assignment_record(
                    role_assignment,
                    scope_kind=scope_kind,
                    breadth_signals=breadth_signals,
                    target_resource=target_resource,
                    role_definition=role_definition,
                )
            ]
        )

        # A symbolically resolved principal names the identity even when both principal
        # ids are only known after apply, which is the normal first-apply case.
        identity = _resolved_managed_identity(facts, context)
        if identity is None:
            identity = principal_index.unique_candidate(facts.principal_id)
        privileged_posture = build_azure_privileged_access_posture(
            role_assignment,
            scope_kind=scope_kind,
            breadth_signals=breadth_signals,
            target_resource=target_resource,
            role_definition=role_definition,
            principal=identity,
        )
        privileged_grants = serialize_privileged_access_posture(privileged_posture)
        facts.set_privileged_access_grants(privileged_grants)
        facts.extend_iam_assignment_posture_uncertainties(privileged_posture.unresolved_assignments)

        if identity is None:
            return

        facts.set_resolved_managed_identity_address(identity.address)
        identity_facts = azure_facts(identity)
        identity_facts.add_managed_identity_role_assignment(
            _role_assignment_record(
                role_assignment,
                scope_kind=scope_kind,
                breadth_signals=breadth_signals,
                target_resource=target_resource,
                role_definition=role_definition,
            )
        )
        identity_facts.add_privileged_access_grants(privileged_grants)
        identity_facts.extend_iam_assignment_posture_uncertainties(privileged_posture.unresolved_assignments)


def _resolved_role_definition(
    facts: AzureResourceFacts,
    context: AzureDecorationContext,
) -> NormalizedResource | None:
    address = facts.resolved_role_definition_address
    candidate = context.index.resources_by_address.get(address or "")
    if candidate is None or candidate.resource_type != AzureResourceType.ROLE_DEFINITION:
        return None
    return candidate


def _resolved_managed_identity(
    facts: AzureResourceFacts,
    context: AzureDecorationContext,
) -> NormalizedResource | None:
    address = facts.resolved_managed_identity_address
    candidate = context.index.resources_by_address.get(address or "")
    if candidate is None:
        return None
    candidate_facts = azure_facts(candidate)
    if candidate.resource_type == AzureResourceType.USER_ASSIGNED_IDENTITY:
        return candidate
    if candidate.resource_type in _AZURE_WORKLOAD_RESOURCE_TYPES and candidate_facts.has_system_assigned_identity:
        return candidate
    return None


def _managed_identities_by_principal_id(
    resources: Iterable[NormalizedResource],
) -> ResourceReferenceIndex:
    return build_resource_reference_index(
        resources,
        references_for_resource=_managed_identity_principal_references,
        reference_key=_principal_key,
    )


def _managed_identity_principal_references(resource: NormalizedResource) -> tuple[str, ...]:
    facts = azure_facts(resource)
    if resource.resource_type == AzureResourceType.USER_ASSIGNED_IDENTITY:
        principal_id = facts.principal_id
    elif resource.resource_type in _AZURE_WORKLOAD_RESOURCE_TYPES and facts.has_system_assigned_identity:
        principal_id = facts.principal_id
    else:
        return ()
    return (principal_id,) if principal_id else ()


def _classify_scope(scope: str | None) -> str | None:
    if not scope:
        return None
    normalized = scope.strip().lower()
    if _SUBSCRIPTION_SCOPE_PATTERN.fullmatch(normalized):
        return "subscription"
    if _RESOURCE_GROUP_SCOPE_PATTERN.fullmatch(normalized) or normalized.startswith("azurerm_resource_group."):
        return "resource_group"
    return "resource"


def _native_arm_scope(scope: str | None) -> bool:
    if not scope:
        return False
    return scope.strip().casefold().startswith(("/subscriptions/", "/providers/"))


def _breadth_signals(
    *,
    role_definition_name: str | None,
    scope_kind: str | None,
    target_resource: NormalizedResource | None,
    role_definition: NormalizedResource | None,
) -> list[str]:
    signals: list[str] = []
    if scope_kind == "subscription":
        signals.append("subscription_scope")
    elif scope_kind == "resource_group":
        signals.append("resource_group_scope")
    if _is_broad_builtin_role(role_definition_name):
        signals.append("broad_builtin_role")
    if target_resource is not None and target_resource.resource_type in _SENSITIVE_SCOPE_RESOURCE_TYPES:
        signals.append("sensitive_resource_scope")
    if role_definition is not None:
        signals.extend(azure_facts(role_definition).role_definition_breadth_signals)
    return list(dict.fromkeys(signals))


def _is_broad_builtin_role(role_definition_name: str | None) -> bool:
    if not role_definition_name:
        return False
    return role_definition_name.strip().lower() in _BROAD_BUILT_IN_ROLE_NAMES


def _role_assignment_record(
    role_assignment: NormalizedResource,
    *,
    scope_kind: str | None,
    breadth_signals: list[str],
    target_resource: NormalizedResource | None,
    role_definition: NormalizedResource | None,
) -> dict[str, object]:
    facts = azure_facts(role_assignment)
    record: dict[str, object] = {
        "source": role_assignment.address,
        "scope": facts.role_assignment_scope,
        "role_definition_name": facts.role_definition_name,
        "role_definition_id": facts.role_definition_id,
        "principal_id": facts.principal_id,
        "principal_type": facts.principal_type,
        "scope_kind": scope_kind,
        "target_resource_address": target_resource.address if target_resource else None,
        "target_resource_type": target_resource.resource_type if target_resource else None,
        "breadth_signals": list(breadth_signals),
    }
    unknown_inputs = role_assignment_unknown_inputs(role_assignment)
    if unknown_inputs:
        record[UNKNOWN_INPUTS_KEY] = unknown_inputs
    if facts.resolved_managed_identity_address:
        record["resolved_managed_identity_address"] = facts.resolved_managed_identity_address
    if facts.resolved_role_definition_address:
        record["resolved_role_definition_address"] = facts.resolved_role_definition_address
    if facts.role_assignment_breadth_mitigations:
        record["breadth_mitigations"] = facts.role_assignment_breadth_mitigations
    if role_definition is not None:
        role_definition_facts = azure_facts(role_definition)
        record["role_definition_breadth_signals"] = role_definition_facts.role_definition_breadth_signals
        if role_definition_facts.role_definition_breadth_mitigations:
            record["role_definition_breadth_mitigations"] = role_definition_facts.role_definition_breadth_mitigations
    return record


def _custom_role_breadth_mitigations(role_definition: NormalizedResource | None) -> list[str]:
    if role_definition is None:
        return []
    return azure_facts(role_definition).role_definition_breadth_mitigations


def _custom_role_definitions_by_reference(
    resources: Iterable[NormalizedResource],
) -> ResourceReferenceIndex:
    return build_resource_reference_index(
        (resource for resource in resources if resource.resource_type == AzureResourceType.ROLE_DEFINITION),
        references_for_resource=_role_definition_references,
        reference_key=_role_definition_reference_key,
    )


def _resolve_custom_role_definition(
    reference: str | None,
    definitions: ResourceReferenceIndex,
) -> NormalizedResource | None:
    return definitions.unique_candidate(reference)


def _role_definition_references(role_definition: NormalizedResource) -> tuple[str, ...]:
    facts = azure_facts(role_definition)
    references = [
        role_definition.address,
        f"{role_definition.address}.id",
        f"{role_definition.address}.role_definition_id",
        f"{role_definition.address}.role_definition_resource_id",
        role_definition.identifier,
        facts.role_definition_id,
    ]
    return tuple(reference for reference in references if reference)


def _looks_like_role_definition_reference(reference: str | None) -> bool:
    if not reference:
        return False
    normalized = reference.strip().lower()
    return normalized.startswith("azurerm_role_definition.")


def _role_definition_reference_key(reference: str | None) -> str:
    if not reference:
        return ""
    text = reference.strip().lower()
    if text.startswith("${") and text.endswith("}"):
        text = text[2:-1].strip()
    for suffix in (".role_definition_resource_id", ".role_definition_id", ".id"):
        if text.endswith(suffix):
            return text[: -len(suffix)]
    return text


def _principal_key(principal_id: str) -> str:
    return principal_id.strip().lower()
