from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from tfstride.analysis.finding_factory import FindingFactory
from tfstride.analysis.finding_helpers import (
    build_severity_reasoning,
    collect_evidence,
    dedupe_addresses,
    evidence_item,
)
from tfstride.analysis.rule_definitions import RuleEvaluationContext
from tfstride.analysis.undecided import fail_closed_or_undecided, unknown_input_evidence
from tfstride.identity import PrivilegedAccessGrant
from tfstride.models import BoundaryType, EvidenceItem, Finding
from tfstride.providers.azure.app_service_ingress_helpers import app_service_ingress
from tfstride.providers.azure.app_service_key_vault_rules import (
    app_service_key_vault_paths_for_assignments,
    key_vault_access_path_evidence,
)
from tfstride.providers.azure.resource_facts import azure_facts
from tfstride.providers.azure.resource_types import (
    AZURE_APP_SERVICE_RESOURCE_TYPES,
    AZURE_COMPUTE_RESOURCE_TYPES,
    AzureResourceType,
)
from tfstride.providers.azure.resource_utils import azure_reference_key, azure_resource_references
from tfstride.providers.azure.role_assignment_unknowns import (
    record_role_unknown,
    record_scope_unknown,
    record_unknown_inputs,
    records_unknown_inputs,
    unresolved_principal_inputs,
)
from tfstride.providers.coercion import dedupe_strings
from tfstride.providers.resource_reference_index import (
    ResourceReferenceIndex,
    build_resource_reference_index,
)

_UNKNOWN_GRANT_RATIONALE = (
    " The role or scope of at least one grant is only known after apply, so it is "
    "evaluated at its most permissive value; review the resolved values after apply."
)
_AZURE_WORKLOAD_RESOURCE_TYPES = tuple(sorted(AZURE_COMPUTE_RESOURCE_TYPES | AZURE_APP_SERVICE_RESOURCE_TYPES))


class AzureManagedIdentityRuleDetectors:
    def __init__(self, finding_factory: FindingFactory) -> None:
        self._finding_factory = finding_factory

    def detect_broad_rbac(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        if context.inventory.provider != "azure":
            return []

        findings: list[Finding] = []
        for identity in _managed_identity_resources(context.inventory):
            facts = azure_facts(identity)
            assignments = [
                assignment
                for assignment in facts.managed_identity_role_assignments
                if _is_broad_managed_identity_assignment(assignment)
            ]
            unknown_inputs: list[str] = []
            if not assignments:
                # Established broad grants decide the finding. Otherwise a grant whose role
                # or scope is only known after apply is evaluated at its broadest value.
                assignments = [
                    assignment
                    for assignment in facts.managed_identity_role_assignments
                    if _may_be_broad_managed_identity_assignment(assignment)
                ]
                unknown_inputs = records_unknown_inputs(assignments)
            if not assignments:
                continue
            signals = _assignment_breadth_signals(assignments)
            worst_case_signals = _worst_case_breadth_signals(assignments) if unknown_inputs else signals
            key_vault_paths = app_service_key_vault_paths_for_assignments(
                context.inventory,
                identity.address,
                assignments,
            )
            severity_reasoning = build_severity_reasoning(
                internet_exposure=False,
                privilege_breadth=3 if "broad_builtin_role" in worst_case_signals else 2,
                data_sensitivity=2 if "sensitive_resource_scope" in worst_case_signals else 1,
                lateral_movement=1,
                blast_radius=2 if "subscription_scope" in worst_case_signals else 1,
            )
            finding = self._finding_factory.build(
                rule_id=rule_id,
                severity=severity_reasoning.severity,
                affected_resources=dedupe_addresses(
                    [
                        identity.address,
                        *_path_values(key_vault_paths, "workload_address"),
                        *_assignment_values(assignments, "source"),
                        *_assignment_values(assignments, "target_resource_address"),
                        *_path_values(key_vault_paths, "key_vault_address"),
                        *_path_values(key_vault_paths, "secret_resource_address"),
                    ]
                ),
                trust_boundary_id=None,
                rationale=(
                    f"{identity.display_name} has Azure role assignments with broad scope or high-impact "
                    "built-in roles. These grants expand what the managed identity can do if the workload "
                    "or deployment path using it is compromised." + (_UNKNOWN_GRANT_RATIONALE if unknown_inputs else "")
                ),
                evidence=collect_evidence(
                    evidence_item("managed_identity", _managed_identity_evidence(identity)),
                    evidence_item("role_assignments", _describe_role_assignments(assignments)),
                    evidence_item("breadth_signals", signals),
                    evidence_item(
                        "app_service_key_vault_access_paths",
                        key_vault_access_path_evidence(key_vault_paths),
                    ),
                    evidence_item(
                        "privileged_access",
                        _privileged_access_evidence(facts.privileged_access_grants),
                    ),
                    evidence_item(
                        "privilege_categories",
                        _privileged_access_categories(facts.privileged_access_grants),
                    ),
                    unknown_input_evidence(unknown_inputs),
                ),
                severity_reasoning=severity_reasoning,
            )
            if not unknown_inputs:
                findings.append(finding)
                continue
            decided = fail_closed_or_undecided(
                context,
                rule_id=rule_id,
                worst_case=severity_reasoning,
                affected_resources=finding.affected_resources,
                unknown_inputs=unknown_inputs,
                build_finding=lambda finding=finding: finding,
            )
            if decided is not None:
                findings.append(decided)
        _record_unresolved_principals(context, rule_id, _may_be_broad_with_established_principal)
        return findings

    def detect_public_workload_sensitive_resource_access(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        if context.inventory.provider != "azure":
            return []

        inventory = context.inventory
        public_workloads_by_identity = _public_workloads_by_identity_address(context)
        key_vault_paths_by_identity = _public_app_service_key_vault_paths_by_identity(context)
        findings: list[Finding] = []
        for identity in _managed_identity_resources(inventory):
            public_workloads = public_workloads_by_identity.get(identity.address, [])
            if not public_workloads:
                continue
            key_vault_paths = key_vault_paths_by_identity.get(identity.address, [])
            linked = azure_facts(identity).managed_identity_role_assignments
            assignments = [
                assignment for assignment in linked if _assignment_grants_sensitive_resource_access(assignment)
            ]
            if not any(workload.resource_type in AZURE_COMPUTE_RESOURCE_TYPES for workload in public_workloads):
                linked = [
                    assignment
                    for assignment in linked
                    if not _assignment_targets_key_vault_resource(assignment, inventory)
                ]
                assignments = [assignment for assignment in assignments if assignment in linked]
            unknown_inputs: list[str] = []
            if not assignments and not key_vault_paths:
                # Established paths decide the finding. Otherwise a grant whose role or
                # scope is only known after apply is evaluated at its most permissive value.
                assignments = [assignment for assignment in linked if _may_grant_sensitive_resource_access(assignment)]
                unknown_inputs = records_unknown_inputs(assignments)
            if not assignments and not key_vault_paths:
                continue

            boundary = _first_public_workload_boundary(public_workloads, context)
            broad_privilege = (
                "broad_builtin_role" in _assignment_breadth_signals(assignments)
                or any(record_role_unknown(assignment) for assignment in assignments)
                or any(_key_vault_path_has_broad_privilege(path) for path in key_vault_paths)
            )
            severity_reasoning = build_severity_reasoning(
                internet_exposure=True,
                privilege_breadth=3 if broad_privilege else 2,
                data_sensitivity=2,
                lateral_movement=1,
                blast_radius=2,
            )
            finding = self._finding_factory.build(
                rule_id=rule_id,
                severity=severity_reasoning.severity,
                affected_resources=dedupe_addresses(
                    [
                        *(workload.address for workload in public_workloads),
                        *([] if identity in public_workloads else [identity.address]),
                        *_assignment_values(assignments, "source"),
                        *_assignment_values(assignments, "target_resource_address"),
                        *_path_values(key_vault_paths, "grant_source_address"),
                        *_path_values(key_vault_paths, "key_vault_address"),
                        *_path_values(key_vault_paths, "secret_resource_address"),
                    ]
                ),
                trust_boundary_id=boundary.identifier if boundary else None,
                rationale=_public_sensitive_path_rationale(
                    identity.display_name,
                    has_exact_key_vault_paths=bool(key_vault_paths),
                    has_sensitive_assignments=bool(assignments),
                )
                + (_UNKNOWN_GRANT_RATIONALE if unknown_inputs else ""),
                evidence=collect_evidence(
                    evidence_item("public_workloads", _public_workload_evidence(public_workloads)),
                    *_app_workload_ingress_evidence(public_workloads, context),
                    evidence_item("managed_identity", _managed_identity_evidence(identity)),
                    evidence_item("sensitive_resource_assignments", _describe_role_assignments(assignments)),
                    evidence_item(
                        "app_service_key_vault_access_paths",
                        key_vault_access_path_evidence(key_vault_paths),
                    ),
                    unknown_input_evidence(unknown_inputs),
                ),
                severity_reasoning=severity_reasoning,
            )
            if not unknown_inputs:
                findings.append(finding)
                continue
            decided = fail_closed_or_undecided(
                context,
                rule_id=rule_id,
                worst_case=severity_reasoning,
                affected_resources=finding.affected_resources,
                unknown_inputs=unknown_inputs,
                build_finding=lambda finding=finding: finding,
            )
            if decided is not None:
                findings.append(decided)
        if public_workloads_by_identity:
            _record_unresolved_principals(context, rule_id, _may_grant_sensitive_with_established_principal)
        return findings


def _public_app_service_key_vault_paths_by_identity(
    context: RuleEvaluationContext,
) -> dict[str, list[Mapping[str, Any]]]:
    inventory = context.inventory
    paths_by_identity: dict[str, list[Mapping[str, Any]]] = {}
    for workload in inventory.by_type(*AZURE_APP_SERVICE_RESOURCE_TYPES):
        if not _is_public_workload(workload, context):
            continue
        for path in azure_facts(workload).app_service_key_vault_access_paths:
            if not _is_exact_app_service_key_vault_path(path, workload.address):
                continue
            identity_address = str(path["identity_address"])
            paths_by_identity.setdefault(identity_address, []).append(path)
    return paths_by_identity


def _is_exact_app_service_key_vault_path(path: Mapping[str, Any], workload_address: str) -> bool:
    if path.get("workload_address") != workload_address:
        return False
    if path.get("access_state") != "granted":
        return False
    if path.get("secret_target_resolution") not in {"resolved_in_plan", "exact_secret_uri"}:
        return False
    if not all(
        isinstance(path.get(key), str) and bool(path.get(key))
        for key in (
            "identity_address",
            "principal_id",
            "key_vault_address",
            "grant_source_address",
            "grant_kind",
            "grant_scope_type",
            "grant_scope",
        )
    ):
        return False
    if not path.get("secret_resource_address") and not path.get("secret_versionless_uri"):
        return False
    if path.get("grant_kind") == "access_policy":
        permissions = _normalized_path_strings(path.get("secret_permissions"))
        return bool(permissions & {"get", "all", "*"}) and path.get("condition_state") == "not_configured"
    if path.get("grant_kind") != "rbac":
        return False
    if not path.get("role_definition_name") and not path.get("role_definition_id"):
        return False
    return path.get("condition_state") == "not_configured"


def _normalized_path_strings(value: object) -> set[str]:
    if not isinstance(value, (list, tuple, set, frozenset)):
        return set()
    return {str(item).strip().lower() for item in value if str(item).strip()}


def _assignment_targets_key_vault_resource(assignment: Mapping[str, Any], inventory) -> bool:
    target_address = assignment.get("target_resource_address")
    if not isinstance(target_address, str):
        return False
    target = inventory.get_by_address(target_address)
    return target is not None and target.resource_type in {
        AzureResourceType.KEY_VAULT,
        AzureResourceType.KEY_VAULT_SECRET,
        AzureResourceType.KEY_VAULT_KEY,
        AzureResourceType.KEY_VAULT_CERTIFICATE,
    }


def _key_vault_path_has_broad_privilege(path: Mapping[str, Any]) -> bool:
    if path.get("grant_scope_type") in {"subscription", "resource_group"}:
        return True
    return str(path.get("role_definition_name") or "").strip().lower() in {
        "contributor",
        "key vault administrator",
        "key vault data access administrator",
        "key vault secrets officer",
        "owner",
    }


def _public_sensitive_path_rationale(
    identity_display_name: str,
    *,
    has_exact_key_vault_paths: bool,
    has_sensitive_assignments: bool,
) -> str:
    if has_exact_key_vault_paths and has_sensitive_assignments:
        return (
            f"{identity_display_name} is usable by an internet-exposed Azure workload and has both an exact "
            "App Service Key Vault secret access path and deterministic assignments to other sensitive Azure "
            "resources. Abuse of the workload identity can therefore cross directly into sensitive data planes."
        )
    if has_exact_key_vault_paths:
        return (
            f"{identity_display_name} is usable by an internet-exposed App Service or Function App, and an exact "
            "Key Vault reference resolves through the modeled identity and an unconditional authorization grant "
            "to a specific vault secret. Abuse of the public workload identity can therefore reach that secret."
        )
    return (
        f"{identity_display_name} is usable by an internet-exposed Azure workload and has a deterministic role "
        "assignment to a sensitive Azure resource. This creates a clear public workload to sensitive resource "
        "path if the workload identity is abused."
    )


def _managed_identity_resources(inventory) -> list[Any]:
    return inventory.by_type(*_AZURE_WORKLOAD_RESOURCE_TYPES, AzureResourceType.USER_ASSIGNED_IDENTITY)


def _is_broad_managed_identity_assignment(assignment: Mapping[str, Any]) -> bool:
    if not _assignment_has_known_role_and_principal(assignment):
        return False
    return bool(
        _assignment_breadth_signal_set(assignment)
        & {"broad_builtin_role", "subscription_scope", "resource_group_scope"}
    )


def _assignment_grants_sensitive_resource_access(assignment: Mapping[str, Any]) -> bool:
    if not _assignment_has_known_role_and_principal(assignment):
        return False
    if "sensitive_resource_scope" not in _assignment_breadth_signal_set(assignment):
        return False
    return _role_name(assignment) in _SENSITIVE_RESOURCE_ACCESS_ROLE_NAMES


def _may_be_broad_managed_identity_assignment(assignment: Mapping[str, Any]) -> bool:
    # An unknown role may be a broad built-in role, and an unknown scope may be the
    # subscription, so either one leaves the grant possibly broad.
    return record_role_unknown(assignment) or record_scope_unknown(assignment)


def _may_grant_sensitive_resource_access(assignment: Mapping[str, Any]) -> bool:
    if not record_unknown_inputs(assignment):
        return False
    role_may_match = record_role_unknown(assignment) or _role_name(assignment) in _SENSITIVE_RESOURCE_ACCESS_ROLE_NAMES
    scope_may_match = record_scope_unknown(assignment) or (
        "sensitive_resource_scope" in _assignment_breadth_signal_set(assignment)
    )
    return role_may_match and scope_may_match


def _worst_case_breadth_signals(assignments: list[Mapping[str, Any]]) -> list[str]:
    signals = _assignment_breadth_signals(assignments)
    if any(record_role_unknown(assignment) for assignment in assignments):
        signals.append("broad_builtin_role")
    if any(record_scope_unknown(assignment) for assignment in assignments):
        signals.extend(("subscription_scope", "sensitive_resource_scope"))
    return dedupe_strings(signals)


def _record_unresolved_principals(
    context: RuleEvaluationContext,
    rule_id: str,
    may_match: Callable[[Mapping[str, Any]], bool],
) -> None:
    """Observe assignments whose principal is unknown and names no identity in the plan.

    These rules report per managed identity. Without a principal there is no identity
    to report against, so the rule is undecided for the assignment rather than failed
    closed. A principal referenced from an identity in this plan resolves symbolically
    and is evaluated normally.
    """
    inventory = context.inventory
    if not _managed_identity_resources(inventory):
        return
    for assignment in inventory.by_type(AzureResourceType.ROLE_ASSIGNMENT):
        principal_inputs = unresolved_principal_inputs(assignment)
        if not principal_inputs:
            continue
        records = azure_facts(assignment).key_vault_role_assignments
        # Evaluate the known role and scope as if the principal were an identity here.
        record = {**(records[0] if records else {}), "principal_id": principal_inputs[0]}
        if not may_match(record):
            continue
        context.undecided.record(
            rule_id=rule_id,
            affected_resources=[assignment.address],
            unknown_inputs=[*principal_inputs, *record_unknown_inputs(record)],
        )


def _may_be_broad_with_established_principal(assignment: Mapping[str, Any]) -> bool:
    return _is_broad_managed_identity_assignment(assignment) or _may_be_broad_managed_identity_assignment(assignment)


def _may_grant_sensitive_with_established_principal(assignment: Mapping[str, Any]) -> bool:
    return _assignment_grants_sensitive_resource_access(assignment) or _may_grant_sensitive_resource_access(assignment)


def _assignment_has_known_role_and_principal(assignment: Mapping[str, Any]) -> bool:
    principal_established = assignment.get("principal_id") or assignment.get("resolved_managed_identity_address")
    return bool(
        principal_established and (assignment.get("role_definition_name") or assignment.get("role_definition_id"))
    )


def _assignment_breadth_signal_set(assignment: Mapping[str, Any]) -> set[str]:
    return {str(signal) for signal in assignment.get("breadth_signals", []) if signal}


def _assignment_breadth_signals(assignments: list[Mapping[str, Any]]) -> list[str]:
    return dedupe_strings(
        signal for assignment in assignments for signal in assignment.get("breadth_signals", []) if signal
    )


def _assignment_values(assignments: list[Mapping[str, Any]], key: str) -> list[str]:
    return dedupe_strings(str(assignment[key]) for assignment in assignments if assignment.get(key))


def _path_values(paths: list[Mapping[str, Any]], key: str) -> list[str]:
    return dedupe_strings(str(path[key]) for path in paths if path.get(key))


def _describe_role_assignments(assignments: list[Mapping[str, Any]]) -> list[str]:
    return [
        "; ".join(
            part
            for part in (
                f"source={assignment.get('source')}",
                f"role={assignment.get('role_definition_name') or assignment.get('role_definition_id')}",
                f"scope={assignment.get('scope')}",
                f"scope_kind={assignment.get('scope_kind')}",
                f"target={assignment.get('target_resource_address')}",
                f"signals={','.join(str(signal) for signal in assignment.get('breadth_signals', []))}",
            )
            if part and not part.endswith("=None") and not part.endswith("=")
        )
        for assignment in assignments
    ]


def _managed_identity_evidence(identity) -> list[str]:
    facts = azure_facts(identity)
    return [
        value
        for value in (
            f"address={identity.address}",
            f"identity_type={facts.identity_type}" if facts.identity_type else None,
            f"principal_id={facts.principal_id}" if facts.principal_id else None,
            f"client_id={facts.client_id}" if facts.client_id else None,
        )
        if value
    ]


def _privileged_access_evidence(grants: tuple[PrivilegedAccessGrant, ...]) -> list[str]:
    values: list[str] = []
    for index, grant in enumerate(grants, start=1):
        categories = ",".join(category.value for category in grant.privilege_categories)
        values.append(
            "; ".join(
                part
                for part in (
                    f"grant_{index}=role={grant.role_name or grant.role_id}",
                    f"categories={categories}",
                    f"scope_kind={grant.assignment_scope.scope_kind.value}",
                    f"confidence={grant.confidence.value}",
                )
                if part and not part.endswith("=None") and not part.endswith("=")
            )
        )
    return values


def _privileged_access_categories(grants: tuple[PrivilegedAccessGrant, ...]) -> list[str]:
    return dedupe_strings(category.value for grant in grants for category in grant.privilege_categories)


def _public_workloads_by_identity_address(context: RuleEvaluationContext) -> dict[str, list[Any]]:
    inventory = context.inventory
    identity_by_reference = _identity_resources_by_reference(inventory)
    public_workloads_by_identity: dict[str, list[Any]] = {}
    for workload in inventory.by_type(*_AZURE_WORKLOAD_RESOURCE_TYPES):
        if not _is_public_workload(workload, context):
            continue
        facts = azure_facts(workload)
        # A system-assigned identity is the workload itself, even before its principal id
        # is known after apply.
        if facts.has_system_assigned_identity:
            public_workloads_by_identity.setdefault(workload.address, []).append(workload)
        for reference in facts.attached_identity_references:
            identity = identity_by_reference.unique_candidate(reference)
            if identity is None:
                continue
            _append_unique_resource(public_workloads_by_identity.setdefault(identity.address, []), workload)
    return public_workloads_by_identity


def _identity_resources_by_reference(inventory) -> ResourceReferenceIndex:
    return build_resource_reference_index(
        inventory.by_type(AzureResourceType.USER_ASSIGNED_IDENTITY),
        references_for_resource=azure_resource_references,
        reference_key=azure_reference_key,
    )


def _is_public_workload(workload: Any, context: RuleEvaluationContext) -> bool:
    if workload.resource_type in AZURE_COMPUTE_RESOURCE_TYPES:
        return bool(workload.public_exposure)
    if workload.resource_type in AZURE_APP_SERVICE_RESOURCE_TYPES:
        return app_service_ingress(workload, context).is_public
    return False


def _append_unique_resource(resources: list[Any], resource: Any) -> None:
    if all(existing.address != resource.address for existing in resources):
        resources.append(resource)


def _app_workload_ingress_evidence(workloads: list[Any], context: RuleEvaluationContext) -> list[EvidenceItem]:
    values_by_key: dict[str, list[str]] = {}
    for workload in workloads:
        if workload.resource_type in AZURE_APP_SERVICE_RESOURCE_TYPES:
            for item in app_service_ingress(workload, context).evidence:
                values_by_key.setdefault(item.key, []).extend(item.values)
    return [EvidenceItem(key=key, values=values) for key, values in values_by_key.items()]


def _public_workload_evidence(workloads: list[Any]) -> list[str]:
    return [
        "; ".join(
            part
            for part in (
                f"address={workload.address}",
                "public_exposure=true" if workload.public_exposure else None,
                "public_network_access_enabled=true"
                if azure_facts(workload).public_network_access_enabled is True
                else None,
                f"public_exposure_reasons={','.join(workload.public_exposure_reasons)}"
                if workload.public_exposure_reasons
                else None,
            )
            if part
        )
        for workload in workloads
    ]


def _first_public_workload_boundary(public_workloads: list[Any], context: RuleEvaluationContext):
    for workload in public_workloads:
        boundary = context.boundary_index.get((BoundaryType.INTERNET_TO_SERVICE, "internet", workload.address))
        if boundary is not None:
            return boundary
    return None


def _role_name(assignment: Mapping[str, Any]) -> str:
    return str(assignment.get("role_definition_name") or "").strip().lower()


_SENSITIVE_RESOURCE_ACCESS_ROLE_NAMES = frozenset(
    {
        "contributor",
        "key vault administrator",
        "key vault certificates officer",
        "key vault crypto officer",
        "key vault data access administrator",
        "key vault secrets officer",
        "owner",
        "storage account contributor",
        "storage blob data contributor",
        "storage blob data owner",
    }
)
