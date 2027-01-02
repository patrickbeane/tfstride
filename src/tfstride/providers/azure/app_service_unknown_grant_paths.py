"""Public App Service paths whose only open link is a role assignment known after apply.

The App Service path rules prove each path from a role assignment that grants the
workload's managed identity an operation on an exact target. When the assignment's
role or scope is only known after apply, the authority model cannot prove the grant,
no path is recorded, and the rule used to go quiet. This wrapper applies the
unknown-input policy instead. The wrapped detector runs first, and an app named by one
of its findings is decided. For every other public App Service, an assignment linked
to one of its identities whose role or scope is unknown counts when the family's own
authority model says it could still grant the rule's operations on a target: a known
role that cannot, or a known scope that excludes the target, rules it out.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from tfstride.analysis.finding_factory import FindingFactory
from tfstride.analysis.finding_helpers import (
    build_severity_reasoning,
    collect_evidence,
    dedupe_addresses,
    evidence_item,
)
from tfstride.analysis.rule_definitions import RuleDetector, RuleEvaluationContext
from tfstride.analysis.undecided import fail_closed_or_undecided, unknown_input_evidence
from tfstride.models import (
    BoundaryType,
    Finding,
    NormalizedResource,
    ResourceInventory,
    SeverityReasoning,
    TerraformReferenceResolutionState,
)
from tfstride.providers.azure.app_service_ingress_helpers import app_service_ingress
from tfstride.providers.azure.arm_control_plane_authorization import model_arm_control_plane_action_authority
from tfstride.providers.azure.arm_scope import resource_arm_id
from tfstride.providers.azure.blob_operation_authority import blob_data_grant, evaluate_blob_operation_authority
from tfstride.providers.azure.resource_decoration.key_vault_key_authorization import (
    rbac_assignment_may_grant_key_operations,
)
from tfstride.providers.azure.resource_decoration.key_vault_secret_authorization import (
    rbac_assignment_may_grant_secret_operations,
)
from tfstride.providers.azure.resource_decoration.workload_identities import workload_managed_identities
from tfstride.providers.azure.resource_facts import azure_facts
from tfstride.providers.azure.resource_index import AzureDecorationContext, AzureResourceIndexBuilder
from tfstride.providers.azure.resource_types import AZURE_APP_SERVICE_RESOURCE_TYPES, AzureResourceType
from tfstride.providers.azure.role_assignment_unknowns import role_assignment_unknown_inputs
from tfstride.providers.coercion import dedupe_strings

# (assignment, target, identity principal id, decoration context) -> may the assignment grant?
GrantEvaluator = Callable[[NormalizedResource, NormalizedResource, str, AzureDecorationContext], bool]

_ARM_UNDECIDED_REASONS = frozenset({"assignment_scope_unresolved", "role_actions_unresolved"})


def arm_actions(actions_by_target_type: Mapping[str, tuple[str, ...]]) -> GrantEvaluator:
    def evaluate(
        assignment: NormalizedResource,
        target: NormalizedResource,
        principal_id: str,
        context: AzureDecorationContext,
    ) -> bool:
        target_id = resource_arm_id(target)
        actions = actions_by_target_type.get(target.resource_type)
        if target_id is None or not actions:
            return False
        result = model_arm_control_plane_action_authority(
            assignment, context, principal_id=principal_id, target_arm_id=target_id, requested_actions=actions
        )
        # The ARM model rules out a known role without the action before it looks at scope.
        return result.state == "unknown" and result.reason_code in _ARM_UNDECIDED_REASONS

    return evaluate


def blob_access(access_classes: frozenset[str]) -> GrantEvaluator:
    def evaluate(
        assignment: NormalizedResource,
        target: NormalizedResource,
        principal_id: str,
        context: AzureDecorationContext,
    ) -> bool:
        result = evaluate_blob_operation_authority(assignment, target, context, principal_id=principal_id)
        if result.state != "unknown":
            return False
        # The Blob model reports an unknown scope before it checks the role, so check
        # that a known role could grant one of the rule's access classes.
        grant, uncertainty = blob_data_grant(assignment, context)
        if grant is None:
            return uncertainty is not None
        return bool(access_classes & set(grant.access_classes))

    return evaluate


def key_operations(operations: frozenset[str]) -> GrantEvaluator:
    def evaluate(
        assignment: NormalizedResource,
        target: NormalizedResource,
        principal_id: str,
        context: AzureDecorationContext,
    ) -> bool:
        del principal_id
        return rbac_assignment_may_grant_key_operations(assignment, target, context, operations)

    return evaluate


def secret_operations(operations: frozenset[str]) -> GrantEvaluator:
    def evaluate(
        assignment: NormalizedResource,
        target: NormalizedResource,
        principal_id: str,
        context: AzureDecorationContext,
    ) -> bool:
        del principal_id
        return rbac_assignment_may_grant_secret_operations(assignment, target, context, operations)

    return evaluate


@dataclass(frozen=True, slots=True)
class AppServicePathRuleSpec:
    """What a public App Service path rule's worst case is when a role assignment is unknown."""

    target_types: tuple[str, ...]
    operations: tuple[str, ...]
    evaluator: GrantEvaluator
    privilege_breadth: int
    data_sensitivity: int

    def worst_case(self, target_count: int) -> SeverityReasoning:
        return build_severity_reasoning(
            internet_exposure=True,
            privilege_breadth=self.privilege_breadth,
            data_sensitivity=self.data_sensitivity,
            lateral_movement=1,
            blast_radius=2 if target_count > 1 else 1,
        )


_STORAGE = (AzureResourceType.STORAGE_ACCOUNT, AzureResourceType.STORAGE_CONTAINER)
_CONTAINER_DELETE = "Microsoft.Storage/storageAccounts/blobServices/containers/delete"
_COSMOS_TOPOLOGY_ACTIONS = {
    AzureResourceType.COSMOSDB_ACCOUNT: ("Microsoft.DocumentDB/databaseAccounts/delete",),
    AzureResourceType.COSMOSDB_SQL_DATABASE: ("Microsoft.DocumentDB/databaseAccounts/sqlDatabases/delete",),
    AzureResourceType.COSMOSDB_SQL_CONTAINER: ("Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/delete",),
}
_SERVICE_BUS_TOPOLOGY_ACTIONS = {
    AzureResourceType.SERVICE_BUS_NAMESPACE: ("Microsoft.ServiceBus/namespaces/delete",),
    AzureResourceType.SERVICE_BUS_QUEUE: ("Microsoft.ServiceBus/namespaces/queues/delete",),
    AzureResourceType.SERVICE_BUS_TOPIC: ("Microsoft.ServiceBus/namespaces/topics/delete",),
    AzureResourceType.SERVICE_BUS_SUBSCRIPTION: ("Microsoft.ServiceBus/namespaces/topics/subscriptions/delete",),
}
_VAULT_DELEGATION_ACTIONS = ("Microsoft.Authorization/roleAssignments/write", "Microsoft.KeyVault/vaults/write")

# Worst-case parameters mirror the highest value each rule's own severity formula can take.
APP_SERVICE_PATH_RULE_SPECS: Mapping[str, AppServicePathRuleSpec] = {
    "azure-public-app-service-storage-mutation-access": AppServicePathRuleSpec(
        _STORAGE, ("blob write", "storage administration"), blob_access(frozenset({"write", "administrative"})), 2, 2
    ),
    "azure-public-app-service-storage-blob-disruption": AppServicePathRuleSpec(
        _STORAGE, ("blob delete",), blob_access(frozenset({"delete"})), 2, 2
    ),
    "azure-public-app-service-storage-container-topology-disruption": AppServicePathRuleSpec(
        (AzureResourceType.STORAGE_CONTAINER,),
        (_CONTAINER_DELETE,),
        arm_actions({AzureResourceType.STORAGE_CONTAINER: (_CONTAINER_DELETE,)}),
        2,
        2,
    ),
    "azure-public-app-service-cosmosdb-topology-disruption": AppServicePathRuleSpec(
        tuple(_COSMOS_TOPOLOGY_ACTIONS),
        tuple(action for actions in _COSMOS_TOPOLOGY_ACTIONS.values() for action in actions),
        arm_actions(_COSMOS_TOPOLOGY_ACTIONS),
        2,
        2,
    ),
    "azure-public-app-service-service-bus-topology-disruption": AppServicePathRuleSpec(
        tuple(_SERVICE_BUS_TOPOLOGY_ACTIONS),
        tuple(action for actions in _SERVICE_BUS_TOPOLOGY_ACTIONS.values() for action in actions),
        arm_actions(_SERVICE_BUS_TOPOLOGY_ACTIONS),
        2,
        1,
    ),
    "azure-public-app-service-key-vault-decrypt-access": AppServicePathRuleSpec(
        (AzureResourceType.KEY_VAULT_KEY,),
        ("decrypt", "unwrap"),
        key_operations(frozenset({"decrypt", "unwrap"})),
        1,
        2,
    ),
    "azure-public-app-service-key-vault-signing-access": AppServicePathRuleSpec(
        (AzureResourceType.KEY_VAULT_KEY,), ("sign",), key_operations(frozenset({"sign"})), 1, 1
    ),
    "azure-public-app-service-key-vault-key-disruption": AppServicePathRuleSpec(
        (AzureResourceType.KEY_VAULT_KEY,), ("delete", "purge"), key_operations(frozenset({"delete", "purge"})), 2, 1
    ),
    "azure-public-app-service-key-vault-authorization-delegation": AppServicePathRuleSpec(
        (AzureResourceType.KEY_VAULT,),
        _VAULT_DELEGATION_ACTIONS,
        arm_actions({AzureResourceType.KEY_VAULT: _VAULT_DELEGATION_ACTIONS}),
        2,
        1,
    ),
    "azure-public-app-service-secret-tampering": AppServicePathRuleSpec(
        (AzureResourceType.KEY_VAULT_SECRET,), ("set",), secret_operations(frozenset({"set"})), 1, 2
    ),
    "azure-public-app-service-secret-disruption": AppServicePathRuleSpec(
        (AzureResourceType.KEY_VAULT_SECRET,),
        ("delete", "purge"),
        secret_operations(frozenset({"delete", "purge"})),
        2,
        2,
    ),
}


@dataclass(frozen=True, slots=True)
class _UndecidedGrant:
    identity: NormalizedResource
    assignment: NormalizedResource
    targets: tuple[NormalizedResource, ...]
    unknown_inputs: tuple[str, ...]


def _scope_names_a_resource_outside_the_plan(assignment: NormalizedResource, inventory: ResourceInventory) -> bool:
    # A scope whose configuration reference names one resource missing from this plan is
    # known to lie outside it, so it cannot cover any in-plan target.
    return any(
        resolution.path == ("scope",)
        and resolution.state is TerraformReferenceResolutionState.SYMBOLIC
        and len(resolution.targets) == 1
        and inventory.get_by_address(resolution.targets[0].address) is None
        for resolution in assignment.reference_resolutions
    )


def _linked(assignment: NormalizedResource, identity: NormalizedResource) -> bool:
    facts = azure_facts(assignment)
    if facts.resolved_managed_identity_address == identity.address:
        return True
    principal = azure_facts(identity).principal_id
    return bool(principal and facts.principal_id and facts.principal_id.casefold() == principal.casefold())


def _undecided_grants(
    app: NormalizedResource,
    assignments: Sequence[tuple[NormalizedResource, list[str]]],
    targets: Sequence[NormalizedResource],
    spec: AppServicePathRuleSpec,
    context: AzureDecorationContext,
) -> list[_UndecidedGrant]:
    identities, _uncertainties = workload_managed_identities(app, context)
    grants: list[_UndecidedGrant] = []
    for identity, _kind in identities:
        principal = azure_facts(identity).principal_id
        if not principal:
            continue
        for assignment, unknown_inputs in assignments:
            if not _linked(assignment, identity):
                continue
            reachable = tuple(target for target in targets if spec.evaluator(assignment, target, principal, context))
            if reachable:
                grants.append(_UndecidedGrant(identity, assignment, reachable, tuple(unknown_inputs)))
    return grants


def with_unknown_role_assignment_fallback(
    detector: RuleDetector,
    spec: AppServicePathRuleSpec,
    finding_factory: FindingFactory,
) -> RuleDetector:
    """Wrap a public App Service path detector so an unknown role assignment cannot silence it."""

    def detect(context: RuleEvaluationContext, rule_id: str) -> list[Finding]:
        findings = list(detector(context, rule_id))
        inventory = context.inventory
        if inventory.provider != "azure":
            return findings
        assignments = [
            (assignment, inputs)
            for assignment in inventory.by_type(AzureResourceType.ROLE_ASSIGNMENT)
            if (inputs := role_assignment_unknown_inputs(assignment))
            and not _scope_names_a_resource_outside_the_plan(assignment, inventory)
        ]
        if not assignments:
            return findings
        decided = {address for finding in findings for address in finding.affected_resources}
        apps = [
            app
            for app in inventory.by_type(*AZURE_APP_SERVICE_RESOURCE_TYPES)
            if app.address not in decided and app_service_ingress(app, context).is_public
        ]
        targets = inventory.by_type(*spec.target_types)
        if not apps or not targets:
            return findings
        decoration_context = AzureDecorationContext(AzureResourceIndexBuilder().build(list(inventory.resources)))
        for app in apps:
            grants = _undecided_grants(app, assignments, targets, spec, decoration_context)
            if grants:
                finding = _undecided_finding(finding_factory, context, rule_id, app, grants, spec)
                if finding is not None:
                    findings.append(finding)
        return findings

    return detect


def _undecided_finding(
    finding_factory: FindingFactory,
    context: RuleEvaluationContext,
    rule_id: str,
    app: NormalizedResource,
    grants: Sequence[_UndecidedGrant],
    spec: AppServicePathRuleSpec,
) -> Finding | None:
    target_addresses = dedupe_strings(target.address for grant in grants for target in grant.targets)
    unknown_inputs = dedupe_strings(value for grant in grants for value in grant.unknown_inputs)
    severity_reasoning = spec.worst_case(len(target_addresses))
    boundary = context.boundary_index.get((BoundaryType.INTERNET_TO_SERVICE, "internet", app.address))
    finding = finding_factory.build(
        rule_id=rule_id,
        severity=severity_reasoning.severity,
        affected_resources=dedupe_addresses(
            [
                app.address,
                *(grant.identity.address for grant in grants if grant.identity.address != app.address),
                *(grant.assignment.address for grant in grants),
                *target_addresses,
            ]
        ),
        trust_boundary_id=boundary.identifier if boundary else None,
        rationale=(
            f"{app.display_name} is reachable from the internet, and a role assignment for its managed identity "
            "has a role or scope that is only known after apply. In the worst case it allows "
            f"{', '.join(spec.operations)} on {len(target_addresses)} target(s) in this plan, so the path is "
            "reported until the value is known."
        ),
        evidence=collect_evidence(
            *app_service_ingress(app, context).evidence,
            evidence_item(
                "possible_grants",
                [
                    f"identity={grant.identity.address}; role_assignment={grant.assignment.address}; "
                    "authorization_state=unknown"
                    for grant in grants
                ],
            ),
            evidence_item("possible_targets", target_addresses),
            evidence_item("possible_operations", list(spec.operations)),
            unknown_input_evidence(unknown_inputs),
        ),
        severity_reasoning=severity_reasoning,
    )
    return fail_closed_or_undecided(
        context,
        rule_id=rule_id,
        worst_case=severity_reasoning,
        affected_resources=finding.affected_resources,
        unknown_inputs=unknown_inputs,
        build_finding=lambda: finding,
    )
