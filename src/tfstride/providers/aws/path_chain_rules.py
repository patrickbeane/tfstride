from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase

from tfstride.analysis.finding_factory import FindingFactory
from tfstride.analysis.finding_helpers import (
    build_severity_reasoning,
    collect_evidence,
    describe_policy_statement,
    evidence_item,
)
from tfstride.analysis.resource_concepts import (
    IDENTITY_ROLE_RESOURCE_TYPES,
    SECURITY_GROUP_BACKED_WORKLOAD_RESOURCE_TYPES,
    is_control_plane_sensitive_data_store,
    is_database_resource,
)
from tfstride.analysis.rule_definitions import RuleEvaluationContext
from tfstride.analysis.rule_helpers import SubnetReferenceResolver, join_clauses, subnet_posture
from tfstride.analysis.undecided import fail_closed_or_undecided, unknown_input_evidence
from tfstride.models import (
    BoundaryType,
    Finding,
    IAMPolicyStatement,
    NormalizedResource,
    ResourceInventory,
    SecurityGroupRule,
    TrustBoundary,
)
from tfstride.providers.aws.account_identity import describe_account_resolution
from tfstride.providers.aws.analysis_indexes import (
    AwsSecurityGroupRelationships,
    aws_analysis_indexes,
)
from tfstride.providers.aws.iam_permissions_boundaries import permissions_boundary_uncertainties
from tfstride.providers.aws.policy_conditions import (
    describe_trust_narrowing_for_principal,
    trust_statement_has_effective_narrowing_for_principal,
    trust_statement_principal_assessments,
)
from tfstride.providers.aws.resource_facts import aws_facts
from tfstride.resource_helpers import describe_security_group_rule

_WORKLOAD_CONTROL_OPERATIONS: dict[str, tuple[str, ...]] = {
    "aws_instance": ("ec2:ModifyInstanceAttribute",),
    "aws_lambda_function": (
        "lambda:InvokeFunction",
        "lambda:UpdateFunctionCode",
        "lambda:UpdateFunctionConfiguration",
    ),
    "aws_ecs_service": ("ecs:UpdateService",),
}


@dataclass(frozen=True, slots=True)
class _WorkloadControlAuthority:
    operation: str
    matching_statements: tuple[str, ...]


class AwsPathChainRuleDetectors:
    def __init__(self, finding_factory: FindingFactory) -> None:
        self._finding_factory = finding_factory

    def detect_transitive_private_data_exposure(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        inventory = context.inventory
        boundary_index = context.boundary_index
        indexes = context.analysis_indexes
        assert indexes is not None
        security_group_relationships = aws_analysis_indexes(indexes, inventory).security_group_relationships
        trusted_workload_hops = _trusted_workload_hops(inventory, security_group_relationships)
        private_data_paths = _private_workload_data_paths(boundary_index, inventory)
        # Paths whose last link exists only because the workload's role policy is unknown.
        unknown_data_paths = _private_workload_data_paths(context.unknown_authorization_boundaries, inventory)
        seen: set[tuple[str, ...]] = set()

        internet_boundaries = sorted(
            (
                boundary
                for boundary in boundary_index.values()
                if boundary.boundary_type == BoundaryType.INTERNET_TO_SERVICE
            ),
            key=lambda boundary: (boundary.target, boundary.identifier),
        )

        for internet_boundary in internet_boundaries:
            entry = inventory.get_by_address(internet_boundary.target)
            if entry is None:
                continue

            for path_workloads, security_group_hops in _iter_transitive_workload_paths(
                entry,
                trusted_workload_hops,
                max_hops=2,
            ):
                terminal_workload = path_workloads[-1]
                data_paths = [
                    *private_data_paths.get(terminal_workload.address, []),
                    *unknown_data_paths.get(terminal_workload.address, []),
                ]
                for data_store, data_boundary in data_paths:
                    finding_key = (
                        entry.address,
                        *[workload.address for workload in path_workloads],
                        data_store.address,
                    )
                    if finding_key in seen:
                        continue
                    seen.add(finding_key)
                    finding = _build_transitive_private_data_finding(
                        rule_id=rule_id,
                        finding_factory=self._finding_factory,
                        resolve_subnet=security_group_relationships.resource_index.resolve_subnet,
                        entry=entry,
                        path_workloads=path_workloads,
                        security_group_hops=security_group_hops,
                        data_store=data_store,
                        data_boundary=data_boundary,
                    )
                    if data_boundary.authorization == "unknown":
                        # Every other link is established; only the last crossing's
                        # authorization is open, and the path's severity does not
                        # depend on it, so its computed severity is the worst case.
                        assert finding.severity_reasoning is not None
                        unknown = fail_closed_or_undecided(
                            context,
                            rule_id=rule_id,
                            worst_case=finding.severity_reasoning,
                            affected_resources=finding.affected_resources,
                            unknown_inputs=data_boundary.unknown_inputs,
                            build_finding=lambda finding=finding, data_boundary=data_boundary: _with_unknown_inputs(
                                finding, data_boundary.unknown_inputs
                            ),
                        )
                        if unknown is not None:
                            findings.append(unknown)
                        continue
                    findings.append(finding)
        return findings

    def detect_control_plane_sensitive_workload_chain(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        inventory = context.inventory
        boundary_index = context.boundary_index
        indexes = context.analysis_indexes
        assert indexes is not None
        account_identities = aws_analysis_indexes(indexes, inventory).account_identities
        control_boundaries_by_role = _control_workload_boundaries_by_role(boundary_index)
        sensitive_data_paths = _private_sensitive_controlled_data_paths(boundary_index, inventory)
        seen: set[tuple[str, str, tuple[str, ...], tuple[str, ...]]] = set()

        for role in inventory.by_type(*IDENTITY_ROLE_RESOURCE_TYPES):
            target_account = account_identities.resolve(role)
            control_boundaries = control_boundaries_by_role.get(role.address, [])
            if not control_boundaries:
                continue
            for trust_statement in aws_facts(role).trust_statements:
                for assessment in trust_statement_principal_assessments(
                    trust_statement,
                    target_account.account_id,
                    target_partition=target_account.partition,
                ):
                    if trust_statement_has_effective_narrowing_for_principal(trust_statement, assessment):
                        continue
                    principal = assessment.principal
                    if assessment.is_service:
                        continue
                    if not (assessment.is_foreign_account or assessment.is_wildcard or assessment.is_root_like):
                        continue

                    chained_paths: list[
                        tuple[
                            NormalizedResource,
                            TrustBoundary,
                            tuple[_WorkloadControlAuthority, ...],
                            NormalizedResource,
                            TrustBoundary,
                        ]
                    ] = []
                    for control_boundary in control_boundaries:
                        workload = inventory.get_by_address(control_boundary.target)
                        if workload is None:
                            continue
                        control_authorities = _workload_control_authorities(role, workload)
                        if not control_authorities:
                            continue
                        for data_store, data_boundary in sensitive_data_paths.get(workload.address, []):
                            chained_paths.append(
                                (workload, control_boundary, control_authorities, data_store, data_boundary)
                            )
                    if not chained_paths:
                        continue

                    workload_addresses = tuple(sorted({workload.address for workload, _, _, _, _ in chained_paths}))
                    data_store_addresses = tuple(
                        sorted({data_store.address for _, _, _, data_store, _ in chained_paths})
                    )
                    finding_key = (role.address, principal, workload_addresses, data_store_addresses)
                    if finding_key in seen:
                        continue
                    seen.add(finding_key)

                    privilege_breadth = 2 if assessment.is_wildcard else 1
                    blast_radius = 2 if assessment.is_wildcard or len(data_store_addresses) > 1 else 1
                    severity_reasoning = build_severity_reasoning(
                        internet_exposure=False,
                        privilege_breadth=privilege_breadth,
                        data_sensitivity=2,
                        lateral_movement=1,
                        blast_radius=blast_radius,
                    )
                    trust_boundary = boundary_index.get((BoundaryType.CROSS_ACCOUNT_OR_ROLE, principal, role.address))
                    findings.append(
                        self._finding_factory.build(
                            rule_id=rule_id,
                            severity=severity_reasoning.severity,
                            affected_resources=[
                                role.address,
                                *workload_addresses,
                                *data_store_addresses,
                            ],
                            trust_boundary_id=trust_boundary.identifier if trust_boundary else None,
                            rationale=(
                                f"{principal} can assume {role.display_name}, whose modeled permissions allow it to operate "
                                f"{', '.join(workload.display_name for workload in sorted({workload.address: workload for workload, _, _, _, _ in chained_paths}.values(), key=lambda resource: resource.address))}. "
                                "Those workloads use the role as their runtime identity and retain paths into "
                                f"{', '.join(data_store.display_name for data_store in sorted({data_store.address: data_store for _, _, _, data_store, _ in chained_paths}.values(), key=lambda resource: resource.address))}."
                            ),
                            evidence=collect_evidence(
                                evidence_item("trust_principals", [principal]),
                                evidence_item("target_account_resolution", describe_account_resolution(target_account)),
                                evidence_item(
                                    "trust_scope",
                                    [assessment.scope_description] if assessment.scope_description else [],
                                ),
                                evidence_item(
                                    "control_path",
                                    [
                                        f"{principal} assumes {role.address}",
                                        *[
                                            f"{control_boundary.target} uses {control_boundary.source} as its runtime identity"
                                            for _, control_boundary, _, _, _ in chained_paths
                                        ],
                                        *[
                                            f"{role.address} can operate {workload.address} with {authority.operation}"
                                            for workload, _, authorities, _, _ in chained_paths
                                            for authority in authorities
                                        ],
                                        *[
                                            f"{data_boundary.source} reaches {data_boundary.target}"
                                            for _, _, _, _, data_boundary in chained_paths
                                        ],
                                    ],
                                ),
                                evidence_item(
                                    "workload_control_authority",
                                    [
                                        f"workload={workload.address}; operation={authority.operation}; "
                                        f"statements={'; '.join(authority.matching_statements)}"
                                        for workload, _, authorities, _, _ in chained_paths
                                        for authority in authorities
                                    ],
                                ),
                                evidence_item(
                                    "boundary_rationale",
                                    [
                                        *[control_boundary.rationale for _, control_boundary, _, _, _ in chained_paths],
                                        *[data_boundary.rationale for _, _, _, _, data_boundary in chained_paths],
                                    ],
                                ),
                                evidence_item(
                                    "sensitive_data_targets",
                                    list(data_store_addresses),
                                ),
                                evidence_item(
                                    "trust_narrowing",
                                    describe_trust_narrowing_for_principal(trust_statement, assessment),
                                ),
                            ),
                            severity_reasoning=severity_reasoning,
                        )
                    )
        return findings


def _trusted_workload_hops(
    inventory: ResourceInventory,
    security_group_relationships: AwsSecurityGroupRelationships,
) -> dict[str, list[tuple[NormalizedResource, NormalizedResource, SecurityGroupRule]]]:
    trusted_hops: dict[str, list[tuple[NormalizedResource, NormalizedResource, SecurityGroupRule]]] = {}
    for workload in inventory.by_type(*SECURITY_GROUP_BACKED_WORKLOAD_RESOURCE_TYPES):
        for security_group in security_group_relationships.attached_security_groups(workload):
            for rule in security_group.network_rules:
                if rule.direction != "ingress" or not rule.referenced_security_group_ids:
                    continue
                matched_sources = sorted(
                    {
                        source.address: source
                        for security_group_id in rule.referenced_security_group_ids
                        for source in security_group_relationships.resources_attached_to(
                            security_group_id,
                            source=security_group,
                        )
                        if source.address != workload.address
                    }.values(),
                    key=lambda source: source.address,
                )
                for source in matched_sources:
                    trusted_hops.setdefault(source.address, []).append((workload, security_group, rule))
    return trusted_hops


def _iter_transitive_workload_paths(
    entry: NormalizedResource,
    trusted_workload_hops: dict[str, list[tuple[NormalizedResource, NormalizedResource, SecurityGroupRule]]],
    *,
    max_hops: int,
) -> list[tuple[list[NormalizedResource], list[tuple[NormalizedResource, SecurityGroupRule]]]]:
    discovered_paths: list[tuple[list[NormalizedResource], list[tuple[NormalizedResource, SecurityGroupRule]]]] = []
    frontier: list[
        tuple[NormalizedResource, list[NormalizedResource], list[tuple[NormalizedResource, SecurityGroupRule]]]
    ] = [(entry, [], [])]

    for _ in range(max_hops):
        next_frontier: list[
            tuple[NormalizedResource, list[NormalizedResource], list[tuple[NormalizedResource, SecurityGroupRule]]]
        ] = []
        for source, path_workloads, security_group_hops in frontier:
            for downstream, security_group, rule in trusted_workload_hops.get(source.address, []):
                if downstream.address == entry.address:
                    continue
                if any(workload.address == downstream.address for workload in path_workloads):
                    continue
                new_path = [*path_workloads, downstream]
                new_hops = [*security_group_hops, (security_group, rule)]
                discovered_paths.append((new_path, new_hops))
                next_frontier.append((downstream, new_path, new_hops))
        frontier = next_frontier
        if not frontier:
            break
    return discovered_paths


def _private_workload_data_paths(
    boundary_index: dict[tuple[BoundaryType, str, str], TrustBoundary],
    inventory: ResourceInventory,
) -> dict[str, list[tuple[NormalizedResource, TrustBoundary]]]:
    data_paths: dict[str, list[tuple[NormalizedResource, TrustBoundary]]] = {}
    for boundary in boundary_index.values():
        if boundary.boundary_type != BoundaryType.WORKLOAD_TO_DATA_STORE:
            continue
        data_store = inventory.get_by_address(boundary.target)
        if data_store is None or not _is_hidden_data_store(data_store):
            continue
        data_paths.setdefault(boundary.source, []).append((data_store, boundary))
    return data_paths


def _private_sensitive_controlled_data_paths(
    boundary_index: dict[tuple[BoundaryType, str, str], TrustBoundary],
    inventory: ResourceInventory,
) -> dict[str, list[tuple[NormalizedResource, TrustBoundary]]]:
    data_paths: dict[str, list[tuple[NormalizedResource, TrustBoundary]]] = {}
    for boundary in boundary_index.values():
        if boundary.boundary_type != BoundaryType.WORKLOAD_TO_DATA_STORE:
            continue
        data_store = inventory.get_by_address(boundary.target)
        if data_store is None or not _is_control_plane_sensitive_data_store(data_store):
            continue
        data_paths.setdefault(boundary.source, []).append((data_store, boundary))
    return data_paths


def _control_workload_boundaries_by_role(
    boundary_index: dict[tuple[BoundaryType, str, str], TrustBoundary],
) -> dict[str, list[TrustBoundary]]:
    boundaries_by_role: dict[str, list[TrustBoundary]] = {}
    for boundary in boundary_index.values():
        if boundary.boundary_type != BoundaryType.CONTROL_TO_WORKLOAD:
            continue
        boundaries_by_role.setdefault(boundary.source, []).append(boundary)
    return boundaries_by_role


def _workload_control_authorities(
    role: NormalizedResource,
    workload: NormalizedResource,
) -> tuple[_WorkloadControlAuthority, ...]:
    operations = _WORKLOAD_CONTROL_OPERATIONS.get(workload.resource_type, ())
    role_facts = aws_facts(role)
    if (
        not operations
        or role_facts.iam_policy_completeness_state != "complete"
        or role_facts.unresolved_attached_policy_arns
        or permissions_boundary_uncertainties(role, authority="workload control")
    ):
        return ()

    authorities: list[_WorkloadControlAuthority] = []
    for operation in operations:
        matching_allows = [
            statement
            for statement in role.policy_statements
            if statement.effect.casefold() == "allow"
            and not statement.conditions
            and _statement_matches_workload_control(statement, operation, workload)
        ]
        if not matching_allows:
            continue
        if any(
            statement.effect.casefold() == "deny"
            and _statement_matches_workload_control(statement, operation, workload)
            for statement in role.policy_statements
        ):
            continue
        authorities.append(
            _WorkloadControlAuthority(
                operation=operation,
                matching_statements=tuple(describe_policy_statement(statement) for statement in matching_allows),
            )
        )
    return tuple(authorities)


def _statement_matches_workload_control(
    statement: IAMPolicyStatement,
    operation: str,
    workload: NormalizedResource,
) -> bool:
    return any(
        fnmatchcase(operation.casefold(), action.strip().casefold()) for action in statement.actions if action.strip()
    ) and any(_resource_scope_matches_workload(resource, workload) for resource in statement.resources)


def _resource_scope_matches_workload(resource_pattern: str, workload: NormalizedResource) -> bool:
    normalized = resource_pattern.strip()
    if normalized == "*":
        return True
    return workload.arn is not None and fnmatchcase(workload.arn, normalized)


def _with_unknown_inputs(finding: Finding, unknown_inputs: Sequence[str]) -> Finding:
    evidence = unknown_input_evidence(unknown_inputs)
    return replace(finding, evidence=[*finding.evidence, evidence]) if evidence is not None else finding


def _is_hidden_data_store(resource: NormalizedResource) -> bool:
    return not (resource.public_exposure or resource.direct_internet_reachable or resource.internet_ingress_capable)


def _is_control_plane_sensitive_data_store(resource: NormalizedResource) -> bool:
    return is_control_plane_sensitive_data_store(resource) and _is_hidden_data_store(resource)


def _build_transitive_private_data_finding(
    *,
    rule_id: str,
    finding_factory: FindingFactory,
    resolve_subnet: SubnetReferenceResolver,
    entry: NormalizedResource,
    path_workloads: list[NormalizedResource],
    security_group_hops: list[tuple[NormalizedResource, SecurityGroupRule]],
    data_store: NormalizedResource,
    data_boundary: TrustBoundary,
) -> Finding:
    terminal_workload = path_workloads[-1]
    workload_path = [entry, *path_workloads]
    hop_descriptions = [
        f"{source.display_name} can reach {target.display_name}"
        for source, target in zip(workload_path[:-1], workload_path[1:], strict=True)
    ]
    data_posture = [
        f"{data_store.address} is not directly public",
    ]
    if is_database_resource(data_store):
        data_posture.append("database has no direct internet ingress path")
    severity_reasoning = build_severity_reasoning(
        internet_exposure=False,
        privilege_breadth=0,
        data_sensitivity=2 if data_store.data_sensitivity == "sensitive" else 1,
        lateral_movement=2,
        blast_radius=1,
    )
    affected_resources = [entry.address, *[workload.address for workload in path_workloads], data_store.address]
    affected_resources.extend(security_group.address for security_group, _ in security_group_hops)
    return finding_factory.build(
        rule_id=rule_id,
        severity=severity_reasoning.severity,
        affected_resources=list(dict.fromkeys(affected_resources)),
        trust_boundary_id=data_boundary.identifier,
        rationale=(
            f"{data_store.display_name} is not directly public, but internet traffic can first reach {entry.display_name}, "
            f"move through {join_clauses(hop_descriptions)}, and then cross into the private data tier through "
            f"{terminal_workload.display_name}. That creates a quieter transitive exposure path than a directly public data store."
        ),
        evidence=collect_evidence(
            evidence_item(
                "network_path",
                [
                    f"internet reaches {entry.address}",
                    *[
                        f"{source.address} reaches {target.address}"
                        for source, target in zip(workload_path[:-1], workload_path[1:], strict=True)
                    ],
                    f"{terminal_workload.address} reaches {data_store.address}",
                ],
            ),
            evidence_item(
                "security_group_rules",
                [describe_security_group_rule(security_group, rule) for security_group, rule in security_group_hops],
            ),
            evidence_item(
                "subnet_posture",
                [posture for workload in workload_path for posture in subnet_posture(workload, resolve_subnet)],
            ),
            evidence_item("data_tier_posture", data_posture),
            evidence_item("boundary_rationale", [data_boundary.rationale]),
        ),
        severity_reasoning=severity_reasoning,
    )
