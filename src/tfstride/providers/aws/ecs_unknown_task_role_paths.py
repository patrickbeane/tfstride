"""Public ECS paths whose only open link is a task-role policy known after apply.

The ECS public-path rules prove each path from the task role's identity policy. When
that policy is only known after apply (a ``jsonencode()`` over an ARN created in the
same plan), nothing can be proven and the rule used to go quiet. These helpers apply
the unknown-input policy instead: when the service is verifiably public and runs as an
exactly resolved task role whose policy is unknown, the worst case is that the policy
allows the rule's operations on every target of the rule's type under the same
provider configuration. Established paths always decide first; callers only use this
when a service has none.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from tfstride.analysis.finding_factory import FindingFactory
from tfstride.analysis.finding_helpers import build_severity_reasoning, collect_evidence, evidence_item
from tfstride.analysis.rule_definitions import RuleDetector, RuleEvaluationContext
from tfstride.analysis.undecided import fail_closed_or_undecided, unknown_input_evidence
from tfstride.models import Finding, NormalizedResource, SeverityReasoning
from tfstride.providers.aws.analysis_indexes import aws_analysis_indexes
from tfstride.providers.aws.ecs_path_rule_helpers import (
    EcsPublicIngress,
    internet_boundary_id,
    verified_public_service_ingress,
)
from tfstride.providers.aws.ecs_task_role_evidence import task_role_relationship_is_exact
from tfstride.providers.aws.resource_facts import aws_facts
from tfstride.providers.aws.resource_index import AwsDecorationContext
from tfstride.providers.coercion import STATE_DISABLED, STATE_ENABLED

_AWS_IAM_ROLE = "aws_iam_role"
_AWS_ECS_SERVICE = "aws_ecs_service"


@dataclass(frozen=True, slots=True)
class UnknownTaskRolePolicy:
    """A public ECS service running as task roles whose identity policies are unknown."""

    ingress: EcsPublicIngress
    task_roles: tuple[tuple[NormalizedResource, NormalizedResource], ...]
    unknown_inputs: tuple[str, ...]

    @property
    def task_definitions(self) -> list[NormalizedResource]:
        return list({task.address: task for task, _role in self.task_roles}.values())

    @property
    def roles(self) -> list[NormalizedResource]:
        return list({role.address: role for _task, role in self.task_roles}.values())

    def targets(
        self,
        context: RuleEvaluationContext,
        target_types: Sequence[str],
        target_filter: Callable[[NormalizedResource], bool] | None = None,
    ) -> list[NormalizedResource]:
        provider_config_keys = {role.provider_config_key for role in self.roles}
        return [
            target
            for target in context.inventory.by_type(*target_types)
            if target.provider_config_key in provider_config_keys and (target_filter is None or target_filter(target))
        ]


def unknown_task_role_policy(
    service: NormalizedResource,
    context: RuleEvaluationContext,
    decoration_context: AwsDecorationContext,
) -> UnknownTaskRolePolicy | None:
    ingress = verified_public_service_ingress(service, context)
    if not ingress.load_balancer_addresses:
        return None
    public_task_addresses = ingress.task_definition_addresses
    task_roles: list[tuple[NormalizedResource, NormalizedResource]] = []
    unknown_inputs: list[str] = []
    for address in aws_facts(service).resolved_task_definition_addresses:
        task_definition = context.inventory.get_by_address(address)
        if task_definition is None or address not in public_task_addresses:
            continue
        role_reference = aws_facts(task_definition).task_role_arn
        if role_reference is None:
            continue
        role = decoration_context.index.role_index.get(role_reference, source=task_definition)
        if role is None or role.resource_type != _AWS_IAM_ROLE:
            continue
        if not task_role_relationship_is_exact(task_definition, role, decoration_context):
            continue
        role_inputs = aws_facts(role).iam_policy_unknown_inputs
        if not role_inputs:
            continue
        task_roles.append((task_definition, role))
        unknown_inputs.extend(value for value in role_inputs if value not in unknown_inputs)
    if not task_roles:
        return None
    return UnknownTaskRolePolicy(ingress, tuple(task_roles), tuple(unknown_inputs))


def unknown_task_role_policy_finding(
    finding_factory: FindingFactory,
    context: RuleEvaluationContext,
    decoration_context: AwsDecorationContext,
    *,
    rule_id: str,
    service: NormalizedResource,
    target_types: Sequence[str],
    operations: Sequence[str],
    worst_case: Callable[[int], SeverityReasoning],
    target_filter: Callable[[NormalizedResource], bool] | None = None,
) -> Finding | None:
    """Fail closed or record the rule as undecided for a service with no established path.

    ``worst_case`` receives the number of candidate targets and returns the severity the
    path would have if the unknown policy allowed every operation on all of them.
    """
    unknown = unknown_task_role_policy(service, context, decoration_context)
    if unknown is None:
        return None
    targets = unknown.targets(context, target_types, target_filter)
    if not targets:
        return None
    severity_reasoning = worst_case(len(targets))
    role_names = ", ".join(role.display_name for role in unknown.roles)
    finding = finding_factory.build(
        rule_id=rule_id,
        severity=severity_reasoning.severity,
        affected_resources=list(
            dict.fromkeys(
                [
                    *unknown.ingress.resource_addresses,
                    service.address,
                    *(task.address for task in unknown.task_definitions),
                    *(role.address for role in unknown.roles),
                    *(target.address for target in targets),
                ]
            )
        ),
        trust_boundary_id=internet_boundary_id(unknown.ingress.load_balancer_addresses, context),
        rationale=(
            f"{service.display_name} is reachable from the internet and runs as {role_names}, whose permission "
            "policy is only known after apply. In the worst case that policy allows "
            f"{', '.join(operations)} on {len(targets)} target(s) in this plan, so the path is reported "
            "until the policy is known."
        ),
        evidence=collect_evidence(
            evidence_item("network_path", unknown.ingress.network_path),
            *unknown.ingress.evidence,
            evidence_item(
                "task_roles",
                [
                    f"task_definition={task.address}; role={role.address}; authorization_state=unknown"
                    for task, role in unknown.task_roles
                ],
            ),
            evidence_item("possible_targets", [target.address for target in targets]),
            evidence_item("possible_operations", list(operations)),
            unknown_input_evidence(unknown.unknown_inputs),
        ),
        severity_reasoning=severity_reasoning,
    )
    return fail_closed_or_undecided(
        context,
        rule_id=rule_id,
        worst_case=severity_reasoning,
        affected_resources=finding.affected_resources,
        unknown_inputs=unknown.unknown_inputs,
        build_finding=lambda: finding,
    )


@dataclass(frozen=True, slots=True)
class EcsPublicPathRuleSpec:
    """What an ECS public-path rule's worst case is when the task-role policy is unknown."""

    target_types: tuple[str, ...]
    operations: tuple[str, ...]
    privilege_breadth: int
    data_sensitivity: int
    destructive: bool = False
    target_filter: Callable[[NormalizedResource], bool] | None = None

    def worst_case(self, target_count: int) -> SeverityReasoning:
        return build_severity_reasoning(
            internet_exposure=True,
            privilege_breadth=self.privilege_breadth,
            data_sensitivity=self.data_sensitivity,
            lateral_movement=1,
            blast_radius=2 if self.destructive or target_count > 1 else 1,
        )


def _trail_may_be_active(trail: NormalizedResource) -> bool:
    # Known-stopped and organization trails are outside the rule; unknown states may be active.
    facts = aws_facts(trail)
    return facts.cloudtrail_enable_logging_state != STATE_DISABLED and (
        facts.cloudtrail_organization_trail_state != STATE_ENABLED
    )


_SECRET = ("aws_secretsmanager_secret",)
_BUCKET = ("aws_s3_bucket",)
_TABLE = ("aws_dynamodb_table",)
_KEY = ("aws_kms_key",)
_QUEUE = ("aws_sqs_queue",)

# Worst-case parameters mirror the highest value each rule's own severity formula can take.
ECS_PUBLIC_PATH_RULE_SPECS: Mapping[str, EcsPublicPathRuleSpec] = {
    "aws-public-ecs-secret-access": EcsPublicPathRuleSpec(_SECRET, ("secretsmanager:GetSecretValue",), 1, 2),
    "aws-public-ecs-secret-tampering": EcsPublicPathRuleSpec(
        _SECRET, ("secretsmanager:PutSecretValue", "secretsmanager:UpdateSecret"), 1, 2
    ),
    "aws-public-ecs-secret-disruption": EcsPublicPathRuleSpec(_SECRET, ("secretsmanager:DeleteSecret",), 2, 2),
    "aws-public-ecs-s3-mutation-access": EcsPublicPathRuleSpec(_BUCKET, ("s3:PutObject", "s3:DeleteObject"), 2, 2),
    "aws-public-ecs-s3-object-disruption": EcsPublicPathRuleSpec(
        _BUCKET, ("s3:DeleteObject", "s3:DeleteObjectVersion"), 2, 2
    ),
    "aws-public-ecs-s3-bucket-topology-disruption": EcsPublicPathRuleSpec(_BUCKET, ("s3:DeleteBucket",), 2, 2),
    "aws-public-ecs-dynamodb-mutation-access": EcsPublicPathRuleSpec(
        _TABLE, ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteTable"), 3, 2, destructive=True
    ),
    "aws-public-ecs-dynamodb-read-access": EcsPublicPathRuleSpec(
        _TABLE, ("dynamodb:GetItem", "dynamodb:Scan", "dynamodb:ExportTableToPointInTime"), 2, 2
    ),
    "aws-public-ecs-dynamodb-item-disruption": EcsPublicPathRuleSpec(
        _TABLE, ("dynamodb:DeleteItem", "dynamodb:BatchWriteItem"), 2, 2
    ),
    "aws-public-ecs-dynamodb-table-topology-disruption": EcsPublicPathRuleSpec(_TABLE, ("dynamodb:DeleteTable",), 3, 2),
    "aws-public-ecs-kms-decrypt-access": EcsPublicPathRuleSpec(_KEY, ("kms:Decrypt",), 1, 2),
    "aws-public-ecs-kms-signing-access": EcsPublicPathRuleSpec(_KEY, ("kms:Sign", "kms:GenerateMac"), 1, 1),
    "aws-public-ecs-kms-key-disruption": EcsPublicPathRuleSpec(
        _KEY, ("kms:DisableKey", "kms:ScheduleKeyDeletion"), 2, 1
    ),
    "aws-public-ecs-kms-authorization-delegation": EcsPublicPathRuleSpec(
        _KEY, ("kms:CreateGrant", "kms:PutKeyPolicy"), 2, 1
    ),
    "aws-public-ecs-messaging-mutation-access": EcsPublicPathRuleSpec(
        (*_QUEUE, "aws_sns_topic"), ("sqs:SendMessage", "sns:Publish", "sns:SetTopicAttributes"), 2, 1
    ),
    "aws-public-ecs-sqs-receive-access": EcsPublicPathRuleSpec(_QUEUE, ("sqs:ReceiveMessage",), 1, 1),
    "aws-public-ecs-sqs-message-disruption": EcsPublicPathRuleSpec(
        _QUEUE, ("sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:PurgeQueue"), 2, 1
    ),
    "aws-public-ecs-messaging-topology-disruption": EcsPublicPathRuleSpec(
        (*_QUEUE, "aws_sns_topic"), ("sqs:DeleteQueue", "sns:DeleteTopic"), 2, 1
    ),
    "aws-public-ecs-cloudtrail-disruption": EcsPublicPathRuleSpec(
        ("aws_cloudtrail",),
        ("cloudtrail:StopLogging", "cloudtrail:DeleteTrail"),
        3,
        2,
        target_filter=_trail_may_be_active,
    ),
}


def with_unknown_task_role_policy_fallback(
    detector: RuleDetector,
    spec: EcsPublicPathRuleSpec,
    finding_factory: FindingFactory,
) -> RuleDetector:
    """Wrap an ECS public-path detector so an unknown task-role policy cannot silence it.

    The wrapped detector runs first. A service named by one of its findings is decided;
    every other public service is checked for a task role whose policy is unknown.
    """

    def detect(context: RuleEvaluationContext, rule_id: str) -> list[Finding]:
        findings = list(detector(context, rule_id))
        if context.inventory.provider != "aws":
            return findings
        decided = {address for finding in findings for address in finding.affected_resources}
        services = [
            service for service in context.inventory.by_type(_AWS_ECS_SERVICE) if service.address not in decided
        ]
        if not services:
            return findings
        indexes = context.analysis_indexes
        assert indexes is not None
        # Reuse the prepared index; rules must not rebuild it per evaluation.
        resource_index = aws_analysis_indexes(indexes, context.inventory).security_group_relationships.resource_index
        decoration_context = AwsDecorationContext(resource_index)
        for service in services:
            finding = unknown_task_role_policy_finding(
                finding_factory,
                context,
                decoration_context,
                rule_id=rule_id,
                service=service,
                target_types=spec.target_types,
                operations=spec.operations,
                worst_case=spec.worst_case,
                target_filter=spec.target_filter,
            )
            if finding is not None:
                findings.append(finding)
        return findings

    return detect
