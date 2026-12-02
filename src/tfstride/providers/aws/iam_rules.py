from __future__ import annotations

from tfstride.analysis.finding_factory import FindingFactory
from tfstride.analysis.finding_helpers import (
    build_severity_reasoning,
    collect_evidence,
    describe_policy_statement,
    evidence_item,
)
from tfstride.analysis.resource_concepts import IAM_POLICY_RESOURCE_TYPES, WORKLOAD_RESOURCE_TYPES
from tfstride.analysis.role_helpers import resolve_workload_role
from tfstride.analysis.rule_definitions import RuleEvaluationContext
from tfstride.analysis.undecided import unknown_input_evidence
from tfstride.models import (
    BoundaryType,
    Finding,
    IAMPolicyStatement,
    NormalizedResource,
    Severity,
)
from tfstride.providers.aws.resource_facts import aws_facts

AWS_SENSITIVE_ACTION_PREFIXES = {
    "kms:Decrypt",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "iam:PassRole",
    "sts:AssumeRole",
    "s3:*",
    "*",
}


class AwsIamRuleDetectors:
    def __init__(self, finding_factory: FindingFactory) -> None:
        self._finding_factory = finding_factory

    def detect_wildcard_permissions(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for policy_resource in context.inventory.by_type(*IAM_POLICY_RESOURCE_TYPES):
            wildcard_statements = [
                statement
                for statement in policy_resource.policy_statements
                if statement.effect == "Allow"
                and (statement.has_wildcard_action() or statement.has_wildcard_resource())
            ]
            if not wildcard_statements:
                unknown_inputs = aws_facts(policy_resource).iam_policy_unknown_inputs
                if unknown_inputs:
                    context.undecided.record(
                        rule_id=rule_id,
                        affected_resources=[policy_resource.address],
                        unknown_inputs=unknown_inputs,
                    )
                continue
            wildcard_actions = sorted(
                {
                    action
                    for statement in wildcard_statements
                    for action in statement.actions
                    if action == "*" or action.endswith(":*")
                }
            )
            wildcard_resources = sorted(
                {resource for statement in wildcard_statements for resource in statement.resources if resource == "*"}
            )
            severity_reasoning = build_severity_reasoning(
                internet_exposure=False,
                privilege_breadth=(
                    2 if any(statement.has_wildcard_action() for statement in wildcard_statements) else 1
                ),
                data_sensitivity=0,
                lateral_movement=1,
                blast_radius=2,
            )
            findings.append(
                self._finding_factory.build(
                    rule_id=rule_id,
                    severity=severity_reasoning.severity,
                    affected_resources=[policy_resource.address],
                    trust_boundary_id=None,
                    rationale=(
                        f"{policy_resource.display_name} contains allow statements with wildcard actions or "
                        "resources. That makes the resulting access difficult to reason about and expands blast radius."
                    ),
                    evidence=collect_evidence(
                        evidence_item("iam_actions", wildcard_actions),
                        evidence_item("iam_resources", wildcard_resources),
                        evidence_item(
                            "policy_statements",
                            [describe_policy_statement(statement) for statement in wildcard_statements],
                        ),
                    ),
                    severity_reasoning=severity_reasoning,
                )
            )
        return findings

    def detect_workload_role_sensitive_permissions(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        indexes = context.analysis_indexes
        assert indexes is not None
        for workload in context.inventory.by_type(*WORKLOAD_RESOURCE_TYPES):
            role = resolve_workload_role(workload, indexes.role_index)
            if role is None:
                continue
            sensitive_actions = _sensitive_actions(role.policy_statements)
            boundary = context.boundary_index.get((BoundaryType.CONTROL_TO_WORKLOAD, role.address, workload.address))
            if not sensitive_actions:
                unknown_inputs = aws_facts(role).iam_policy_unknown_inputs
                if unknown_inputs:
                    finding = self._unknown_role_policy_finding(
                        context,
                        rule_id,
                        workload=workload,
                        role=role,
                        trust_boundary_id=boundary.identifier if boundary else None,
                        unknown_inputs=unknown_inputs,
                    )
                    if finding is not None:
                        findings.append(finding)
                continue
            severity_reasoning = build_severity_reasoning(
                internet_exposure=workload.public_exposure,
                privilege_breadth=2 if "*" in sensitive_actions or "s3:*" in sensitive_actions else 1,
                data_sensitivity=1,
                lateral_movement=1,
                blast_radius=2,
            )
            findings.append(
                self._finding_factory.build(
                    rule_id=rule_id,
                    severity=severity_reasoning.severity,
                    affected_resources=[workload.address, role.address],
                    trust_boundary_id=boundary.identifier if boundary else None,
                    rationale=(
                        f"{workload.display_name} inherits sensitive privileges from {role.display_name}, including "
                        f"{', '.join(sorted(sensitive_actions))}. If the workload is compromised, those credentials "
                        "can be reused for privilege escalation, data access, or role chaining."
                    ),
                    evidence=collect_evidence(
                        evidence_item("iam_actions", sorted(sensitive_actions)),
                        evidence_item(
                            "policy_statements",
                            [
                                describe_policy_statement(statement)
                                for statement in role.policy_statements
                                if statement.effect == "Allow"
                                and _statement_matches_sensitive_actions(statement, sensitive_actions)
                            ],
                        ),
                        evidence_item("public_exposure_reasons", workload.public_exposure_reasons),
                    ),
                    severity_reasoning=severity_reasoning,
                )
            )
        return findings

    def _unknown_role_policy_finding(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
        *,
        workload: NormalizedResource,
        role: NormalizedResource,
        trust_boundary_id: str | None,
        unknown_inputs: list[str],
    ) -> Finding | None:
        """Fail closed on a workload-to-role path whose permission policy is unknown.

        The workload and its role are established; only the policy is open. Score the
        path as if the unknown policy granted every action. If that worst case is high,
        report the finding with `unknown_inputs` evidence. Otherwise record the rule as
        undecided.
        """
        severity_reasoning = build_severity_reasoning(
            internet_exposure=workload.public_exposure,
            privilege_breadth=2,
            data_sensitivity=1,
            lateral_movement=1,
            blast_radius=2,
        )
        if severity_reasoning.severity is not Severity.HIGH:
            context.undecided.record(
                rule_id=rule_id,
                affected_resources=[workload.address, role.address],
                unknown_inputs=unknown_inputs,
            )
            return None
        return self._finding_factory.build(
            rule_id=rule_id,
            severity=severity_reasoning.severity,
            affected_resources=[workload.address, role.address],
            trust_boundary_id=trust_boundary_id,
            rationale=(
                f"{workload.display_name} runs with credentials from {role.display_name}, whose permission "
                "policy is only known after apply. tfSTRIDE cannot rule out sensitive privileges such as "
                "secret reads, decryption, or role chaining, so this path is reported at its worst-case "
                "severity until the policy is known at plan time."
            ),
            evidence=collect_evidence(
                unknown_input_evidence(unknown_inputs),
                evidence_item("public_exposure_reasons", workload.public_exposure_reasons),
            ),
            severity_reasoning=severity_reasoning,
        )


def _sensitive_actions(statements: list[IAMPolicyStatement]) -> set[str]:
    sensitive: set[str] = set()
    for statement in statements:
        if statement.effect != "Allow":
            continue
        for action in statement.actions:
            if action in AWS_SENSITIVE_ACTION_PREFIXES:
                sensitive.add(action)
                continue
            if action.startswith("ssm:GetParameter"):
                sensitive.add("ssm:GetParameter*")
    return sensitive


def _statement_matches_sensitive_actions(
    statement: IAMPolicyStatement,
    sensitive_actions: set[str],
) -> bool:
    for action in statement.actions:
        if action in sensitive_actions:
            return True
        if action.startswith("ssm:GetParameter") and "ssm:GetParameter*" in sensitive_actions:
            return True
    return False
