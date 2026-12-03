from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from tfstride.analysis.finding_helpers import (
    build_severity_reasoning,
    collect_evidence,
    evidence_item,
)
from tfstride.analysis.rule_definitions import RuleEvaluationContext
from tfstride.analysis.undecided import unknown_input_evidence
from tfstride.models import Finding, NormalizedResource
from tfstride.providers.gcp.constants import PUBLIC_GCP_IAM_MEMBERS
from tfstride.providers.gcp.custom_role_index import GcpCustomRoleIndex, custom_role_unknown_permissions_input
from tfstride.providers.gcp.custom_roles import build_gcp_custom_role_index, custom_role_permissions
from tfstride.providers.gcp.iam_access import (
    assess_gcp_broad_iam_member,
    gcp_iam_condition_evidence_values,
    gcp_iam_condition_limited_score,
    iam_binding_condition,
    iam_resource_binding_members,
    org_folder_scope_description,
)
from tfstride.providers.gcp.iam_role_risk import (
    custom_role_privilege_rationale,
    privileged_org_folder_role_risk,
    privileged_project_role_risk,
)
from tfstride.providers.gcp.indexes import gcp_org_policy_guardrail_index
from tfstride.providers.gcp.org_policy_evidence import organization_guardrail_evidence
from tfstride.providers.gcp.org_policy_guardrails import (
    ORG_POLICY_ALLOWED_MEMBER_DOMAINS,
)
from tfstride.providers.gcp.org_policy_severity import guardrail_adjusted_severity_reasoning
from tfstride.providers.gcp.resource_facts import gcp_facts
from tfstride.providers.gcp.resource_types import (
    GCP_ORG_FOLDER_IAM_RESOURCE_TYPES,
    GCP_PROJECT_IAM_RESOURCE_TYPES,
)
from tfstride.providers.gcp.resource_utils import binding_members


class GcpScopedIamDetectors:
    def detect_project_iam_broad_principal(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        if context.inventory.provider != "gcp":
            return []

        findings: list[Finding] = []
        for binding in context.inventory.by_type(*GCP_PROJECT_IAM_RESOURCE_TYPES):
            binding_findings_before = len(findings)
            for role, member in iam_resource_binding_members(binding):
                if member not in PUBLIC_GCP_IAM_MEMBERS:
                    continue
                condition = iam_binding_condition(binding, role, member)
                severity_reasoning = guardrail_adjusted_severity_reasoning(
                    gcp_org_policy_guardrail_index(context.analysis_indexes),
                    binding,
                    constraints=(ORG_POLICY_ALLOWED_MEMBER_DOMAINS,),
                    internet_exposure=True,
                    privilege_breadth=1,
                    data_sensitivity=0,
                    lateral_movement=1,
                    blast_radius=gcp_iam_condition_limited_score(1, condition, floor=0),
                )
                findings.append(
                    self._finding_factory.build(
                        rule_id=rule_id,
                        severity=severity_reasoning.severity,
                        affected_resources=[binding.address],
                        trust_boundary_id=None,
                        rationale=(
                            f"{binding.display_name} grants `{role}` to `{member}` at project scope. Public "
                            "or broadly authenticated principals can cross into the control plane without an "
                            "organization-owned identity boundary."
                        ),
                        evidence=collect_evidence(
                            evidence_item("iam_binding", [f"member={member}", f"role={role}"]),
                            evidence_item("iam_condition", gcp_iam_condition_evidence_values(condition)),
                            organization_guardrail_evidence(
                                gcp_org_policy_guardrail_index(context.analysis_indexes),
                                binding,
                                ORG_POLICY_ALLOWED_MEMBER_DOMAINS,
                            ),
                        ),
                        severity_reasoning=severity_reasoning,
                    )
                )
            if len(findings) == binding_findings_before:
                _record_unknown_members(context, rule_id, binding)
        return findings

    def detect_project_iam_privileged_role(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        if context.inventory.provider != "gcp":
            return []

        findings: list[Finding] = []
        custom_roles = build_gcp_custom_role_index(context.inventory.resources)
        for binding in context.inventory.by_type(*GCP_PROJECT_IAM_RESOURCE_TYPES):
            findings.extend(
                self._privileged_role_findings(
                    context,
                    rule_id,
                    binding,
                    custom_roles,
                    role_risk=privileged_project_role_risk,
                    scope="project scope",
                    consequence=(
                        "can materially expand control-plane blast radius if the principal is compromised or mis-scoped"
                    ),
                    builtin_consequence=(
                        "and can materially expand control-plane blast radius if the principal is compromised or "
                        "mis-scoped."
                    ),
                    scope_evidence=None,
                )
            )
        return findings

    def detect_org_folder_iam_broad_principal(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        if context.inventory.provider != "gcp":
            return []

        findings: list[Finding] = []
        for binding in context.inventory.by_type(*GCP_ORG_FOLDER_IAM_RESOURCE_TYPES):
            binding_findings_before = len(findings)
            scope = org_folder_scope_description(binding)
            for role, member in iam_resource_binding_members(binding):
                assessment = assess_gcp_broad_iam_member(member)
                if assessment is None:
                    continue
                condition = iam_binding_condition(binding, role, member)
                severity_reasoning = guardrail_adjusted_severity_reasoning(
                    gcp_org_policy_guardrail_index(context.analysis_indexes),
                    binding,
                    constraints=(ORG_POLICY_ALLOWED_MEMBER_DOMAINS,),
                    internet_exposure=assessment.is_public,
                    privilege_breadth=gcp_iam_condition_limited_score(2, condition, floor=1),
                    data_sensitivity=0,
                    lateral_movement=2,
                    blast_radius=gcp_iam_condition_limited_score(2, condition, floor=1),
                )
                findings.append(
                    self._finding_factory.build(
                        rule_id=rule_id,
                        severity=severity_reasoning.severity,
                        affected_resources=[binding.address],
                        trust_boundary_id=None,
                        rationale=(
                            f"{binding.display_name} grants `{role}` to `{member}` at {scope}. Public or "
                            "broad-domain principals at organization or folder scope can expand access across "
                            "many descendant projects and workloads."
                        ),
                        evidence=collect_evidence(
                            evidence_item("iam_binding", [f"member={member}", f"role={role}"]),
                            evidence_item("scope", [scope]),
                            evidence_item("trust_scope", [assessment.scope_description]),
                            evidence_item("iam_condition", gcp_iam_condition_evidence_values(condition)),
                            organization_guardrail_evidence(
                                gcp_org_policy_guardrail_index(context.analysis_indexes),
                                binding,
                                ORG_POLICY_ALLOWED_MEMBER_DOMAINS,
                            ),
                        ),
                        severity_reasoning=severity_reasoning,
                    )
                )
            if len(findings) == binding_findings_before:
                _record_unknown_members(context, rule_id, binding)
        return findings

    def detect_org_folder_iam_privileged_role(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        if context.inventory.provider != "gcp":
            return []

        findings: list[Finding] = []
        custom_roles = build_gcp_custom_role_index(context.inventory.resources)
        for binding in context.inventory.by_type(*GCP_ORG_FOLDER_IAM_RESOURCE_TYPES):
            scope = org_folder_scope_description(binding)
            findings.extend(
                self._privileged_role_findings(
                    context,
                    rule_id,
                    binding,
                    custom_roles,
                    role_risk=privileged_org_folder_role_risk,
                    scope=scope,
                    consequence="can materially expand blast radius if the principal is compromised",
                    builtin_consequence=(
                        "across a high-level resource boundary and can materially expand blast radius if the "
                        "principal is compromised."
                    ),
                    scope_evidence=scope,
                )
            )
        return findings

    def _privileged_role_findings(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
        binding: NormalizedResource,
        custom_roles: GcpCustomRoleIndex,
        *,
        role_risk: Callable[[str | None, GcpCustomRoleIndex], str | None],
        scope: str,
        consequence: str,
        builtin_consequence: str,
        scope_evidence: str | None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        undecided_inputs: list[str] = []
        grants = [(role, member, ()) for role, member in iam_resource_binding_members(binding)]
        for unknown in _unknown_bindings(binding):
            if unknown.role is None:
                # The role could be privileged; the binding is the whole finding.
                undecided_inputs.extend(unknown.inputs)
            else:
                # The role is known and the finding does not depend on who holds it.
                grants.append((unknown.role, UNKNOWN_MEMBER, unknown.inputs))
        for role, member, unknown_inputs in grants:
            risk = role_risk(role, custom_roles)
            if risk is None:
                unknown_permissions = custom_role_unknown_permissions_input(role, custom_roles)
                if unknown_permissions:
                    undecided_inputs.extend([unknown_permissions, *unknown_inputs])
                continue
            condition = None if member == UNKNOWN_MEMBER else iam_binding_condition(binding, role, member)
            severity_reasoning = build_severity_reasoning(
                internet_exposure=False,
                privilege_breadth=gcp_iam_condition_limited_score(2, condition, floor=1),
                data_sensitivity=0,
                lateral_movement=2,
                blast_radius=gcp_iam_condition_limited_score(2, condition, floor=1),
            )
            role_rationale = custom_role_privilege_rationale(risk, consequence=consequence) or (
                f"That role enables {risk} {builtin_consequence}"
            )
            findings.append(
                self._finding_factory.build(
                    rule_id=rule_id,
                    severity=severity_reasoning.severity,
                    affected_resources=[binding.address],
                    trust_boundary_id=None,
                    rationale=(
                        f"{binding.display_name} grants the high-impact GCP role `{role}` to `{member}` "
                        f"at {scope}. {role_rationale}"
                    ),
                    evidence=collect_evidence(
                        evidence_item("iam_binding", [f"member={member}", f"role={role}"]),
                        evidence_item("scope", [scope_evidence] if scope_evidence else []),
                        evidence_item("role_risk", [risk]),
                        evidence_item("iam_condition", gcp_iam_condition_evidence_values(condition)),
                        evidence_item("custom_role_permissions", custom_role_permissions(role, custom_roles)),
                        unknown_input_evidence(unknown_inputs),
                    ),
                    severity_reasoning=severity_reasoning,
                )
            )
        if undecided_inputs and not findings:
            context.undecided.record(
                rule_id=rule_id,
                affected_resources=[binding.address],
                unknown_inputs=undecided_inputs,
            )
        return findings


UNKNOWN_MEMBER = "<unknown until apply>"


def _record_unknown_members(context: RuleEvaluationContext, rule_id: str, binding: NormalizedResource) -> None:
    # Broad-principal rules key on the member alone, so an unknown member is the whole
    # finding and leaves the rule undecided.
    inputs = [value for unknown in _unknown_bindings(binding) if not unknown.members for value in unknown.inputs]
    if inputs:
        context.undecided.record(rule_id=rule_id, affected_resources=[binding.address], unknown_inputs=inputs)


@dataclass(frozen=True, slots=True)
class _UnknownBinding:
    role: str | None
    members: tuple[str, ...]
    inputs: tuple[str, ...]


def _unknown_bindings(resource: NormalizedResource) -> list[_UnknownBinding]:
    """Bindings on a project, folder, or organization IAM resource with unknown role or members."""
    members_attribute = "members" if resource.resource_type.endswith("_iam_binding") else "member"
    unknown: list[_UnknownBinding] = []
    for binding in gcp_facts(resource).bindings:
        role_unknown = binding.get("role_state") == "unknown"
        members_unknown = binding.get("members_state") == "unknown"
        if not role_unknown and not members_unknown:
            continue
        if members_unknown:
            unknown.append(
                _UnknownBinding(
                    role=None if role_unknown else str(binding.get("role") or "") or None,
                    members=(),
                    inputs=tuple(
                        [
                            *([f"{resource.address}.role"] if role_unknown else []),
                            f"{resource.address}.{members_attribute}",
                        ]
                    ),
                )
            )
        else:
            unknown.append(
                _UnknownBinding(
                    role=None,
                    members=tuple(binding_members(binding)),
                    inputs=(f"{resource.address}.role",),
                )
            )
    return unknown
