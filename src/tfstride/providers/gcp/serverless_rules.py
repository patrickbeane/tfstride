from __future__ import annotations

from tfstride.analysis.finding_helpers import collect_evidence, dedupe_addresses, evidence_item
from tfstride.analysis.rule_definitions import RuleEvaluationContext
from tfstride.models import BoundaryType, Finding, NormalizedResource
from tfstride.providers.gcp.constants import PUBLIC_GCP_IAM_MEMBERS
from tfstride.providers.gcp.iam_access import (
    gcp_iam_condition_evidence_values,
    gcp_iam_condition_limited_score,
    undecided_iam_binding_inputs,
)
from tfstride.providers.gcp.indexes import gcp_org_policy_guardrail_index
from tfstride.providers.gcp.org_policy_evidence import organization_guardrail_evidence
from tfstride.providers.gcp.org_policy_guardrails import ORG_POLICY_ALLOWED_MEMBER_DOMAINS
from tfstride.providers.gcp.org_policy_severity import guardrail_adjusted_severity_reasoning
from tfstride.providers.gcp.resource_facts import gcp_facts
from tfstride.providers.gcp.resource_types import (
    GCP_CLOUD_FUNCTION_RESOURCE_TYPES,
    GCP_CLOUD_RUN_RESOURCE_TYPES,
)
from tfstride.providers.gcp.resource_utils import binding_members

_CLOUD_RUN_PUBLIC_INVOKER_ROLES = frozenset({"roles/run.invoker", "roles/run.servicesInvoker"})
_CLOUD_FUNCTION_PUBLIC_INVOKER_ROLES = frozenset({"roles/cloudfunctions.invoker"})


class GcpServerlessRuleDetectors:
    def detect_cloud_run_public_invoker(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        if context.inventory.provider != "gcp":
            return []

        findings: list[Finding] = []
        for service in context.inventory.by_type(*GCP_CLOUD_RUN_RESOURCE_TYPES):
            public_invokers = _cloud_run_public_invoker_bindings(service)
            invoker_iam_check_disabled = gcp_facts(service).cloud_run_invoker_iam_disabled is True
            if not service.public_exposure or (not public_invokers and not invoker_iam_check_disabled):
                _record_undecided_public_invoker(context, rule_id, service)
                continue
            condition = _public_invoker_condition(public_invokers)
            severity_reasoning = guardrail_adjusted_severity_reasoning(
                gcp_org_policy_guardrail_index(context.analysis_indexes),
                service,
                constraints=(ORG_POLICY_ALLOWED_MEMBER_DOMAINS,),
                internet_exposure=True,
                privilege_breadth=0,
                data_sensitivity=0,
                lateral_movement=0,
                blast_radius=gcp_iam_condition_limited_score(1, condition, floor=0),
            )
            boundary = context.boundary_index.get((BoundaryType.INTERNET_TO_SERVICE, "internet", service.address))
            affected_resources = dedupe_addresses([service.address, *[source for source, _, _, _ in public_invokers]])
            findings.append(
                self._finding_factory.build(
                    rule_id=rule_id,
                    severity=severity_reasoning.severity,
                    affected_resources=affected_resources,
                    trust_boundary_id=boundary.identifier if boundary else None,
                    rationale=_cloud_run_public_access_rationale(
                        service,
                        invoker_iam_check_disabled=invoker_iam_check_disabled,
                    ),
                    evidence=collect_evidence(
                        evidence_item(
                            "public_invoker_bindings",
                            [
                                f"source={source}; role={role}; member={member}"
                                for source, role, member, _ in public_invokers
                            ],
                        ),
                        evidence_item("iam_condition", gcp_iam_condition_evidence_values(condition)),
                        evidence_item("public_access_reasons", service.public_access_reasons),
                        evidence_item("public_exposure_reasons", service.public_exposure_reasons),
                        organization_guardrail_evidence(
                            gcp_org_policy_guardrail_index(context.analysis_indexes),
                            service,
                            ORG_POLICY_ALLOWED_MEMBER_DOMAINS,
                        ),
                    ),
                    severity_reasoning=severity_reasoning,
                )
            )
        return findings

    def detect_cloud_function_public_invoker(
        self,
        context: RuleEvaluationContext,
        rule_id: str,
    ) -> list[Finding]:
        if context.inventory.provider != "gcp":
            return []

        findings: list[Finding] = []
        for function in context.inventory.by_type(*GCP_CLOUD_FUNCTION_RESOURCE_TYPES):
            public_invokers = _cloud_function_public_invoker_bindings(function)
            if not function.public_exposure or not public_invokers:
                _record_undecided_public_invoker(context, rule_id, function)
                continue
            condition = _public_invoker_condition(public_invokers)
            severity_reasoning = guardrail_adjusted_severity_reasoning(
                gcp_org_policy_guardrail_index(context.analysis_indexes),
                function,
                constraints=(ORG_POLICY_ALLOWED_MEMBER_DOMAINS,),
                internet_exposure=True,
                privilege_breadth=0,
                data_sensitivity=0,
                lateral_movement=0,
                blast_radius=gcp_iam_condition_limited_score(1, condition, floor=0),
            )
            boundary = context.boundary_index.get((BoundaryType.INTERNET_TO_SERVICE, "internet", function.address))
            affected_resources = dedupe_addresses([function.address, *[source for source, _, _, _ in public_invokers]])
            findings.append(
                self._finding_factory.build(
                    rule_id=rule_id,
                    severity=severity_reasoning.severity,
                    affected_resources=affected_resources,
                    trust_boundary_id=boundary.identifier if boundary else None,
                    rationale=(
                        f"{function.display_name} allows public HTTP access and grants Cloud Functions "
                        "invoke permission to public GCP principals. Unauthenticated internet clients can "
                        "reach the function entry point without an organization-owned identity boundary."
                    ),
                    evidence=collect_evidence(
                        evidence_item(
                            "public_invoker_bindings",
                            [
                                f"source={source}; role={role}; member={member}"
                                for source, role, member, _ in public_invokers
                            ],
                        ),
                        evidence_item("iam_condition", gcp_iam_condition_evidence_values(condition)),
                        evidence_item("public_access_reasons", function.public_access_reasons),
                        evidence_item("public_exposure_reasons", function.public_exposure_reasons),
                        organization_guardrail_evidence(
                            gcp_org_policy_guardrail_index(context.analysis_indexes),
                            function,
                            ORG_POLICY_ALLOWED_MEMBER_DOMAINS,
                        ),
                    ),
                    severity_reasoning=severity_reasoning,
                )
            )
        return findings


def _cloud_run_public_access_rationale(
    service: NormalizedResource,
    *,
    invoker_iam_check_disabled: bool,
) -> str:
    if invoker_iam_check_disabled:
        return (
            f"{service.display_name} allows public ingress and disables the Cloud Run Invoker IAM check. "
            "Unauthenticated internet clients can reach the service entry point without an "
            "organization-owned identity boundary."
        )
    return (
        f"{service.display_name} allows public ingress and grants Cloud Run invoke permission to public "
        "GCP principals. Unauthenticated internet clients can reach the service entry point without an "
        "organization-owned identity boundary."
    )


def unknown_public_invoker_inputs(resource: NormalizedResource) -> tuple[list[str], list[str]]:
    """Unknown bindings that could make a serverless workload with public ingress public.

    Exposure needs public ingress and a public invoker. Returns the sources and unknown
    inputs of bindings that could grant an invoker role to a public member, or nothing
    when ingress is not public or the resource is not a serverless workload.
    """
    if resource.resource_type in GCP_CLOUD_RUN_RESOURCE_TYPES:
        invoker_roles = _CLOUD_RUN_PUBLIC_INVOKER_ROLES
    elif resource.resource_type in GCP_CLOUD_FUNCTION_RESOURCE_TYPES:
        invoker_roles = _CLOUD_FUNCTION_PUBLIC_INVOKER_ROLES
    else:
        return [], []
    if not resource.public_access_configured:
        return [], []
    return undecided_iam_binding_inputs(
        resource,
        role_matches=lambda role: role in invoker_roles,
        member_matches=lambda member: member in PUBLIC_GCP_IAM_MEMBERS,
    )


def _record_undecided_public_invoker(
    context: RuleEvaluationContext,
    rule_id: str,
    resource: NormalizedResource,
) -> None:
    # With ingress already public, the unknown invoker binding is the whole finding.
    sources, unknown_inputs = unknown_public_invoker_inputs(resource)
    if unknown_inputs:
        context.undecided.record(
            rule_id=rule_id,
            affected_resources=dedupe_addresses([resource.address, *sources]),
            unknown_inputs=unknown_inputs,
        )


def _cloud_run_public_invoker_bindings(resource: NormalizedResource) -> list[tuple[str, str, str, dict | None]]:
    return _public_invoker_bindings(resource, _CLOUD_RUN_PUBLIC_INVOKER_ROLES)


def _cloud_function_public_invoker_bindings(resource: NormalizedResource) -> list[tuple[str, str, str, dict | None]]:
    return _public_invoker_bindings(resource, _CLOUD_FUNCTION_PUBLIC_INVOKER_ROLES)


def _public_invoker_bindings(
    resource: NormalizedResource,
    invoker_roles: frozenset[str],
) -> list[tuple[str, str, str, dict | None]]:
    bindings: list[tuple[str, str, str, dict | None]] = []
    for binding in gcp_facts(resource).bindings:
        if binding.get("condition_state") == "unknown":
            continue
        role = str(binding.get("role") or "").strip()
        if role not in invoker_roles:
            continue
        source = str(binding.get("source") or "").strip()
        for member in binding_members(binding):
            if member in PUBLIC_GCP_IAM_MEMBERS:
                condition = binding.get("condition") if isinstance(binding.get("condition"), dict) else None
                bindings.append((source, role, member, condition))
    return bindings


def _public_invoker_condition(
    bindings: list[tuple[str, str, str, dict | None]],
) -> dict | None:
    matched_condition: dict | None = None
    for _, _, _, condition in bindings:
        if not condition:
            return None
        if matched_condition is not None and condition != matched_condition:
            return None
        matched_condition = condition
    return matched_condition
