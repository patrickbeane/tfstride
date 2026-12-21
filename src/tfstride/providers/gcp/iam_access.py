from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from tfstride.models import NormalizedResource, ResourceInventory, TerraformReferenceResolutionState
from tfstride.providers.gcp.constants import PUBLIC_GCP_IAM_MEMBERS
from tfstride.providers.gcp.resource_facts import gcp_facts
from tfstride.providers.gcp.resource_types import GcpResourceType
from tfstride.providers.gcp.resource_utils import binding_members, service_account_member

GCP_PUBSUB_DATA_ACCESS_ROLES = frozenset(
    {
        "roles/editor",
        "roles/owner",
        "roles/pubsub.admin",
        "roles/pubsub.editor",
        "roles/pubsub.publisher",
        "roles/pubsub.subscriber",
    }
)
GCP_BIGQUERY_DATA_ACCESS_ROLES = frozenset(
    {
        "roles/bigquery.admin",
        "roles/bigquery.dataEditor",
        "roles/bigquery.dataOwner",
        "roles/bigquery.dataViewer",
        "roles/editor",
        "roles/owner",
    }
)
GCP_SECRET_ACCESS_ROLES = frozenset(
    {
        "roles/editor",
        "roles/owner",
        "roles/secretmanager.admin",
        "roles/secretmanager.secretAccessor",
    }
)
GCP_KMS_ACCESS_ROLES = frozenset(
    {
        "roles/cloudkms.admin",
        "roles/cloudkms.cryptoKeyDecrypter",
        "roles/cloudkms.cryptoKeyEncrypterDecrypter",
        "roles/editor",
        "roles/owner",
    }
)

GCP_GCS_DATA_ACCESS_ROLES = frozenset(
    {
        "roles/editor",
        "roles/owner",
        "roles/storage.admin",
        "roles/storage.objectAdmin",
        "roles/storage.objectCreator",
        "roles/storage.objectUser",
        "roles/storage.objectViewer",
    }
)
GCP_CLOUD_SQL_DATA_ACCESS_ROLES = frozenset(
    {
        "roles/cloudsql.admin",
        "roles/cloudsql.client",
        "roles/editor",
        "roles/owner",
    }
)


@dataclass(frozen=True, slots=True)
class GcpIamMemberAssessment:
    member: str
    scope_description: str
    is_public: bool = False
    is_broad: bool = False


@dataclass(frozen=True, slots=True)
class GcpIamConditionAssessment:
    condition: Mapping[str, Any]
    category: str
    description: str
    is_constraining: bool = False


def assess_gcp_iam_condition(value: Mapping[str, Any] | None) -> GcpIamConditionAssessment | None:
    condition = _binding_condition(value)
    if not condition:
        return None
    expression = str(condition.get("expression") or "").strip()
    normalized_expression = expression.lower()
    if _expression_has_any(normalized_expression, ("request.time", "timestamp(", "duration(")):
        return GcpIamConditionAssessment(
            condition=condition,
            category="time_limited",
            description="IAM grant has a time-based condition",
            is_constraining=True,
        )
    if _expression_has_any(
        normalized_expression,
        ("resource.name", "resource.type", "resource.service", "resource.matchtag", "resource.matchtagid"),
    ):
        return GcpIamConditionAssessment(
            condition=condition,
            category="resource_scoped",
            description="IAM grant has a resource-scoping condition",
            is_constraining=True,
        )
    if _expression_has_any(
        normalized_expression,
        ("principal.", "request.auth", "google.subject", "attribute."),
    ):
        return GcpIamConditionAssessment(
            condition=condition,
            category="principal_scoped",
            description="IAM grant has a principal-scoping condition",
            is_constraining=True,
        )
    return GcpIamConditionAssessment(
        condition=condition,
        category="unclassified",
        description="IAM grant has an unclassified condition",
        is_constraining=False,
    )


def gcp_iam_condition_evidence_values(value: Mapping[str, Any] | None) -> list[str]:
    assessment = assess_gcp_iam_condition(value)
    if assessment is None:
        return []
    condition = assessment.condition
    values = [
        f"category={assessment.category}",
        f"constraining={str(assessment.is_constraining).lower()}",
    ]
    title = condition.get("title")
    if title:
        values.append(f"title={title}")
    description = condition.get("description")
    if description:
        values.append(f"description={description}")
    expression = condition.get("expression")
    if expression:
        values.append(f"expression={expression}")
    return values


def gcp_iam_condition_limited_score(
    score: int,
    value: Mapping[str, Any] | None,
    *,
    floor: int = 0,
) -> int:
    assessment = assess_gcp_iam_condition(value)
    if assessment is None or not assessment.is_constraining:
        return score
    return max(floor, score - 1)


def iam_binding_condition(
    resource: NormalizedResource,
    role: str,
    member: str,
) -> Mapping[str, Any] | None:
    matched_condition: Mapping[str, Any] | None = None
    matched = False
    for binding in gcp_facts(resource).bindings:
        binding_role = str(binding.get("role") or "unknown role").strip()
        if binding_role != str(role).strip():
            continue
        if member not in binding_members(binding):
            continue
        matched = True
        condition = _binding_condition(binding)
        if condition is None:
            return None
        if matched_condition is not None and condition != matched_condition:
            return None
        matched_condition = condition
    if not matched:
        return None
    return matched_condition


def assess_gcp_sensitive_iam_member(
    member: str,
    resource_project: str | None,
) -> GcpIamMemberAssessment | None:
    normalized_member = str(member).strip()
    if not normalized_member:
        return None
    if normalized_member in PUBLIC_GCP_IAM_MEMBERS:
        return GcpIamMemberAssessment(
            member=normalized_member,
            scope_description=f"member is public GCP principal `{normalized_member}`",
            is_public=True,
            is_broad=True,
        )
    if normalized_member.startswith("domain:"):
        return GcpIamMemberAssessment(
            member=normalized_member,
            scope_description="member grants a whole Google Workspace domain",
            is_broad=True,
        )
    if normalized_member.startswith("serviceAccount:"):
        service_account_project = _service_account_project(normalized_member)
        if resource_project and service_account_project and service_account_project != resource_project:
            return GcpIamMemberAssessment(
                member=normalized_member,
                scope_description=(
                    f"service account belongs to project `{service_account_project}`, "
                    f"outside resource project `{resource_project}`"
                ),
            )
    return None


def assess_gcp_broad_iam_member(member: str) -> GcpIamMemberAssessment | None:
    normalized_member = str(member).strip()
    if not normalized_member:
        return None
    if normalized_member in PUBLIC_GCP_IAM_MEMBERS:
        return GcpIamMemberAssessment(
            member=normalized_member,
            scope_description=f"member is public GCP principal `{normalized_member}`",
            is_public=True,
            is_broad=True,
        )
    if normalized_member.startswith("domain:"):
        return GcpIamMemberAssessment(
            member=normalized_member,
            scope_description="member grants a whole Google Workspace domain",
            is_broad=True,
        )
    return None


def broad_resource_iam_bindings(
    resource: NormalizedResource,
    allowed_roles: frozenset[str],
) -> list[tuple[str, str, str, GcpIamMemberAssessment, Mapping[str, Any] | None]]:
    matches: list[tuple[str, str, str, GcpIamMemberAssessment, Mapping[str, Any] | None]] = []
    seen: set[tuple[str, str, str]] = set()
    for binding in gcp_facts(resource).bindings:
        role = str(binding.get("role") or "unknown role").strip()
        if role not in allowed_roles:
            continue
        source = str(binding.get("source") or "").strip()
        for member in binding_members(binding):
            assessment = assess_gcp_broad_iam_member(member)
            if assessment is None:
                continue
            key = (source, role, assessment.member)
            if key in seen:
                continue
            seen.add(key)
            matches.append((source, role, assessment.member, assessment, _binding_condition(binding)))
    return matches


def undecided_iam_binding_inputs(
    resource: NormalizedResource,
    *,
    role_matches: Callable[[str], bool],
    member_matches: Callable[[str], bool],
) -> tuple[list[str], list[str]]:
    """Unknown bindings on ``resource`` that could still produce a rule's match.

    A binding whose known role cannot match, or whose known members cannot match,
    cannot change the outcome and is ignored. Returns the source addresses and the
    unknown inputs of the bindings that remain.
    """
    sources: list[str] = []
    inputs: list[str] = []
    for binding in gcp_facts(resource).unknown_bindings:
        if not binding.get("role_unknown") and not role_matches(str(binding.get("role") or "")):
            continue
        if not binding.get("members_unknown") and not any(
            member_matches(member) for member in binding_members(binding)
        ):
            continue
        source = str(binding.get("source") or "")
        if source and source not in sources:
            sources.append(source)
        inputs.extend(value for value in binding.get("unknown_inputs", []) if value not in inputs)
    return sources, inputs


def iam_resource_binding_members(resource: NormalizedResource) -> list[tuple[str, str]]:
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
        role = str(binding.get("role") or "unknown role")
        for member in binding_members(binding):
            members.append((role, member))
    return members


def org_folder_scope_description(resource: NormalizedResource) -> str:
    facts = gcp_facts(resource)
    if resource.resource_type.startswith("google_organization_iam_"):
        if facts.organization_id:
            return f"organization scope `{facts.organization_id}`"
        return "organization scope"
    if facts.folder_id:
        return f"folder scope `{facts.folder_id}`"
    return "folder scope"


def _service_account_project(member: str) -> str | None:
    email = member.split(":", 1)[1] if ":" in member else member
    suffix = ".iam.gserviceaccount.com"
    if not email.endswith(suffix) or "@" not in email:
        return None
    domain = email.split("@", 1)[1]
    return domain[: -len(suffix)] or None


def _binding_condition(value: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    if "condition" in value:
        raw_condition = value.get("condition")
    elif any(key in value for key in ("title", "description", "expression")):
        raw_condition = value
    else:
        return None
    if not isinstance(raw_condition, Mapping):
        return None
    condition = {str(key): raw_value for key, raw_value in raw_condition.items() if raw_value not in (None, "", [])}
    return condition or None


def _expression_has_any(expression: str, tokens: tuple[str, ...]) -> bool:
    return any(token in expression for token in tokens)


# Shown in place of a member that is only known after apply.
UNKNOWN_MEMBER = "<unknown until apply>"
_SERVICE_ACCOUNT_IDENTITY_REFERENCE_SUFFIXES = (".email", ".member")


def in_plan_service_account_members(resource: NormalizedResource, attribute: str) -> tuple[str, ...]:
    """Placeholder members for an unknown member value built from in-plan service accounts.

    `serviceAccount:${google_service_account.x.email}` is unknown until the account
    exists, but its configuration expression resolves symbolically to that account.
    Such a member is an in-plan workload identity: never public, domain-wide, or in a
    foreign project. Returns `serviceAccount:<address>` per account, or nothing when
    the expression references anything else.
    """
    for resolution in resource.reference_resolutions:
        if resolution.path != (attribute,) or resolution.state is not TerraformReferenceResolutionState.SYMBOLIC:
            continue
        resource.mark_reference_consumed(resolution.path)
        targets = resolution.targets
        if targets and all(
            target.address.rsplit(".", 2)[-2] == "google_service_account"
            and target.reference.endswith(_SERVICE_ACCOUNT_IDENTITY_REFERENCE_SUFFIXES)
            for target in targets
        ):
            return tuple(dict.fromkeys(f"serviceAccount:{target.address}" for target in targets))
    return ()


def member_identities(member: str, inventory: ResourceInventory) -> set[str]:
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


@dataclass(frozen=True, slots=True)
class ScopedUnknownBinding:
    """An unknown binding. `role` is None when the role is unknown; `members` is empty
    when the members are unknown and not resolved to in-plan service accounts."""

    role: str | None
    members: tuple[str, ...]
    inputs: tuple[str, ...]


def scoped_unknown_bindings(resource: NormalizedResource) -> list[ScopedUnknownBinding]:
    """Bindings on a project, folder, or organization IAM resource with unknown role or members."""
    members_attribute = "members" if resource.resource_type.endswith("_iam_binding") else "member"
    unknown: list[ScopedUnknownBinding] = []
    for binding in gcp_facts(resource).bindings:
        role_unknown = binding.get("role_state") == "unknown"
        members_unknown = binding.get("members_state") == "unknown"
        if not role_unknown and not members_unknown:
            continue
        if members_unknown:
            unknown.append(
                ScopedUnknownBinding(
                    role=None if role_unknown else str(binding.get("role") or "") or None,
                    members=in_plan_service_account_members(resource, members_attribute),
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
                ScopedUnknownBinding(
                    role=None,
                    members=tuple(binding_members(binding)),
                    inputs=(f"{resource.address}.role",),
                )
            )
    return unknown
