"""Role-assignment inputs that are only known after apply.

Decoration records each undecided input on the assignment record as
``unknown_inputs`` (``<address>.<attribute>``). An input counts as undecided only
when the plan leaves it unknown and nothing in the plan filled it, so a value that
symbolic resolution recovered is not reported. Rules read these records to apply the
unknown-input policy in :mod:`tfstride.analysis.undecided`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from tfstride.models import NormalizedResource
from tfstride.providers.azure.arm_scope import assignment_field_unknown
from tfstride.providers.azure.resource_facts import azure_facts

UNKNOWN_INPUTS_KEY = "unknown_inputs"

_ROLE_FIELDS = ("role_definition_name", "role_definition_id")


def role_assignment_unknown_inputs(assignment: NormalizedResource) -> list[str]:
    """Undecided role and scope inputs of an assignment, after symbolic resolution."""
    facts = azure_facts(assignment)
    inputs: list[str] = []
    role_known = bool(facts.role_definition_name or facts.role_definition_id or facts.resolved_role_definition_address)
    if not role_known:
        inputs.extend(
            f"{assignment.address}.{field}" for field in _ROLE_FIELDS if assignment_field_unknown(assignment, field)
        )
    scope_known = bool(facts.role_assignment_scope or facts.role_assignment_target_resource_address)
    if not scope_known and assignment_field_unknown(assignment, "scope"):
        inputs.append(f"{assignment.address}.scope")
    return inputs


def unresolved_principal_inputs(assignment: NormalizedResource) -> list[str]:
    """The principal input when it is unknown and no reference names an identity in the plan."""
    facts = azure_facts(assignment)
    if facts.principal_id or facts.resolved_managed_identity_address:
        return []
    if not assignment_field_unknown(assignment, "principal_id"):
        return []
    return [f"{assignment.address}.principal_id"]


def record_unknown_inputs(record: Mapping[str, Any]) -> list[str]:
    return [str(value) for value in record.get(UNKNOWN_INPUTS_KEY, []) if value]


def record_role_unknown(record: Mapping[str, Any]) -> bool:
    return any(value.endswith(_ROLE_FIELDS) for value in record_unknown_inputs(record))


def record_scope_unknown(record: Mapping[str, Any]) -> bool:
    return any(value.endswith(".scope") for value in record_unknown_inputs(record))


def records_unknown_inputs(records: Iterable[Mapping[str, Any]]) -> list[str]:
    return list(dict.fromkeys(value for record in records for value in record_unknown_inputs(record)))
