from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from tfstride.models import NormalizedResource, SecurityGroupRule

# Condition keys that restrict a wildcard principal to a bounded set of callers. Operators must
# be positive matches that fail when the key is absent, so negations, `IfExists`, and
# `ForAllValues` never count as narrowing.
_PUBLIC_ACCESS_NARROWING_KEYS = frozenset(
    {
        "aws:principalaccount",
        "aws:principalarn",
        "aws:principalorgid",
        "aws:principalorgpaths",
        "aws:sourceaccount",
        "aws:sourcearn",
        "aws:sourcevpc",
        "aws:sourcevpce",
    }
)
_PUBLIC_ACCESS_NARROWING_OPERATORS = frozenset(
    {
        "stringequals",
        "stringlike",
        "arnequals",
        "arnlike",
    }
)
_PUBLIC_ACCESS_NARROWING_OPERATOR_PREFIXES = ("", "foranyvalue:")


def policy_allows_public_access(policy_document: Mapping[str, Any] | None) -> bool:
    if not isinstance(policy_document, Mapping):
        return False

    raw_statements = policy_document.get("Statement", [])
    if isinstance(raw_statements, Mapping):
        raw_statements = [raw_statements]
    elif not isinstance(raw_statements, list):
        raw_statements = [raw_statements]

    for statement in raw_statements:
        if not isinstance(statement, Mapping):
            continue
        if statement.get("Effect") != "Allow":
            continue
        if not _principal_allows_public_access(statement.get("Principal")):
            continue
        if _condition_narrows_public_access(statement.get("Condition")):
            continue
        return True
    return False


def describe_security_group_rule(security_group: NormalizedResource, rule: SecurityGroupRule) -> str:
    port_range = format_port_range(rule)
    sources = list(rule.cidr_blocks) + list(rule.ipv6_cidr_blocks)
    if rule.referenced_security_group_ids:
        sources.extend(rule.referenced_security_group_ids)
    source_text = ", ".join(sorted(sources)) if sources else "unspecified sources"
    description = f"{security_group.address} {rule.direction} {rule.protocol} {port_range} from {source_text}"
    if rule.description:
        return f"{description} ({rule.description})"
    return description


def format_port_range(rule: SecurityGroupRule) -> str:
    if rule.protocol == "-1":
        return "all ports"
    if rule.from_port is None or rule.to_port is None:
        return "unspecified ports"
    if rule.from_port == rule.to_port:
        return str(rule.from_port)
    return f"{rule.from_port}-{rule.to_port}"


def parse_aws_account_id(value: str | None, *, allow_bare: bool = False) -> str | None:
    if not value:
        return None
    text = value.strip()
    if allow_bare and text.isdigit() and len(text) == 12:
        return text
    if not text.startswith("arn:"):
        return None
    parts = text.split(":")
    if len(parts) < 5:
        return None
    account_id = parts[4]
    if not account_id.isdigit() or len(account_id) != 12:
        return None
    return account_id


def _principal_allows_public_access(principal: Any) -> bool:
    if isinstance(principal, str):
        return principal == "*"
    if isinstance(principal, Mapping):
        return any(_principal_allows_public_access(value) for value in principal.values())
    if isinstance(principal, list):
        return any(_principal_allows_public_access(item) for item in principal)
    return False


def _condition_narrows_public_access(condition: Any) -> bool:
    if not isinstance(condition, Mapping):
        return False
    for operator, keyed_values in condition.items():
        if not isinstance(operator, str) or not isinstance(keyed_values, Mapping):
            continue
        if not _is_narrowing_operator(operator):
            continue
        for key, raw_values in keyed_values.items():
            if not isinstance(key, str) or key.lower() not in _PUBLIC_ACCESS_NARROWING_KEYS:
                continue
            if _condition_values_are_bounded(raw_values):
                return True
    return False


def _is_narrowing_operator(operator: str) -> bool:
    normalized = operator.lower()
    return any(
        normalized == f"{prefix}{base}"
        for prefix in _PUBLIC_ACCESS_NARROWING_OPERATOR_PREFIXES
        for base in _PUBLIC_ACCESS_NARROWING_OPERATORS
    )


def _condition_values_are_bounded(raw_values: Any) -> bool:
    values = raw_values if isinstance(raw_values, list) else [raw_values]
    if not values:
        return False
    # Values are alternatives, so a single unbounded pattern leaves the statement open.
    return all(isinstance(value, str) and value.strip("*?") for value in values)
