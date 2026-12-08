from __future__ import annotations

import copy
from typing import Any


def with_unknown_reference(
    payload: dict[str, Any],
    address: str,
    path: tuple[str | int, ...],
    references: list[str],
) -> dict[str, Any]:
    """Make one attribute unknown and reference `references`, as a first-apply plan does."""
    mutated = copy.deepcopy(payload)
    resources = {item["address"]: item for item in mutated["planned_values"]["root_module"]["resources"]}
    head, *rest = path
    values = resources[address]["values"]
    if rest:
        index, attribute = rest
        assert isinstance(head, str) and isinstance(index, int) and isinstance(attribute, str)
        values[head][index].pop(attribute)
        after_unknown: Any = [{} for _ in values[head]]
        after_unknown[index] = {attribute: True}
        expression: Any = [{} for _ in values[head]]
        expression[index] = {attribute: {"references": references}}
    else:
        assert isinstance(head, str)
        values.pop(head)
        after_unknown = True
        expression = {"references": references}
    mutated.setdefault("resource_changes", []).append(
        {"address": address, "change": {"actions": ["create"], "after_unknown": {head: after_unknown}}}
    )
    entries = mutated.setdefault("configuration", {}).setdefault("root_module", {}).setdefault("resources", [])
    configured = {entry["address"]: entry for entry in entries}
    for item in resources.values():
        if item["address"] not in configured:
            configured[item["address"]] = {
                "address": item["address"],
                "mode": "managed",
                "type": item["type"],
                "name": item["name"],
            }
            entries.append(configured[item["address"]])
    configured[address].setdefault("expressions", {})[head] = expression
    return mutated
