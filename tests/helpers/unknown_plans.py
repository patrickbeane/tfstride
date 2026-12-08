from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from tests.helpers.paths import FIXTURES_DIR
from tfstride.app import TfStride
from tfstride.models import AnalysisResult, Finding


def analyze_with_unknown(
    fixture: str,
    unknown: dict[str, list[str]],
    *,
    expressions: dict[str, dict[str, Any]] | None = None,
    provider: str | None = None,
) -> AnalysisResult:
    """Analyze a GCP fixture with the given attributes of each address made unknown.

    `expressions` adds configuration expressions per address, as Terraform emits them
    for references to other resources.
    """
    provider = provider or "gcp"
    payload = json.loads((FIXTURES_DIR / provider / fixture).read_text(encoding="utf-8"))
    if expressions:
        # Real plans list every resource in `configuration`; references only resolve to
        # resources that appear there.
        entries = payload.setdefault("configuration", {}).setdefault("root_module", {}).setdefault("resources", [])
        configured = {entry["address"]: entry for entry in entries}
        for item in payload["planned_values"]["root_module"]["resources"]:
            if item["address"] not in configured:
                configured[item["address"]] = {
                    "address": item["address"],
                    "mode": "managed",
                    "type": item["type"],
                    "name": item["name"],
                }
                entries.append(configured[item["address"]])
        for address, resource_expressions in expressions.items():
            configured[address].setdefault("expressions", {}).update(resource_expressions)
    resources = {item["address"]: item for item in payload["planned_values"]["root_module"]["resources"]}
    changes = payload.setdefault("resource_changes", []) or []
    payload["resource_changes"] = changes
    for address, attributes in unknown.items():
        for attribute in attributes:
            resources[address]["values"].pop(attribute, None)
        changes.append(
            {
                "address": address,
                "change": {"actions": ["create"], "after_unknown": dict.fromkeys(attributes, True)},
            }
        )
    with tempfile.TemporaryDirectory() as tmp_dir:
        plan_path = Path(tmp_dir) / "plan.json"
        plan_path.write_text(json.dumps(payload), encoding="utf-8")
        return TfStride(provider=provider).analyze_plan(plan_path)


def undecided(result: AnalysisResult) -> dict[str, dict[str, Any]]:
    return {
        observation.observation_id.removesuffix("-input-unknown"): {
            "affected_resources": observation.affected_resources,
            **{item.key: item.values for item in observation.evidence},
        }
        for observation in result.observations
        if observation.observation_id.endswith("-input-unknown")
    }


def findings_for(result: AnalysisResult, rule_id: str) -> list[Finding]:
    return [finding for finding in result.findings if finding.rule_id == rule_id]
