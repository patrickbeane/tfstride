"""Rule evaluations that could not be decided because a security input is unknown at plan time.

A rule that depends on a value Terraform only knows after apply must not go quiet,
because a quiet rule lets the policy gate pass with no explanation. Rules use one of
two outcomes instead:

* **Fail closed.** High-severity path findings, where every other link of the path
  is established and only the unknown input is open, are still reported at the
  severity the worst-case value would produce, with ``unknown_inputs`` evidence.
  Build that evidence with :func:`unknown_input_evidence`.
* **Observe.** Every other rule records the undecided evaluation with
  :meth:`UndecidedRuleRecorder.record`. The engine reports it as an
  ``analysis-uncertainty`` observation that names the rule, instead of a finding.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from tfstride.analysis.finding_helpers import evidence_item
from tfstride.analysis.rule_registry import RuleRegistry
from tfstride.models import EvidenceItem, Finding, Observation, Severity, SeverityReasoning

if TYPE_CHECKING:
    from tfstride.analysis.rule_definitions import RuleEvaluationContext

UNDECIDED_OBSERVATION_CATEGORY = "analysis-uncertainty"
UNKNOWN_INPUTS_EVIDENCE_KEY = "unknown_inputs"


@dataclass(frozen=True, slots=True)
class UndecidedRuleEvaluation:
    rule_id: str
    affected_resources: tuple[str, ...]
    unknown_inputs: tuple[str, ...]


@dataclass(slots=True)
class UndecidedRuleRecorder:
    """Collects undecided evaluations during one rule-engine run."""

    _records: list[UndecidedRuleEvaluation] = field(default_factory=list)

    def record(
        self,
        *,
        rule_id: str,
        affected_resources: Sequence[str],
        unknown_inputs: Iterable[str],
    ) -> None:
        inputs = tuple(dict.fromkeys(value for value in unknown_inputs if value))
        if not inputs:
            raise ValueError("An undecided rule evaluation must name at least one unknown input.")
        if not affected_resources:
            raise ValueError("An undecided rule evaluation must name at least one affected resource.")
        self._records.append(
            UndecidedRuleEvaluation(
                rule_id=rule_id,
                affected_resources=tuple(dict.fromkeys(affected_resources)),
                unknown_inputs=inputs,
            )
        )

    def records(self) -> tuple[UndecidedRuleEvaluation, ...]:
        return tuple(self._records)


def unknown_input_evidence(unknown_inputs: Iterable[str]) -> EvidenceItem | None:
    """Evidence for a fail-closed finding reported while one of its inputs is unknown."""
    return evidence_item(UNKNOWN_INPUTS_EVIDENCE_KEY, sorted(set(unknown_inputs)))


def finding_unknown_inputs(finding: Finding) -> tuple[str, ...]:
    """The unknown inputs a fail-closed finding was reported for, or () for a decided one."""
    for item in finding.evidence:
        if item.key == UNKNOWN_INPUTS_EVIDENCE_KEY:
            return tuple(item.values)
    return ()


def fail_closed_or_undecided(
    context: RuleEvaluationContext,
    *,
    rule_id: str,
    worst_case: SeverityReasoning,
    affected_resources: Sequence[str],
    unknown_inputs: Sequence[str],
    build_finding: Callable[[], Finding],
) -> Finding | None:
    """Apply the unknown-input policy for a path finding whose other links are established.

    ``worst_case`` is the severity the path would have if the unknown input took its
    most permissive value. A high worst case fails closed: ``build_finding`` is called
    and its finding returned, and it should carry :func:`unknown_input_evidence`.
    Anything lower is recorded as undecided and no finding is returned.
    """
    if worst_case.severity is Severity.HIGH:
        return build_finding()
    context.undecided.record(rule_id=rule_id, affected_resources=affected_resources, unknown_inputs=unknown_inputs)
    return None


def build_undecided_rule_observations(
    records: Iterable[UndecidedRuleEvaluation],
    rule_registry: RuleRegistry,
) -> list[Observation]:
    """Turn undecided evaluations into one observation per rule and resource set."""
    merged: dict[tuple[str, tuple[str, ...]], list[str]] = {}
    for record in records:
        inputs = merged.setdefault((record.rule_id, record.affected_resources), [])
        inputs.extend(value for value in record.unknown_inputs if value not in inputs)

    observations: list[Observation] = []
    for (rule_id, resources), inputs in sorted(merged.items()):
        rule_title = rule_registry.get(rule_id).title
        resource_list = ", ".join(f"`{resource}`" for resource in resources)
        observations.append(
            Observation(
                title=f"Rule `{rule_id}` was not evaluated: security input unknown at plan time",
                observation_id=f"{rule_id}-input-unknown",
                affected_resources=list(resources),
                rationale=(
                    f"tfSTRIDE could not decide whether {resource_list} meets "
                    f'"{rule_title}" because {len(inputs)} input(s) are only known after apply. '
                    "No finding was reported for this rule here; review the resolved values after apply "
                    "or make them known at plan time."
                ),
                evidence=[
                    EvidenceItem("rule_id", [rule_id]),
                    EvidenceItem("rule_title", [rule_title]),
                    EvidenceItem(UNKNOWN_INPUTS_EVIDENCE_KEY, sorted(inputs)),
                ],
                category=UNDECIDED_OBSERVATION_CATEGORY,
            )
        )
    return observations
