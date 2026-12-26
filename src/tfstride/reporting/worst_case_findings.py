"""Group fail-closed findings that share the inputs they are waiting on.

A value known only after apply can open several path rules at once, and each fails
closed with its own finding. Machine-readable reports keep one finding per rule so
gating, suppressions, and baselines stay keyed by rule. Human-readable reports group
findings that share the same unknown inputs, so one cause is explained once.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from tfstride.analysis.undecided import UNKNOWN_INPUTS_EVIDENCE_KEY, finding_unknown_inputs
from tfstride.models import EvidenceItem, Finding


@dataclass(frozen=True, slots=True)
class WorstCaseFindingGroup:
    unknown_inputs: tuple[str, ...]
    findings: tuple[Finding, ...]

    @property
    def common_resources(self) -> list[str]:
        first, *rest = self.findings
        return [
            resource
            for resource in first.affected_resources
            if all(resource in finding.affected_resources for finding in rest)
        ]

    @property
    def common_trust_boundary(self) -> str | None:
        boundaries = {finding.trust_boundary_id for finding in self.findings}
        return next(iter(boundaries)) if len(boundaries) == 1 else None

    @property
    def common_evidence(self) -> list[EvidenceItem]:
        first, *rest = self.findings
        return [
            item
            for item in first.evidence
            if item.key != UNKNOWN_INPUTS_EVIDENCE_KEY and all(item in finding.evidence for finding in rest)
        ]

    def specific_resources(self, finding: Finding) -> list[str]:
        common = set(self.common_resources)
        return [resource for resource in finding.affected_resources if resource not in common]

    def specific_evidence(self, finding: Finding) -> list[EvidenceItem]:
        common = self.common_evidence
        return [item for item in finding.evidence if item.key != UNKNOWN_INPUTS_EVIDENCE_KEY and item not in common]


_GroupKey = tuple[tuple[str, ...], str | None]


def _group_key(finding: Finding) -> _GroupKey | None:
    # Findings that wait on the same inputs and enter through the same trust boundary
    # describe one opened path, so they share most of their resources and evidence.
    inputs = finding_unknown_inputs(finding)
    return (tuple(sorted(inputs)), finding.trust_boundary_id) if inputs else None


def order_with_worst_case_groups(findings: Sequence[Finding]) -> list[Finding | WorstCaseFindingGroup]:
    """Findings in their original order, with each group of two or more fail-closed
    findings that share their unknown inputs and trust boundary placed where its
    first member was."""
    members: dict[_GroupKey, list[Finding]] = {}
    for finding in findings:
        key = _group_key(finding)
        if key is not None:
            members.setdefault(key, []).append(finding)

    ordered: list[Finding | WorstCaseFindingGroup] = []
    emitted: set[_GroupKey] = set()
    for finding in findings:
        key = _group_key(finding)
        if key is None or len(members[key]) < 2:
            ordered.append(finding)
            continue
        if key not in emitted:
            emitted.add(key)
            ordered.append(WorstCaseFindingGroup(key[0], tuple(members[key])))
    return ordered


def worst_case_summary(findings: Sequence[Finding]) -> tuple[int, list[str]]:
    """How many findings are reported at their worst case, and the inputs they wait on."""
    inputs: list[str] = []
    count = 0
    for finding in findings:
        finding_inputs = finding_unknown_inputs(finding)
        if finding_inputs:
            count += 1
            inputs.extend(value for value in finding_inputs if value not in inputs)
    return count, inputs
