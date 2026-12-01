from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from tfstride import __version__
from tfstride.analysis.rule_registry import default_rule_registry
from tfstride.models import AnalysisResult, FilterSummary, Finding, Severity

BASELINE_FORMAT_VERSION = "1.0"
SUPPRESSIONS_FORMAT_VERSION = "1.0"
SUPPRESSION_SELECTOR_KEYS = frozenset({"fingerprint", "rule_id", "resource", "trust_boundary_id", "severity", "title"})
# Selectors narrow a suppression, so an unrecognized key (for example a typo of
# `resource`) would silently widen it. Reject anything outside this set.
SUPPRESSION_ENTRY_KEYS = SUPPRESSION_SELECTOR_KEYS | {"id", "reason"}


class FindingFilterLoadError(ValueError):
    """Raised when a suppressions or baseline file cannot be parsed."""


@dataclass(frozen=True, slots=True)
class SuppressionRule:
    suppression_id: str
    reason: str
    fingerprint: str | None = None
    rule_id: str | None = None
    resource: str | None = None
    trust_boundary_id: str | None = None
    severity: Severity | None = None
    title: str | None = None

    def matches(self, finding: Finding, fingerprint: str) -> bool:
        if self.fingerprint and self.fingerprint != fingerprint:
            return False
        if self.rule_id and self.rule_id != finding.rule_id:
            return False
        if self.resource and self.resource not in finding.affected_resources:
            return False
        if self.trust_boundary_id and self.trust_boundary_id != finding.trust_boundary_id:
            return False
        if self.severity and self.severity != finding.severity:
            return False
        if self.title and self.title != finding.title:
            return False
        return True


def apply_finding_filters(
    result: AnalysisResult,
    *,
    suppressions_path: str | Path | None = None,
    baseline_path: str | Path | None = None,
) -> AnalysisResult:
    suppressions = load_suppressions(suppressions_path) if suppressions_path else []
    baseline_fingerprints = load_baseline_fingerprints(baseline_path) if baseline_path else set()
    existing_summary = result.filter_summary

    active_findings: list[Finding] = []
    suppressed_findings = list(result.suppressed_findings)
    baselined_findings = list(result.baselined_findings)

    for finding in result.findings:
        fingerprint = finding_fingerprint(finding)
        if any(rule.matches(finding, fingerprint) for rule in suppressions):
            suppressed_findings.append(finding)
            continue
        if fingerprint in baseline_fingerprints:
            baselined_findings.append(finding)
            continue
        active_findings.append(finding)

    return replace(
        result,
        findings=active_findings,
        suppressed_findings=suppressed_findings,
        baselined_findings=baselined_findings,
        filter_summary=build_filter_summary(
            total_findings=_total_findings(result),
            active_findings=len(active_findings),
            suppressed_findings=len(suppressed_findings),
            baselined_findings=len(baselined_findings),
            suppressions_path=_filter_path(existing_summary, "suppressions_path", suppressions_path),
            baseline_path=_filter_path(existing_summary, "baseline_path", baseline_path),
        ),
    )


def build_filter_summary(
    *,
    total_findings: int,
    active_findings: int,
    suppressed_findings: int,
    baselined_findings: int,
    suppressions_path: str | None = None,
    baseline_path: str | None = None,
) -> FilterSummary:
    return {
        "total_findings": total_findings,
        "active_findings": active_findings,
        "suppressed_findings": suppressed_findings,
        "baselined_findings": baselined_findings,
        "suppressions_path": suppressions_path,
        "baseline_path": baseline_path,
    }


def _total_findings(result: AnalysisResult) -> int:
    total_findings = result.filter_summary.get("total_findings") if result.filter_summary else None
    if isinstance(total_findings, int):
        return total_findings
    return len(result.findings) + len(result.suppressed_findings) + len(result.baselined_findings)


def _filter_path(
    summary: FilterSummary | None,
    key: Literal["suppressions_path", "baseline_path"],
    path: str | Path | None,
) -> str | None:
    if path is not None:
        return str(path)
    value = summary.get(key) if summary else None
    return str(value) if value else None


def render_baseline(findings: list[Finding]) -> str:
    payload = build_baseline_payload(findings)
    return json.dumps(payload, indent=2) + "\n"


def build_baseline_payload(findings: list[Finding]) -> dict[str, Any]:
    entries_by_fingerprint: dict[str, dict[str, Any]] = {}
    for finding in findings:
        fingerprint = finding_fingerprint(finding)
        entries_by_fingerprint[fingerprint] = {
            "fingerprint": fingerprint,
            "rule_id": finding.rule_id,
            "title": finding.title,
            "severity": finding.severity.value,
            "affected_resources": sorted(set(finding.affected_resources)),
            "trust_boundary_id": finding.trust_boundary_id,
        }
    entries = sorted(entries_by_fingerprint.values(), key=lambda entry: (entry["rule_id"], entry["fingerprint"]))
    return {
        "version": BASELINE_FORMAT_VERSION,
        "generated_at": datetime.now(UTC).isoformat(),
        "tool": {
            "name": "tfstride",
            "version": __version__,
        },
        "findings": entries,
    }


def load_baseline_fingerprints(path: str | Path) -> set[str]:
    payload = _load_json_object(path, label="baseline")
    _validate_format_version(payload, expected=BASELINE_FORMAT_VERSION, label="baseline", path=path)
    findings = payload.get("findings")
    if not isinstance(findings, list):
        raise FindingFilterLoadError(f"Baseline file must contain a `findings` array: {path}")
    fingerprints: set[str] = set()
    for index, entry in enumerate(findings):
        if not isinstance(entry, dict):
            raise FindingFilterLoadError(f"Baseline finding at index {index} must be a JSON object: {path}")
        fingerprint = entry.get("fingerprint")
        if not isinstance(fingerprint, str) or not fingerprint:
            raise FindingFilterLoadError(f"Baseline finding at index {index} is missing `fingerprint`: {path}")
        fingerprints.add(fingerprint)
    return fingerprints


def load_suppressions(path: str | Path) -> list[SuppressionRule]:
    payload = _load_json_object(path, label="suppressions")
    _validate_format_version(payload, expected=SUPPRESSIONS_FORMAT_VERSION, label="suppressions", path=path)
    suppressions = payload.get("suppressions")
    if not isinstance(suppressions, list):
        raise FindingFilterLoadError(f"Suppressions file must contain a `suppressions` array: {path}")

    known_rule_ids = default_rule_registry().known_rule_ids()
    parsed: list[SuppressionRule] = []
    for index, entry in enumerate(suppressions):
        if not isinstance(entry, dict):
            raise FindingFilterLoadError(f"Suppression at index {index} must be a JSON object: {path}")
        unknown_keys = sorted(set(entry) - SUPPRESSION_ENTRY_KEYS)
        if unknown_keys:
            raise FindingFilterLoadError(
                f"Suppression at index {index} has unknown key(s) {', '.join(f'`{key}`' for key in unknown_keys)}; "
                f"allowed keys are {', '.join(f'`{key}`' for key in sorted(SUPPRESSION_ENTRY_KEYS))}: {path}"
            )
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise FindingFilterLoadError(f"Suppression at index {index} is missing a non-empty `reason`: {path}")

        severity = entry.get("severity")
        parsed_severity = None
        if severity is not None:
            try:
                parsed_severity = Severity(str(severity))
            except ValueError as exc:
                raise FindingFilterLoadError(
                    f"Suppression at index {index} has invalid `severity` value `{severity}`: {path}"
                ) from exc

        rule = SuppressionRule(
            suppression_id=str(entry.get("id") or f"suppression-{index + 1}"),
            reason=reason.strip(),
            fingerprint=_as_optional_string(entry.get("fingerprint")),
            rule_id=_as_optional_string(entry.get("rule_id")),
            resource=_as_optional_string(entry.get("resource")),
            trust_boundary_id=_as_optional_string(entry.get("trust_boundary_id")),
            severity=parsed_severity,
            title=_as_optional_string(entry.get("title")),
        )
        if rule.rule_id is not None and rule.rule_id not in known_rule_ids:
            # A suppression for a rule that does not exist (a typo, or a rule that was
            # renamed or removed) can never match, so the exception it documents is stale.
            raise FindingFilterLoadError(
                f"Suppression at index {index} references unknown rule ID `{rule.rule_id}`: {path}"
            )
        if not any(
            (
                rule.fingerprint,
                rule.rule_id,
                rule.resource,
                rule.trust_boundary_id,
                rule.severity,
                rule.title,
            )
        ):
            raise FindingFilterLoadError(
                f"Suppression at index {index} must define at least one selector such as "
                f"`fingerprint`, `rule_id`, `resource`, `trust_boundary_id`, `severity`, or `title`: {path}"
            )
        parsed.append(rule)
    return parsed


def finding_fingerprint(finding: Finding) -> str:
    payload = json.dumps(_finding_identity(finding), sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _finding_identity(finding: Finding) -> dict[str, Any]:
    return {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "trust_boundary_id": finding.trust_boundary_id,
        "affected_resources": sorted(set(finding.affected_resources)),
    }


def _load_json_object(path: str | Path, *, label: str) -> dict[str, Any]:
    file_path = Path(path)
    try:
        payload = json.loads(file_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FindingFilterLoadError(f"{label.title()} file not found: {file_path}") from exc
    except IsADirectoryError as exc:
        raise FindingFilterLoadError(f"{label.title()} path is a directory: {file_path}") from exc
    except OSError as exc:
        raise FindingFilterLoadError(f"Failed to read {label} file {file_path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise FindingFilterLoadError(f"Failed to decode {label} JSON in {file_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise FindingFilterLoadError(f"Failed to parse {label} JSON in {file_path}: {exc.msg}") from exc

    if not isinstance(payload, dict):
        raise FindingFilterLoadError(f"{label.title()} file must contain a JSON object: {file_path}")
    return payload


def _validate_format_version(
    payload: dict[str, Any],
    *,
    expected: str,
    label: str,
    path: str | Path,
) -> None:
    version = payload.get("version")
    if version is None:
        return
    if version != expected:
        raise FindingFilterLoadError(f"Unsupported {label} version `{version}` in {path}; expected `{expected}`.")


def _as_optional_string(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
