from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from tfstride.analysis.coverage import build_analysis_coverage
from tfstride.analysis.indexes import AnalysisIndexExtensionFactory
from tfstride.analysis.operation_gaps import OperationGapResults
from tfstride.analysis.preparation import prepare_analysis
from tfstride.analysis.rule_registry import RulePolicy, apply_severity_overrides
from tfstride.analysis.stride_rules import StrideRuleEngine
from tfstride.analysis.undecided import build_undecided_rule_observations
from tfstride.input.terraform_plan import load_terraform_plan
from tfstride.models import AnalysisResult, Observation, ResourceInventory, TerraformResource
from tfstride.providers.catalog import (
    DEFAULT_PROVIDER,
    default_provider_analysis_index_factories_by_provider,
    default_provider_boundary_contributor_factories_by_provider,
    default_provider_limitations,
    default_provider_observation_factories_by_provider,
    default_provider_operation_gap_factories_by_provider,
    default_provider_registry,
)
from tfstride.providers.names import normalize_provider_name
from tfstride.providers.plugin import (
    ProviderBoundaryContributorFactory,
    ProviderObservationFactory,
    ProviderOperationGapFactory,
)
from tfstride.providers.registry import ProviderRegistry

AUTO_PROVIDER = "auto"
SHARED_LIMITATIONS = (
    "The engine reasons over Terraform planned values only and does not validate runtime drift, runtime audit evidence, or post-deployment control-plane activity.",
)
DEFAULT_LIMITATIONS = [
    *default_provider_limitations().get(DEFAULT_PROVIDER, ()),
    *SHARED_LIMITATIONS,
]


class TfStride:
    def __init__(
        self,
        *,
        rule_policy: RulePolicy | None = None,
        provider_registry: ProviderRegistry | None = None,
        provider: str | None = None,
        provider_limitations: Mapping[str, Iterable[str]] | None = None,
        provider_boundary_contributor_factories: (
            Mapping[str, Iterable[ProviderBoundaryContributorFactory]] | None
        ) = None,
        provider_observation_factories: Mapping[str, Iterable[ProviderObservationFactory]] | None = None,
        provider_analysis_index_factories: Mapping[str, AnalysisIndexExtensionFactory | None] | None = None,
        provider_operation_gap_factories: Mapping[str, Iterable[ProviderOperationGapFactory]] | None = None,
    ) -> None:
        """Configure provider hooks for Terraform plan analysis.

        Omitting provider_analysis_index_factories uses the catalog defaults.
        A supplied mapping replaces those defaults; missing providers and
        None entries attach no provider analysis-index extension.
        provider_operation_gap_factories likewise replaces catalog defaults when
        supplied; an empty mapping runs no gap producers and claims no coverage.
        """
        self._provider_registry = provider_registry or default_provider_registry()
        self._provider = _normalize_requested_provider(provider)
        self._provider_limitations = _normalize_provider_limitations(
            provider_limitations if provider_limitations is not None else default_provider_limitations()
        )
        self._provider_boundary_contributor_factories = _normalize_provider_boundary_contributor_factories(
            provider_boundary_contributor_factories
            if provider_boundary_contributor_factories is not None
            else default_provider_boundary_contributor_factories_by_provider()
        )
        self._provider_observation_factories = _normalize_provider_observation_factories(
            provider_observation_factories
            if provider_observation_factories is not None
            else default_provider_observation_factories_by_provider()
        )
        self._provider_analysis_index_factories = _normalize_provider_analysis_index_factories(
            provider_analysis_index_factories
            if provider_analysis_index_factories is not None
            else default_provider_analysis_index_factories_by_provider()
        )
        gap_factories = (
            provider_operation_gap_factories
            if provider_operation_gap_factories is not None
            else default_provider_operation_gap_factories_by_provider()
        )
        self._provider_operation_gap_factories = {
            normalize_provider_name(provider): tuple(factories)
            for provider, factories in gap_factories.items()
            if normalize_provider_name(provider)
        }
        self._rule_engine = StrideRuleEngine()
        self._rule_policy = rule_policy

    @property
    def provider_registry(self) -> ProviderRegistry:
        return self._provider_registry

    @property
    def provider(self) -> str:
        return self._provider or AUTO_PROVIDER

    @property
    def rule_policy(self) -> RulePolicy | None:
        return self._rule_policy

    def analyze_plan(self, plan_path: str | Path, title: str = "tfSTRIDE Threat Model Report") -> AnalysisResult:
        terraform_plan = load_terraform_plan(plan_path)
        inventory = self._normalize_resources(terraform_plan.resources)
        prepared = prepare_analysis(
            inventory,
            rule_set=self._rule_engine.rule_set_for(inventory.provider),
            provider_extension_factory=self._analysis_index_factory_for_provider(inventory.provider),
            provider_boundary_contributor_factories=self._boundary_contributor_factories_for_provider(
                inventory.provider
            ),
        )
        evaluation = self._rule_engine.evaluate_with_undecided(
            prepared.inventory,
            prepared.boundaries,
            analysis_indexes=prepared.indexes,
            rule_policy=self._rule_policy,
            rule_set=prepared.rule_set,
        )
        findings = apply_severity_overrides(evaluation.findings, self._rule_policy)
        observations = self._observations_for_provider(prepared.inventory)
        observations.extend(build_undecided_rule_observations(evaluation.undecided, prepared.rule_set.registry))
        observations.sort(
            key=lambda observation: ((observation.category or ""), observation.title, observation.observation_id)
        )
        return AnalysisResult(
            title=title,
            analyzed_file=Path(terraform_plan.source_path).name,
            analyzed_path=str(terraform_plan.source_path),
            inventory=prepared.inventory,
            trust_boundaries=prepared.boundaries,
            findings=findings,
            observations=observations,
            operation_gaps=self._operation_gaps_for_provider(prepared.inventory),
            analysis_coverage=build_analysis_coverage(
                prepared.inventory,
                rule_registry=prepared.rule_set.registry,
                rule_policy=self._rule_policy,
            ),
            limitations=_limitations_for_provider(prepared.inventory.provider, self._provider_limitations),
        )

    def _operation_gaps_for_provider(self, inventory: ResourceInventory) -> OperationGapResults:
        provider = normalize_provider_name(inventory.provider)
        results = [factory(inventory) for factory in self._provider_operation_gap_factories.get(provider, ())]
        if any(family.provider != provider for result in results for family in result.reporting_families):
            raise ValueError("Operation gap producer reported a family for another provider")
        return OperationGapResults(
            reporting_families=tuple(family for result in results for family in result.reporting_families),
            records=tuple(gap for result in results for gap in result.records),
        )

    def _normalize_resources(self, resources: list[TerraformResource]) -> ResourceInventory:
        if self._provider is not None:
            return self._provider_registry.normalize(self._provider, resources)
        return self._provider_registry.normalize_detected(resources, default_provider=DEFAULT_PROVIDER)

    def _analysis_index_factory_for_provider(self, provider: str) -> AnalysisIndexExtensionFactory:
        factory = self._provider_analysis_index_factories.get(normalize_provider_name(provider))
        # A None factory would trigger the standalone builder's catalog fallback.
        return factory if factory is not None else _no_analysis_index_extension

    def _boundary_contributor_factories_for_provider(
        self, provider: str
    ) -> tuple[ProviderBoundaryContributorFactory, ...]:
        return self._provider_boundary_contributor_factories.get(normalize_provider_name(provider), ())

    def _observations_for_provider(self, inventory: ResourceInventory) -> list[Observation]:
        provider_name = normalize_provider_name(inventory.provider)
        return [
            observation
            for factory in self._provider_observation_factories.get(provider_name, ())
            for observation in factory(inventory)
        ]


def _normalize_requested_provider(provider: str | None) -> str | None:
    if provider is None:
        return None
    normalized = normalize_provider_name(provider)
    if not normalized or normalized == AUTO_PROVIDER:
        return None
    return normalized


def _normalize_provider_limitations(
    provider_limitations: Mapping[str, Iterable[str]],
) -> dict[str, tuple[str, ...]]:
    normalized: dict[str, tuple[str, ...]] = {}
    for provider, limitations in provider_limitations.items():
        provider_name = normalize_provider_name(provider)
        if not provider_name:
            continue
        normalized[provider_name] = tuple(
            limitation for limitation in (str(item).strip() for item in limitations) if limitation
        )
    return normalized


def _normalize_provider_boundary_contributor_factories(
    provider_boundary_contributor_factories: Mapping[str, Iterable[ProviderBoundaryContributorFactory]],
) -> dict[str, tuple[ProviderBoundaryContributorFactory, ...]]:
    normalized: dict[str, tuple[ProviderBoundaryContributorFactory, ...]] = {}
    for provider, factories in provider_boundary_contributor_factories.items():
        provider_name = normalize_provider_name(provider)
        if not provider_name:
            continue
        normalized[provider_name] = tuple(factories)
    return normalized


def _normalize_provider_observation_factories(
    provider_observation_factories: Mapping[str, Iterable[ProviderObservationFactory]],
) -> dict[str, tuple[ProviderObservationFactory, ...]]:
    normalized: dict[str, tuple[ProviderObservationFactory, ...]] = {}
    for provider, factories in provider_observation_factories.items():
        provider_name = normalize_provider_name(provider)
        if not provider_name:
            continue
        normalized[provider_name] = tuple(factories)
    return normalized


def _normalize_provider_analysis_index_factories(
    provider_analysis_index_factories: Mapping[str, AnalysisIndexExtensionFactory | None],
) -> dict[str, AnalysisIndexExtensionFactory | None]:
    normalized: dict[str, AnalysisIndexExtensionFactory | None] = {}
    for provider, factory in provider_analysis_index_factories.items():
        provider_name = normalize_provider_name(provider)
        if not provider_name:
            continue
        normalized[provider_name] = factory
    return normalized


def _no_analysis_index_extension(_inventory: ResourceInventory) -> None:
    return None


def _limitations_for_provider(
    provider: str,
    provider_limitations: Mapping[str, tuple[str, ...]],
) -> list[str]:
    return [
        *provider_limitations.get(normalize_provider_name(provider), ()),
        *SHARED_LIMITATIONS,
    ]
