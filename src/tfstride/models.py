from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import InitVar, dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, TypedDict, TypeVar

from tfstride.analysis.operation_gaps import OperationGapResults
from tfstride.resource_metadata import (
    InventoryMetadata,
    MetadataField,
    ResourceMetadata,
    StringListMetadataField,
)

_MetadataValue = TypeVar("_MetadataValue")
_MetadataKey = TypeVar("_MetadataKey", bound=str | MetadataField[Any])
UNRESOLVED_REFERENCE_PREFIX = "unresolved_"
_INDEXED_RESOURCE_IDENTITY_FIELDS = frozenset({"address", "provider", "resource_type", "identifier", "arn"})


def _coerce_reference_values(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return [_reference_value_to_string(item) for item in value if item not in (None, "")]
    return [_reference_value_to_string(value)]


def _reference_value_to_string(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, int | float | bool):
        return str(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _contains_unknown_marker(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, Mapping):
        return any(_contains_unknown_marker(item) for item in value.values())
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return any(_contains_unknown_marker(item) for item in value)
    return False


def _normalized_metadata(metadata: Mapping[_MetadataKey, Any] | None) -> dict[str, Any]:
    if metadata is None:
        return {}
    normalized: dict[str, Any] = {}
    for key, value in metadata.items():
        if isinstance(key, MetadataField):
            if value is not None:
                key.set(normalized, value)
            continue
        normalized[str(key)] = deepcopy(value)
    return normalized


class ResourceCategory(str, Enum):
    NETWORK = "network"
    COMPUTE = "compute"
    DATA = "data"
    IAM = "iam"
    EDGE = "edge"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return tuple(type(self)).index(self)

    @classmethod
    def sort_key(cls, severity: Severity) -> int:
        return len(tuple(cls)) - severity.rank - 1


class StrideCategory(str, Enum):
    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFORMATION_DISCLOSURE = "Information Disclosure"
    DENIAL_OF_SERVICE = "Denial of Service"
    ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"


class BoundaryType(str, Enum):
    INTERNET_TO_SERVICE = "internet-to-service"
    PUBLIC_TO_PRIVATE = "public-subnet-to-private-subnet"
    WORKLOAD_TO_DATA_STORE = "workload-to-data-store"
    CROSS_ACCOUNT_OR_ROLE = "cross-account-or-role-access"
    CONTROL_TO_WORKLOAD = "admin-to-workload-plane"


class TerraformReferenceResolutionState(str, Enum):
    """Confidence in a planned value or configuration-reference relationship."""

    RESOLVED = "resolved"
    SYMBOLIC = "symbolic"
    AMBIGUOUS = "ambiguous"
    UNRESOLVED = "unresolved"
    UNSUPPORTED = "unsupported"


class TerraformReferenceProvenance(str, Enum):
    PLANNED_VALUE = "planned_value"
    CONFIGURATION_REFERENCE = "configuration_reference"


TerraformExpressionPathSegment = str | int
TerraformExpressionPath = tuple[TerraformExpressionPathSegment, ...]


@dataclass(frozen=True, slots=True)
class TerraformReferenceTarget:
    address: str
    reference: str


@dataclass(frozen=True, slots=True)
class TerraformReferenceResolution:
    path: TerraformExpressionPath
    state: TerraformReferenceResolutionState
    provenance: TerraformReferenceProvenance | None
    planned_value: Any = None
    references: tuple[str, ...] = ()
    targets: tuple[TerraformReferenceTarget, ...] = ()
    reason: str | None = None


@dataclass(slots=True)
class TerraformResource:
    address: str
    mode: str
    resource_type: str
    name: str
    provider_name: str
    values: dict[str, Any]
    provider_config_key: str | None = None
    unknown_values: dict[str, Any] = field(default_factory=dict)
    reference_resolutions: tuple[TerraformReferenceResolution, ...] = field(default_factory=tuple)

    @property
    def has_plan_time_unknown_values(self) -> bool:
        return _contains_unknown_marker(self.unknown_values)

    def reference_resolution(
        self,
        *path: TerraformExpressionPathSegment,
    ) -> TerraformReferenceResolution:
        normalized_path = tuple(path)
        for resolution in self.reference_resolutions:
            if resolution.path == normalized_path:
                return resolution

        planned_value = _value_at_expression_path(self.values, normalized_path)
        if planned_value is not _MISSING and not _expression_path_is_unknown(
            self.unknown_values,
            normalized_path,
        ):
            return TerraformReferenceResolution(
                path=normalized_path,
                state=TerraformReferenceResolutionState.RESOLVED,
                provenance=TerraformReferenceProvenance.PLANNED_VALUE,
                planned_value=planned_value,
            )

        if _expression_path_is_unknown(self.unknown_values, normalized_path):
            return TerraformReferenceResolution(
                path=normalized_path,
                state=TerraformReferenceResolutionState.UNSUPPORTED,
                provenance=None,
                reason="configuration expression is unavailable for an unknown planned value",
            )

        return TerraformReferenceResolution(
            path=normalized_path,
            state=TerraformReferenceResolutionState.UNRESOLVED,
            provenance=None,
            reason="planned value path is not represented",
        )


@dataclass(slots=True)
class ReferenceConsumption:
    """Configuration-reference paths analysis code consulted to decide a relationship.

    Shared between a resource and the detached copies decorations make with
    `dataclasses.replace()`, so a consumer working on a copy still counts.
    """

    paths: set[TerraformExpressionPath] = field(default_factory=set)


@dataclass(slots=True)
class TerraformPlan:
    source_path: str
    terraform_version: str | None
    resources: list[TerraformResource]


_MISSING = object()


def _value_at_expression_path(
    value: Any,
    path: TerraformExpressionPath,
) -> Any:
    current = value
    for segment in path:
        if isinstance(segment, str) and isinstance(current, Mapping):
            if segment not in current:
                return _MISSING
            current = current[segment]
            continue
        if (
            isinstance(segment, int)
            and isinstance(current, Sequence)
            and not isinstance(
                current,
                str | bytes | bytearray,
            )
        ):
            if segment < 0 or segment >= len(current):
                return _MISSING
            current = current[segment]
            continue
        return _MISSING
    return current


def _expression_path_is_unknown(
    unknown_values: Mapping[str, Any],
    path: TerraformExpressionPath,
) -> bool:
    current: Any = unknown_values
    for segment in path:
        if current is True:
            return True
        if isinstance(segment, str) and isinstance(current, Mapping):
            if segment not in current:
                return False
            current = current[segment]
            continue
        if (
            isinstance(segment, int)
            and isinstance(current, Sequence)
            and not isinstance(
                current,
                str | bytes | bytearray,
            )
        ):
            if segment < 0 or segment >= len(current):
                return False
            current = current[segment]
            continue
        return False
    return _contains_unknown_value(current)


def _contains_unknown_value(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, Mapping):
        return any(_contains_unknown_value(item) for item in value.values())
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return any(_contains_unknown_value(item) for item in value)
    return False


@dataclass(slots=True)
class SecurityGroupRule:
    direction: str
    protocol: str
    from_port: int | None
    to_port: int | None
    cidr_blocks: list[str] = field(default_factory=list)
    ipv6_cidr_blocks: list[str] = field(default_factory=list)
    referenced_security_group_ids: list[str] = field(default_factory=list)
    description: str | None = None

    def allows_internet(self) -> bool:
        return "0.0.0.0/0" in self.cidr_blocks or "::/0" in self.ipv6_cidr_blocks

    def is_administrative_access(self) -> bool:
        ports = {22, 3389}
        if self.from_port is None or self.to_port is None:
            return False
        return any(self.from_port <= port <= self.to_port for port in ports)

    def is_all_ports(self) -> bool:
        if self.protocol == "-1":
            return True
        if self.from_port is None or self.to_port is None:
            return False
        return self.from_port == 0 and self.to_port >= 65535


@dataclass(slots=True)
class IAMPrincipal:
    kind: str
    value: str


@dataclass(slots=True)
class IAMPolicyStatement:
    effect: str
    actions: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    principals: list[str] = field(default_factory=list)
    principal_entries: list[IAMPrincipal] = field(default_factory=list)
    conditions: list[IAMPolicyCondition] = field(default_factory=list)

    def has_wildcard_action(self) -> bool:
        return any(action == "*" or action.endswith(":*") for action in self.actions)

    def has_wildcard_resource(self) -> bool:
        return any(resource == "*" for resource in self.resources)


@dataclass(slots=True)
class IAMPolicyCondition:
    operator: str
    key: str
    values: list[str] = field(default_factory=list)


@dataclass(slots=True, init=False)
class NormalizedResource:
    address: str
    provider: str
    resource_type: str
    name: str
    category: ResourceCategory
    identifier: str | None = None
    arn: str | None = None
    vpc_id: str | None = None
    subnet_ids: tuple[str, ...] = field(default_factory=tuple)
    security_group_ids: tuple[str, ...] = field(default_factory=tuple)
    attached_role_arns: tuple[str, ...] = field(default_factory=tuple)
    network_rules: tuple[SecurityGroupRule, ...] = field(default_factory=tuple)
    policy_statements: tuple[IAMPolicyStatement, ...] = field(default_factory=tuple)
    public_access_configured: bool = False
    public_exposure: bool = False
    data_sensitivity: str = "standard"
    provider_config_key: str | None = None
    reference_resolutions: tuple[TerraformReferenceResolution, ...] = field(default_factory=tuple)
    reference_consumption: ReferenceConsumption = field(default_factory=ReferenceConsumption, repr=False, compare=False)
    _metadata: dict[str, Any] = field(default_factory=dict, init=False, repr=False)
    _decoration_state_frozen: bool = field(default=False, init=False, repr=False)
    _indexed_identity_sealed: bool = field(default=False, init=False, repr=False, compare=False)
    if not TYPE_CHECKING:
        # InitVar lets replace() forward metadata without adding a stored field.
        # The explicit constructor and property expose its distinct input/read types to static tools.
        metadata: InitVar[Mapping[_MetadataKey, Any] | None]

    def __init__(
        self,
        address: str,
        provider: str,
        resource_type: str,
        name: str,
        category: ResourceCategory,
        identifier: str | None = None,
        arn: str | None = None,
        vpc_id: str | None = None,
        subnet_ids: Sequence[str] = (),
        security_group_ids: Sequence[str] = (),
        attached_role_arns: Sequence[str] = (),
        network_rules: Sequence[SecurityGroupRule] = (),
        policy_statements: Sequence[IAMPolicyStatement] = (),
        public_access_configured: bool = False,
        public_exposure: bool = False,
        data_sensitivity: str = "standard",
        provider_config_key: str | None = None,
        reference_resolutions: Sequence[TerraformReferenceResolution] = (),
        metadata: Mapping[_MetadataKey, Any] | None = None,
        reference_consumption: ReferenceConsumption | None = None,
    ) -> None:
        self.address = address
        self.provider = provider
        self.resource_type = resource_type
        self.name = name
        self.category = category
        self.identifier = identifier
        self.arn = arn
        self.vpc_id = vpc_id
        self.subnet_ids = tuple(subnet_ids)
        self.security_group_ids = tuple(security_group_ids)
        self.attached_role_arns = tuple(attached_role_arns)
        self.network_rules = tuple(network_rules)
        self.policy_statements = tuple(policy_statements)
        self.public_access_configured = public_access_configured
        self.public_exposure = public_exposure
        self.data_sensitivity = data_sensitivity
        self.provider_config_key = provider_config_key
        self.reference_resolutions = tuple(reference_resolutions)
        self.reference_consumption = (
            reference_consumption if reference_consumption is not None else ReferenceConsumption()
        )
        self._metadata = _normalized_metadata(metadata)
        self._decoration_state_frozen = False
        self._indexed_identity_sealed = False

    def __setattr__(self, name: str, value: Any) -> None:
        if getattr(self, "_indexed_identity_sealed", False):
            if name in _INDEXED_RESOURCE_IDENTITY_FIELDS or (name == "_indexed_identity_sealed" and value is not True):
                raise AttributeError(f"NormalizedResource.{name} cannot change after inventory indexing.")
        object.__setattr__(self, name, value)

    def _seal_indexed_identity(self) -> None:
        self._indexed_identity_sealed = True

    @property
    def display_name(self) -> str:
        return f"{self.resource_type}.{self.name}"

    def mark_reference_consumed(self, path: TerraformExpressionPath) -> None:
        """Record that analysis consulted the configuration reference at `path`."""
        self.reference_consumption.paths.add(tuple(path))

    def reference_consumed(self, path: TerraformExpressionPath) -> bool:
        return tuple(path) in self.reference_consumption.paths

    def reference_resolution(
        self,
        *path: TerraformExpressionPathSegment,
    ) -> TerraformReferenceResolution:
        normalized_path = tuple(path)
        for resolution in self.reference_resolutions:
            if resolution.path == normalized_path:
                self.mark_reference_consumed(normalized_path)
                return resolution
        return TerraformReferenceResolution(
            path=normalized_path,
            state=TerraformReferenceResolutionState.UNRESOLVED,
            provenance=None,
            reason="Terraform configuration reference was not retained on the normalized resource",
        )

    def metadata_snapshot(self) -> dict[str, Any]:
        """Return a detached metadata copy for serialization boundaries."""
        return deepcopy(self._metadata)

    def get_metadata_field(self, field: MetadataField[_MetadataValue]) -> _MetadataValue:
        return field.get(self._metadata)

    def has_metadata_field(self, field: MetadataField[Any]) -> bool:
        return field.key in self._metadata

    def has_metadata_value(self, field: MetadataField[Any]) -> bool:
        return self._metadata.get(field.key) is not None

    def unresolved_reference_keys(self) -> dict[str, list[str]]:
        """Return unresolved reference metadata without exposing internal state."""
        references: dict[str, list[str]] = {}
        for key in sorted(self._metadata):
            if not key.startswith(UNRESOLVED_REFERENCE_PREFIX):
                continue
            raw = self._metadata[key]
            values = _coerce_reference_values(raw)
            if values:
                references[key] = values
        return references

    def set_metadata_field(self, field: MetadataField[_MetadataValue], value: _MetadataValue) -> None:
        self._validate_metadata_field_write(field)
        field.set(self._metadata, value)

    def append_metadata_field(self, field: StringListMetadataField, value: str | None) -> None:
        self._validate_metadata_field_write(field)
        field.append_unique(self._metadata, value)

    def extend_metadata_field(self, field: StringListMetadataField, values: Sequence[str | None]) -> None:
        self._validate_metadata_field_write(field)
        field.extend_unique(self._metadata, values)

    def _validate_metadata_field_write(self, field: MetadataField[Any]) -> None:
        from tfstride.providers.metadata_ownership import validate_normalized_resource_metadata_write

        validate_normalized_resource_metadata_write(resource_provider=self.provider, field=field)

    def add_attached_role_arn(self, role_arn: str | None) -> None:
        self._ensure_decoration_state_mutable()
        if not role_arn or role_arn in self.attached_role_arns:
            return
        self.attached_role_arns = (*self.attached_role_arns, role_arn)

    def extend_network_rules(self, rules: Sequence[SecurityGroupRule]) -> None:
        self._ensure_decoration_state_mutable()
        self.network_rules = (*self.network_rules, *rules)

    def replace_network_rule(self, index: int, rule: SecurityGroupRule) -> None:
        self._ensure_decoration_state_mutable()
        rules = list(self.network_rules)
        rules[index] = rule
        self.network_rules = tuple(rules)

    def extend_policy_statements(self, statements: Sequence[IAMPolicyStatement]) -> None:
        self._ensure_decoration_state_mutable()
        self.policy_statements = (*self.policy_statements, *statements)

    def freeze_decoration_state(self) -> None:
        self.attached_role_arns = tuple(self.attached_role_arns)
        self.network_rules = tuple(self.network_rules)
        self.policy_statements = tuple(self.policy_statements)
        self._decoration_state_frozen = True

    def _ensure_decoration_state_mutable(self) -> None:
        if self._decoration_state_frozen:
            raise RuntimeError("NormalizedResource decoration state is frozen.")

    @property
    def metadata(self) -> Mapping[str, Any]:
        """Detached read-only view; use typed properties or metadata field helpers to mutate."""
        return MappingProxyType(self.metadata_snapshot())

    @property
    def direct_internet_reachable(self) -> bool:
        return ResourceMetadata.DIRECT_INTERNET_REACHABLE.get(self._metadata)

    @direct_internet_reachable.setter
    def direct_internet_reachable(self, value: bool) -> None:
        self.set_metadata_field(ResourceMetadata.DIRECT_INTERNET_REACHABLE, value)

    @property
    def internet_ingress_capable(self) -> bool:
        return ResourceMetadata.INTERNET_INGRESS_CAPABLE.get(self._metadata)

    @internet_ingress_capable.setter
    def internet_ingress_capable(self, value: bool) -> None:
        self.set_metadata_field(ResourceMetadata.INTERNET_INGRESS_CAPABLE, value)

    @property
    def in_public_subnet(self) -> bool:
        return ResourceMetadata.IN_PUBLIC_SUBNET.get(self._metadata)

    @in_public_subnet.setter
    def in_public_subnet(self, value: bool) -> None:
        self.set_metadata_field(ResourceMetadata.IN_PUBLIC_SUBNET, value)

    @property
    def has_nat_gateway_egress(self) -> bool:
        return ResourceMetadata.HAS_NAT_GATEWAY_EGRESS.get(self._metadata)

    @has_nat_gateway_egress.setter
    def has_nat_gateway_egress(self, value: bool) -> None:
        self.set_metadata_field(ResourceMetadata.HAS_NAT_GATEWAY_EGRESS, value)

    @property
    def is_public_subnet(self) -> bool:
        return ResourceMetadata.IS_PUBLIC_SUBNET.get(self._metadata)

    @is_public_subnet.setter
    def is_public_subnet(self, value: bool) -> None:
        self.set_metadata_field(ResourceMetadata.IS_PUBLIC_SUBNET, value)

    @property
    def has_public_route(self) -> bool:
        return ResourceMetadata.HAS_PUBLIC_ROUTE.get(self._metadata)

    @has_public_route.setter
    def has_public_route(self, value: bool) -> None:
        self.set_metadata_field(ResourceMetadata.HAS_PUBLIC_ROUTE, value)

    @property
    def vpc_enabled(self) -> bool:
        return ResourceMetadata.VPC_ENABLED.get(self._metadata)

    @vpc_enabled.setter
    def vpc_enabled(self, value: bool) -> None:
        self.set_metadata_field(ResourceMetadata.VPC_ENABLED, value)

    @property
    def storage_encrypted(self) -> bool:
        return ResourceMetadata.STORAGE_ENCRYPTED.get(self._metadata)

    @storage_encrypted.setter
    def storage_encrypted(self, value: bool) -> None:
        self.set_metadata_field(ResourceMetadata.STORAGE_ENCRYPTED, value)

    @property
    def publicly_accessible(self) -> bool:
        return ResourceMetadata.PUBLICLY_ACCESSIBLE.get(self._metadata)

    @publicly_accessible.setter
    def publicly_accessible(self, value: bool) -> None:
        self.set_metadata_field(ResourceMetadata.PUBLICLY_ACCESSIBLE, value)

    @property
    def public_access_reasons(self) -> list[str]:
        return ResourceMetadata.PUBLIC_ACCESS_REASONS.get(self._metadata)

    @public_access_reasons.setter
    def public_access_reasons(self, values: list[str]) -> None:
        self.set_metadata_field(ResourceMetadata.PUBLIC_ACCESS_REASONS, values)

    @property
    def public_exposure_reasons(self) -> list[str]:
        return ResourceMetadata.PUBLIC_EXPOSURE_REASONS.get(self._metadata)

    @public_exposure_reasons.setter
    def public_exposure_reasons(self, values: list[str]) -> None:
        self.set_metadata_field(ResourceMetadata.PUBLIC_EXPOSURE_REASONS, values)

    @property
    def internet_ingress_reasons(self) -> list[str]:
        return ResourceMetadata.INTERNET_INGRESS_REASONS.get(self._metadata)

    @internet_ingress_reasons.setter
    def internet_ingress_reasons(self, values: list[str]) -> None:
        self.set_metadata_field(ResourceMetadata.INTERNET_INGRESS_REASONS, values)


@dataclass(slots=True, init=False)
class ResourceInventory:
    provider: str
    resources: Sequence[NormalizedResource]
    unsupported_resources: list[str] = field(default_factory=list)
    plan_time_unknown_resources: int = 0
    other_provider_resource_counts: dict[str, int] = field(default_factory=dict)
    _metadata: dict[str, Any] = field(default_factory=dict, init=False, repr=False)
    if not TYPE_CHECKING:
        # InitVar lets replace() forward metadata without adding a stored field.
        # The explicit constructor and property expose its distinct input/read types to static tools.
        metadata: InitVar[Mapping[_MetadataKey, Any] | None]
    _resources_by_type: dict[str, tuple[NormalizedResource, ...]] = field(init=False, repr=False, default_factory=dict)
    _resources_by_address: dict[str, NormalizedResource] = field(init=False, repr=False, default_factory=dict)
    _resources_by_identifier: dict[str, NormalizedResource] = field(init=False, repr=False, default_factory=dict)
    _resource_positions: dict[int, int] = field(init=False, repr=False, default_factory=dict)
    _indexed_identity_sealed: bool = field(default=False, init=False, repr=False, compare=False)

    def __init__(
        self,
        provider: str,
        resources: Sequence[NormalizedResource],
        unsupported_resources: list[str] | None = None,
        plan_time_unknown_resources: int = 0,
        metadata: Mapping[_MetadataKey, Any] | None = None,
        other_provider_resource_counts: Mapping[str, int] | None = None,
    ) -> None:
        self.provider = provider
        self.resources = resources
        self.unsupported_resources = [] if unsupported_resources is None else unsupported_resources
        self.plan_time_unknown_resources = plan_time_unknown_resources
        self.other_provider_resource_counts = dict(sorted((other_provider_resource_counts or {}).items()))
        self._metadata = _normalized_metadata(metadata)
        self._indexed_identity_sealed = False
        self._build_resource_indexes()

    def __setattr__(self, name: str, value: Any) -> None:
        if getattr(self, "_indexed_identity_sealed", False):
            if name in {"provider", "resources"} or (name == "_indexed_identity_sealed" and value is not True):
                raise AttributeError(f"ResourceInventory.{name} cannot change after inventory indexing.")
        object.__setattr__(self, name, value)

    def _build_resource_indexes(self) -> None:
        resources = tuple(self.resources)
        self.resources = resources
        resources_by_type: dict[str, list[NormalizedResource]] = {}
        resources_by_address: dict[str, NormalizedResource] = {}
        resources_by_identifier: dict[str, NormalizedResource] = {}
        resource_positions: dict[int, int] = {}

        for index, resource in enumerate(resources):
            resource_positions[id(resource)] = index
            resources_by_type.setdefault(resource.resource_type, []).append(resource)
            resources_by_address.setdefault(resource.address, resource)
            for key in (resource.identifier, resource.arn, resource.address):
                if key is None:
                    continue
                resources_by_identifier.setdefault(key, resource)

        self._resources_by_type = {resource_type: tuple(group) for resource_type, group in resources_by_type.items()}
        self._resources_by_address = resources_by_address
        self._resources_by_identifier = resources_by_identifier
        self._resource_positions = resource_positions
        for resource in resources:
            resource._seal_indexed_identity()
        self._indexed_identity_sealed = True

    def _validate_metadata_field_write(self, field: MetadataField[Any]) -> None:
        from tfstride.providers.metadata_ownership import validate_normalized_resource_metadata_write

        validate_normalized_resource_metadata_write(resource_provider=self.provider, field=field)

    @property
    def primary_account_id(self) -> str | None:
        return self.get_metadata_field(InventoryMetadata.PRIMARY_ACCOUNT_ID)

    @primary_account_id.setter
    def primary_account_id(self, value: str | None) -> None:
        self._validate_metadata_field_write(InventoryMetadata.PRIMARY_ACCOUNT_ID)
        InventoryMetadata.PRIMARY_ACCOUNT_ID.set(self._metadata, value)

    def metadata_snapshot(self) -> dict[str, Any]:
        """Return a detached metadata copy for serialization boundaries."""
        return deepcopy(self._metadata)

    def get_metadata_field(self, field: MetadataField[_MetadataValue]) -> _MetadataValue:
        return field.get(self._metadata)

    @property
    def metadata(self) -> Mapping[str, Any]:
        """Detached read-only view; use typed properties or metadata_snapshot() for serialization."""
        return MappingProxyType(self.metadata_snapshot())

    def by_type(self, *resource_types: str) -> list[NormalizedResource]:
        if not resource_types:
            return []

        allowed = set(resource_types)
        if len(allowed) == 1:
            resource_type = next(iter(allowed))
            return list(self._resources_by_type.get(resource_type, ()))

        matches = [resource for resource_type in allowed for resource in self._resources_by_type.get(resource_type, ())]
        matches.sort(key=lambda resource: self._resource_positions[id(resource)])
        return matches

    def get_by_address(self, address: str) -> NormalizedResource | None:
        return self._resources_by_address.get(address)

    def get_by_identifier(self, identifier: str) -> NormalizedResource | None:
        """Legacy unscoped first match; use provider reference indexes for security relationships."""
        return self._resources_by_identifier.get(identifier)


BoundaryAuthorization = Literal["established", "unknown"]


@dataclass(slots=True)
class TrustBoundary:
    identifier: str
    boundary_type: BoundaryType
    source: str
    target: str
    description: str
    rationale: str
    # `unknown` when the crossing is only possible because an authorization input
    # (a policy, binding, or role) is unknown at plan time. Rules see such boundaries
    # only through RuleEvaluationContext.unknown_authorization_boundaries.
    authorization: BoundaryAuthorization = "established"
    unknown_inputs: tuple[str, ...] = ()


@dataclass(slots=True)
class EvidenceItem:
    key: str
    values: list[str] = field(default_factory=list)


@dataclass(slots=True)
class SeverityReasoning:
    internet_exposure: int
    privilege_breadth: int
    data_sensitivity: int
    lateral_movement: int
    blast_radius: int
    final_score: int
    severity: Severity
    computed_severity: Severity | None = None


@dataclass(slots=True)
class Finding:
    title: str
    category: StrideCategory
    severity: Severity
    affected_resources: list[str]
    trust_boundary_id: str | None
    rationale: str
    recommended_mitigation: str
    rule_id: str
    evidence: list[EvidenceItem] = field(default_factory=list)
    severity_reasoning: SeverityReasoning | None = None


@dataclass(slots=True)
class Observation:
    title: str
    observation_id: str
    affected_resources: list[str]
    rationale: str
    evidence: list[EvidenceItem] = field(default_factory=list)
    category: str | None = None


@dataclass(slots=True)
class ResourceCoverage:
    total_resources: int = 0
    provider_resources: int = 0
    normalized_resources: int = 0
    unsupported_resources: int = 0
    plan_time_unknown_resources: int = 0
    unsupported_resource_types: dict[str, int] = field(default_factory=dict)
    # Resources owned by other registered providers, which an explicit provider
    # selection leaves out of this run entirely (not counted as unsupported).
    other_provider_resources: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class RuleCoverage:
    registered_rule_count: int = 0
    enabled_rules: list[str] = field(default_factory=list)
    disabled_rules: list[str] = field(default_factory=list)
    severity_overrides: dict[str, Severity] = field(default_factory=dict)


@dataclass(slots=True)
class UnresolvedReference:
    resource: str
    references: dict[str, list[str]] = field(default_factory=dict)


@dataclass(slots=True)
class ReferenceCoverage:
    unresolved_reference_count: int = 0
    unresolved_references: list[UnresolvedReference] = field(default_factory=list)
    # Symbolically resolved relationships that analysis consulted.
    symbolically_resolved_relationships: int = 0
    ambiguous_symbolic_relationships: int = 0
    unresolved_symbolic_relationships: int = 0
    unsupported_symbolic_relationships: int = 0
    # Symbolically resolved relationships no analysis code consulted, so the modeled
    # link had no effect on findings.
    unconsumed_symbolic_relationships: int = 0


@dataclass(slots=True)
class AnalysisCoverage:
    resources: ResourceCoverage = field(default_factory=ResourceCoverage)
    rules: RuleCoverage = field(default_factory=RuleCoverage)
    references: ReferenceCoverage = field(default_factory=ReferenceCoverage)


class FilterSummary(TypedDict):
    total_findings: int
    active_findings: int
    suppressed_findings: int
    baselined_findings: int
    suppressions_path: str | None
    baseline_path: str | None


@dataclass(slots=True)
class AnalysisResult:
    title: str
    analyzed_file: str
    analyzed_path: str
    inventory: ResourceInventory
    trust_boundaries: list[TrustBoundary]
    findings: list[Finding]
    observations: list[Observation] = field(default_factory=list)
    suppressed_findings: list[Finding] = field(default_factory=list)
    baselined_findings: list[Finding] = field(default_factory=list)
    filter_summary: FilterSummary | None = None
    analysis_coverage: AnalysisCoverage = field(default_factory=AnalysisCoverage)
    limitations: list[str] = field(default_factory=list)
    operation_gaps: OperationGapResults = field(default_factory=OperationGapResults)
