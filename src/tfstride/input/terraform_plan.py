from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tfstride.input.configuration_references import attach_configuration_reference_resolutions
from tfstride.models import TerraformPlan, TerraformResource

SUPPORTED_FORMAT_MAJOR_VERSION = 1


class TerraformPlanLoadError(ValueError):
    """Raised when an input file is not a usable Terraform plan JSON document."""


def load_terraform_plan(path: str | Path) -> TerraformPlan:
    plan_path = Path(path)
    try:
        payload = json.loads(plan_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise TerraformPlanLoadError(f"Terraform plan file not found: {plan_path}") from exc
    except IsADirectoryError as exc:
        raise TerraformPlanLoadError(f"Terraform plan path is a directory: {plan_path}") from exc
    except OSError as exc:
        raise TerraformPlanLoadError(f"Failed to read Terraform plan file {plan_path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise TerraformPlanLoadError(f"Failed to decode Terraform plan JSON in {plan_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise TerraformPlanLoadError(f"Failed to parse Terraform plan JSON in {plan_path}: {exc.msg}") from exc

    if not isinstance(payload, dict):
        raise TerraformPlanLoadError(f"Terraform plan input must be a JSON object: {plan_path}")

    terraform_version = payload.get("terraform_version")
    if not isinstance(terraform_version, str) or not terraform_version:
        raise TerraformPlanLoadError(
            f"Input is not a Terraform plan JSON document: missing `terraform_version` in {plan_path}"
        )

    _validate_plan_status(payload, plan_path)

    planned_values = payload.get("planned_values")
    if not isinstance(planned_values, dict):
        raise TerraformPlanLoadError(
            f"Input is not a Terraform plan JSON document: missing `planned_values` object in {plan_path}"
        )

    root_module = planned_values.get("root_module")
    if not isinstance(root_module, dict):
        raise TerraformPlanLoadError(
            f"Input is not a Terraform plan JSON document: missing `planned_values.root_module` in {plan_path}"
        )

    unknown_values_by_address = _collect_unknown_values_by_address(payload, plan_path)
    resources = _collect_module_resources(
        root_module,
        plan_path=plan_path,
        module_path="planned_values.root_module",
        unknown_values_by_address=unknown_values_by_address,
    )
    attach_configuration_reference_resolutions(
        payload.get("configuration"),
        root_module,
        resources,
    )
    return TerraformPlan(
        source_path=str(plan_path),
        terraform_version=terraform_version,
        resources=resources,
    )


def _validate_plan_status(payload: dict[str, Any], plan_path: Path) -> None:
    """Reject plans whose contents cannot be trusted as a complete picture of planned changes."""
    if "format_version" in payload:
        format_version = payload["format_version"]
        if not _is_supported_format_version(format_version):
            raise TerraformPlanLoadError(
                f"Unsupported Terraform plan `format_version` {format_version!r} in {plan_path}: "
                f"expected a `{SUPPORTED_FORMAT_MAJOR_VERSION}.x` version string"
            )

    if "errored" in payload:
        errored = payload["errored"]
        if not isinstance(errored, bool):
            raise TerraformPlanLoadError(f"Terraform plan `errored` must be a boolean in {plan_path}")
        if errored:
            raise TerraformPlanLoadError(
                f"Terraform plan in {plan_path} is marked `errored` and may be incomplete; "
                "fix the planning errors and regenerate the plan"
            )

    # Terraform sets `complete: false` when the plan does not cover every resource
    # instance in configuration and state, for example under `-target` or when
    # changes are deferred. Resources left out of planned_values cannot take part in
    # trust-path analysis, so findings from such a plan can silently miss exposure.
    # `applyable: false` alone only means "no changes" and is deliberately accepted.
    if "complete" in payload:
        complete = payload["complete"]
        if not isinstance(complete, bool):
            raise TerraformPlanLoadError(f"Terraform plan `complete` must be a boolean in {plan_path}")
        if not complete:
            raise TerraformPlanLoadError(
                f"Terraform plan in {plan_path} is marked incomplete (`complete: false`), so it does not cover "
                "every resource in configuration and state; regenerate it without `-target` and without "
                "deferred changes"
            )


def _is_supported_format_version(value: object) -> bool:
    if not isinstance(value, str):
        return False
    major, separator, minor = value.partition(".")
    return bool(separator) and major.isdecimal() and minor.isdecimal() and int(major) == SUPPORTED_FORMAT_MAJOR_VERSION


def _collect_module_resources(
    module: dict[str, Any],
    *,
    plan_path: Path,
    module_path: str,
    unknown_values_by_address: dict[str, dict[str, Any]],
) -> list[TerraformResource]:
    resources: list[TerraformResource] = []
    raw_resources = module.get("resources", [])
    if raw_resources is None:
        raw_resources = []
    if not isinstance(raw_resources, list):
        raise TerraformPlanLoadError(f"`{module_path}.resources` must be an array in {plan_path}")

    for index, resource in enumerate(raw_resources):
        resource_path = f"{module_path}.resources[{index}]"
        if not isinstance(resource, dict):
            raise TerraformPlanLoadError(f"`{resource_path}` must be an object in {plan_path}")
        address = _required_string(resource, "address", resource_path, plan_path)
        resource_type = _required_string(resource, "type", resource_path, plan_path)
        name = _required_string(resource, "name", resource_path, plan_path)
        mode = _optional_string(resource, "mode", resource_path, plan_path, default="managed")
        provider_name = _optional_string(resource, "provider_name", resource_path, plan_path, default="")
        provider_config_key = (
            _optional_string(
                resource,
                "provider_config_key",
                resource_path,
                plan_path,
                default="",
            )
            or None
        )
        values = resource.get("values", {})
        if values is None:
            values = {}
        if not isinstance(values, dict):
            raise TerraformPlanLoadError(f"`{resource_path}.values` must be an object in {plan_path}")
        resources.append(
            TerraformResource(
                address=address,
                mode=mode,
                resource_type=resource_type,
                name=name,
                provider_name=provider_name,
                values=values,
                provider_config_key=provider_config_key,
                unknown_values=dict(unknown_values_by_address.get(address, {})),
            )
        )
    # Terraform nests resources under child modules recursively; flatten them here so
    # the rest of the engine can analyze one uniform resource list.
    raw_child_modules = module.get("child_modules", [])
    if raw_child_modules is None:
        raw_child_modules = []
    if not isinstance(raw_child_modules, list):
        raise TerraformPlanLoadError(f"`{module_path}.child_modules` must be an array in {plan_path}")

    for index, child_module in enumerate(raw_child_modules):
        child_module_path = f"{module_path}.child_modules[{index}]"
        if not isinstance(child_module, dict):
            raise TerraformPlanLoadError(f"`{child_module_path}` must be an object in {plan_path}")
        resources.extend(
            _collect_module_resources(
                child_module,
                plan_path=plan_path,
                module_path=child_module_path,
                unknown_values_by_address=unknown_values_by_address,
            )
        )
    return resources


def _collect_unknown_values_by_address(
    payload: dict[str, Any],
    plan_path: Path,
) -> dict[str, dict[str, Any]]:
    raw_changes = payload.get("resource_changes", [])
    if raw_changes is None:
        return {}
    if not isinstance(raw_changes, list):
        raise TerraformPlanLoadError(f"`resource_changes` must be an array in {plan_path}")

    unknown_values_by_address: dict[str, dict[str, Any]] = {}
    for index, raw_change in enumerate(raw_changes):
        change_path = f"resource_changes[{index}]"
        if not isinstance(raw_change, dict):
            raise TerraformPlanLoadError(f"`{change_path}` must be an object in {plan_path}")
        address = raw_change.get("address")
        if not isinstance(address, str) or not address.strip():
            raise TerraformPlanLoadError(f"`{change_path}.address` must be a non-empty string in {plan_path}")
        deposed = raw_change.get("deposed")
        if deposed is not None and not isinstance(deposed, str):
            raise TerraformPlanLoadError(f"`{change_path}.deposed` must be a string in {plan_path}")
        if deposed:
            # A deposed object (left in state by an interrupted create_before_destroy
            # replacement) shares its address with the current object but is only
            # being destroyed. Its empty `after_unknown` must not overwrite the
            # current object's unknown values, which planned_values omits.
            continue
        change = raw_change.get("change", {})
        if change is None:
            change = {}
        if not isinstance(change, dict):
            raise TerraformPlanLoadError(f"`{change_path}.change` must be an object in {plan_path}")
        after_unknown = change.get("after_unknown", {})
        if after_unknown is None:
            after_unknown = {}
        if not isinstance(after_unknown, dict):
            raise TerraformPlanLoadError(f"`{change_path}.change.after_unknown` must be an object in {plan_path}")
        unknown_values_by_address[address] = after_unknown
    return unknown_values_by_address


def _required_string(
    payload: dict[str, Any],
    key: str,
    resource_path: str,
    plan_path: Path,
) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise TerraformPlanLoadError(f"`{resource_path}.{key}` must be a non-empty string in {plan_path}")
    return value


def _optional_string(
    payload: dict[str, Any],
    key: str,
    resource_path: str,
    plan_path: Path,
    *,
    default: str,
) -> str:
    value = payload.get(key, default)
    if value is None:
        return default
    if not isinstance(value, str):
        raise TerraformPlanLoadError(f"`{resource_path}.{key}` must be a string in {plan_path}")
    return value
