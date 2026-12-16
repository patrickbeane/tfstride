from __future__ import annotations

import unittest
from typing import Any

from tfstride.models import TerraformResource
from tfstride.providers.azure.arm_scope import assignment_role_id_undecided
from tfstride.providers.azure.normalizer import AzureNormalizer


def _assignment(values: dict[str, Any], unknown_values: dict[str, Any]) -> bool:
    resource = TerraformResource(
        address="azurerm_role_assignment.example",
        mode="managed",
        resource_type="azurerm_role_assignment",
        name="example",
        provider_name="registry.terraform.io/hashicorp/azurerm",
        values={"scope": "/subscriptions/sub-0001", "principal_id": "principal", **values},
        unknown_values=unknown_values,
    )
    (normalized,) = AzureNormalizer().normalize([resource]).resources
    return assignment_role_id_undecided(normalized)


class AssignmentRoleIdUndecidedTests(unittest.TestCase):
    def test_known_name_decides_when_the_computed_id_is_unknown(self) -> None:
        self.assertFalse(_assignment({"role_definition_name": "Reader"}, {"role_definition_id": True}))

    def test_unknown_id_without_a_known_name_is_undecided(self) -> None:
        self.assertTrue(_assignment({}, {"role_definition_id": True}))
        self.assertTrue(_assignment({}, {"role_definition_id": True, "role_definition_name": True}))

    def test_known_id_is_never_undecided(self) -> None:
        self.assertFalse(_assignment({"role_definition_id": "/providers/x/roleDefinitions/y"}, {}))


if __name__ == "__main__":
    unittest.main()
