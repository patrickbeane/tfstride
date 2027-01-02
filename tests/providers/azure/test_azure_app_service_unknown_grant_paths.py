from __future__ import annotations

import re
import unittest

from tests.helpers.paths import REPO_ROOT
from tests.providers.azure.test_azure_app_service_key_vault_operation_paths import (
    _key,
    _vault,
)
from tests.providers.azure.test_azure_app_service_key_vault_operation_paths import (
    _role_assignment as _key_role_assignment,
)
from tests.providers.azure.test_azure_app_service_key_vault_operation_paths import (
    _web_app as _key_web_app,
)
from tests.providers.azure.test_azure_app_service_storage_access_paths import (
    _role_assignment as _storage_role_assignment,
)
from tests.providers.azure.test_azure_app_service_storage_access_paths import (
    _storage_account,
)
from tests.providers.azure.test_azure_app_service_storage_access_paths import (
    _web_app as _storage_web_app,
)
from tests.providers.azure.test_azure_public_app_service_storage_mutation_rules import _public
from tfstride.analysis.rule_registry import RulePolicy
from tfstride.analysis.stride_rules import StrideRuleEngine
from tfstride.models import Finding, TerraformResource
from tfstride.providers.azure.app_service_unknown_grant_paths import APP_SERVICE_PATH_RULE_SPECS
from tfstride.providers.azure.normalizer import AzureNormalizer

STORAGE_MUTATION = "azure-public-app-service-storage-mutation-access"
DECRYPT = "azure-public-app-service-key-vault-decrypt-access"
SIGNING = "azure-public-app-service-key-vault-signing-access"


def _with_unknown_scope(resource: TerraformResource) -> TerraformResource:
    resource.values.pop("scope", None)
    resource.unknown_values = {**resource.unknown_values, "scope": True}
    return resource


def _evaluate(resources: list[TerraformResource], *rule_ids: str) -> list[Finding]:
    inventory = AzureNormalizer().normalize(resources)
    return StrideRuleEngine().evaluate(inventory, [], rule_policy=RulePolicy(enabled_rule_ids=frozenset(rule_ids)))


def _unknown_inputs(finding: Finding) -> list[str] | None:
    return {item.key: item.values for item in finding.evidence}.get("unknown_inputs")


class AppServiceUnknownGrantSpecTests(unittest.TestCase):
    def test_every_public_app_service_grant_rule_has_a_worst_case(self) -> None:
        catalog = (REPO_ROOT / "src" / "tfstride" / "providers" / "azure" / "rule_catalog.py").read_text(
            encoding="utf-8"
        )
        rule_ids = set(re.findall(r'rule_id="(azure-public-app-service-[a-z0-9-]+)"', catalog))
        # The diagnostic setting has its own fallback; these families are not yet covered.
        not_wrapped = {
            "azure-public-app-service-diagnostic-setting-disruption",
            "azure-public-app-service-cosmosdb-read-access",
            "azure-public-app-service-cosmosdb-mutation-access",
            "azure-public-app-service-cosmosdb-item-disruption",
            "azure-public-app-service-service-bus-mutation-access",
            "azure-public-app-service-service-bus-receive-access",
            "azure-public-app-service-service-bus-message-disruption",
        }
        self.assertEqual(set(APP_SERVICE_PATH_RULE_SPECS), rule_ids - not_wrapped)
        for rule_id, spec in APP_SERVICE_PATH_RULE_SPECS.items():
            with self.subTest(rule_id=rule_id):
                self.assertEqual(spec.worst_case(1).severity.value, "high")


class StorageUnknownGrantTests(unittest.TestCase):
    def test_unknown_scope_with_a_writing_role_fails_closed(self) -> None:
        findings = _evaluate(
            [
                _storage_account(),
                _public(_storage_web_app()),
                _with_unknown_scope(_storage_role_assignment(scope=None)),
            ],
            STORAGE_MUTATION,
        )

        (finding,) = findings
        self.assertEqual(finding.severity.value, "high")
        self.assertEqual(_unknown_inputs(finding), ["azurerm_role_assignment.orders_blob.scope"])
        self.assertIn("azurerm_storage_account.orders", finding.affected_resources)
        self.assertIn("only known after apply", finding.rationale)

    def test_unknown_scope_with_a_read_only_role_is_quiet(self) -> None:
        reader = _storage_role_assignment(
            scope=None,
            role_name="Storage Blob Data Reader",
            role_definition_id=(
                "/subscriptions/sub-0001/providers/Microsoft.Authorization/roleDefinitions/"
                "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
            ),
        )
        findings = _evaluate(
            [_storage_account(), _public(_storage_web_app()), _with_unknown_scope(reader)], STORAGE_MUTATION
        )
        self.assertEqual(findings, [])

    def test_known_grant_decides_without_unknown_inputs(self) -> None:
        (finding,) = _evaluate(
            [_storage_account(), _public(_storage_web_app()), _storage_role_assignment()], STORAGE_MUTATION
        )
        self.assertIsNone(_unknown_inputs(finding))


class KeyVaultUnknownGrantTests(unittest.TestCase):
    def test_unknown_scope_with_a_crypto_role_fails_closed(self) -> None:
        findings = _evaluate(
            [_vault(rbac_enabled=True), _key(), _public(_key_web_app()), _with_unknown_scope(_key_role_assignment())],
            DECRYPT,
        )

        (finding,) = findings
        self.assertEqual(finding.severity.value, "high")
        self.assertEqual(_unknown_inputs(finding), ["azurerm_role_assignment.key_access.scope"])
        self.assertIn("azurerm_key_vault_key.signing", finding.affected_resources)

    def test_unknown_scope_with_an_unwrap_only_role_does_not_open_signing(self) -> None:
        unwrap_only = _key_role_assignment(
            role_id="e147488a-f6f5-4113-8e2d-b22465e65bf6", role_name="Key Vault Crypto Service Encryption User"
        )
        findings = _evaluate(
            [_vault(rbac_enabled=True), _key(), _public(_key_web_app()), _with_unknown_scope(unwrap_only)], SIGNING
        )
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
