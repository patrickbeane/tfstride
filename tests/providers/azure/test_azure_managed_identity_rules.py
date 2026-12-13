from __future__ import annotations

import unittest

from tfstride.analysis.boundaries import detect_trust_boundaries
from tfstride.analysis.rule_registry import RulePolicy
from tfstride.analysis.stride_rules import StrideRuleEngine
from tfstride.models import TerraformResource
from tfstride.providers.azure.normalizer import AzureNormalizer
from tfstride.providers.azure.resource_facts import azure_facts
from tfstride.providers.azure.resource_types import AzureResourceType
from tfstride.providers.azure.rules import AZURE_RULE_GROUP_IDS


def _resource(
    resource_type: str,
    name: str,
    values: dict[str, object],
    *,
    unknown_values: dict[str, object] | None = None,
) -> TerraformResource:
    return TerraformResource(
        address=f"{resource_type}.{name}",
        mode="managed",
        resource_type=resource_type,
        name=name,
        provider_name="registry.terraform.io/hashicorp/azurerm",
        values=values,
        unknown_values=unknown_values or {},
    )


def _role_assignment(
    name: str = "assignment",
    *,
    principal_id: object = "principal-id",
    role_definition_name: object = "Owner",
    role_definition_id: object | None = None,
    scope: object = "/subscriptions/sub-0001",
    unknown_values: dict[str, object] | None = None,
) -> TerraformResource:
    values: dict[str, object] = {
        "scope": scope,
        "role_definition_name": role_definition_name,
        "principal_id": principal_id,
        "principal_type": "ServicePrincipal",
    }
    if role_definition_id is not None:
        values["role_definition_id"] = role_definition_id
    return _resource(AzureResourceType.ROLE_ASSIGNMENT, name, values, unknown_values=unknown_values)


def _user_assigned_identity(
    name: str = "deploy",
    *,
    resource_id: str | None = None,
    principal_id: str = "principal-id",
    client_id: str = "client-id",
) -> TerraformResource:
    values: dict[str, object] = {
        "name": name,
        "principal_id": principal_id,
        "client_id": client_id,
        "tenant_id": "tenant-id",
    }
    if resource_id is not None:
        values["id"] = resource_id
    return _resource(AzureResourceType.USER_ASSIGNED_IDENTITY, name, values)


def _storage_account() -> TerraformResource:
    return _resource(
        AzureResourceType.STORAGE_ACCOUNT,
        "logs",
        {
            "id": "/subscriptions/sub-0001/resourceGroups/app/providers/Microsoft.Storage/storageAccounts/logs",
            "name": "logs",
            "allow_nested_items_to_be_public": False,
            "shared_access_key_enabled": False,
            "min_tls_version": "TLS1_2",
            "public_network_access_enabled": False,
            "network_rules": [{"default_action": "Deny"}],
            "infrastructure_encryption_enabled": True,
            "customer_managed_key": [
                {
                    "key_vault_key_id": "azurerm_key_vault_key.storage.id",
                    "user_assigned_identity_id": "azurerm_user_assigned_identity.storage.id",
                }
            ],
            "blob_properties": [
                {
                    "versioning_enabled": True,
                    "delete_retention_policy": [{"days": 30}],
                    "container_delete_retention_policy": [{"days": 14}],
                    "restore_policy": [{"days": 7}],
                }
            ],
        },
    )


def _storage_container(access_type: str = "private") -> TerraformResource:
    return _resource(
        AzureResourceType.STORAGE_CONTAINER,
        "objects",
        {
            "name": "objects",
            "storage_account_id": "azurerm_storage_account.logs.id",
            "container_access_type": access_type,
        },
    )


def _diagnostic_setting() -> TerraformResource:
    return _resource(
        AzureResourceType.MONITOR_DIAGNOSTIC_SETTING,
        "logs",
        {
            "name": "logs-audit",
            "target_resource_id": "azurerm_storage_account.logs.id",
            "log_analytics_workspace_id": "azurerm_log_analytics_workspace.security.id",
            "enabled_log": [{"category_group": "audit"}],
        },
    )


def _network_security_group(port: str = "443") -> TerraformResource:
    return _resource(
        AzureResourceType.NETWORK_SECURITY_GROUP,
        "web_nic",
        {
            "name": "web-nic",
            "security_rule": [
                {
                    "name": "allow-public",
                    "priority": 200,
                    "direction": "Inbound",
                    "access": "Allow",
                    "protocol": "Tcp",
                    "source_address_prefix": "Internet",
                    "source_port_range": "*",
                    "destination_address_prefix": "*",
                    "destination_port_range": port,
                }
            ],
        },
    )


def _public_ip() -> TerraformResource:
    return _resource(
        AzureResourceType.PUBLIC_IP,
        "web",
        {
            "id": "/subscriptions/sub-0001/resourceGroups/app/providers/Microsoft.Network/publicIPAddresses/web",
            "name": "web",
            "ip_address": "203.0.113.44",
        },
    )


def _network_interface() -> TerraformResource:
    return _resource(
        AzureResourceType.NETWORK_INTERFACE,
        "web",
        {
            "id": "/subscriptions/sub-0001/resourceGroups/app/providers/Microsoft.Network/networkInterfaces/web",
            "name": "web",
            "ip_configuration": [
                {
                    "name": "primary",
                    "subnet_id": "azurerm_subnet.web.id",
                    "public_ip_address_id": "azurerm_public_ip.web.id",
                }
            ],
        },
    )


def _network_interface_nsg_association() -> TerraformResource:
    return _resource(
        AzureResourceType.NETWORK_INTERFACE_SECURITY_GROUP_ASSOCIATION,
        "web",
        {
            "network_interface_id": "azurerm_network_interface.web.id",
            "network_security_group_id": "azurerm_network_security_group.web_nic.id",
        },
    )


def _subnet() -> TerraformResource:
    return _resource(
        AzureResourceType.SUBNET,
        "web",
        {
            "id": "/subscriptions/sub-0001/resourceGroups/app/providers/Microsoft.Network/virtualNetworks/main/subnets/web",
            "name": "web",
            "address_prefixes": ["10.0.1.0/24"],
        },
    )


def _public_vm_with_user_assigned_identity() -> list[TerraformResource]:
    return [
        _subnet(),
        _network_security_group(),
        _public_ip(),
        _network_interface(),
        _network_interface_nsg_association(),
        _resource(
            AzureResourceType.LINUX_VIRTUAL_MACHINE,
            "web",
            {
                "id": "/subscriptions/sub-0001/resourceGroups/app/providers/Microsoft.Compute/virtualMachines/web",
                "name": "web",
                "network_interface_ids": ["azurerm_network_interface.web.id"],
                "identity": [
                    {
                        "type": "UserAssigned",
                        "identity_ids": ["azurerm_user_assigned_identity.deploy.id"],
                    }
                ],
            },
        ),
    ]


def _public_vm_without_identity(port: str = "22") -> list[TerraformResource]:
    return [
        _subnet(),
        _network_security_group(port),
        _public_ip(),
        _network_interface(),
        _network_interface_nsg_association(),
        _resource(
            AzureResourceType.LINUX_VIRTUAL_MACHINE,
            "web",
            {
                "id": "/subscriptions/sub-0001/resourceGroups/app/providers/Microsoft.Compute/virtualMachines/web",
                "name": "web",
                "network_interface_ids": ["azurerm_network_interface.web.id"],
            },
        ),
    ]


def _app_service(
    *,
    resource_type: str = AzureResourceType.LINUX_WEB_APP,
    name: str = "app",
    public_network: bool = True,
    identity: list[dict[str, object]] | None = None,
) -> TerraformResource:
    values: dict[str, object] = {
        "id": f"/subscriptions/sub-0001/resourceGroups/app/providers/Microsoft.Web/sites/{name}",
        "name": name,
        "service_plan_id": "azurerm_service_plan.apps.id",
        "public_network_access_enabled": public_network,
        "site_config": [{"minimum_tls_version": "1.2"}],
    }
    if identity is not None:
        values["identity"] = identity
    return _resource(resource_type, name, values)


def _system_assigned_app_identity(principal_id: str = "principal-id") -> list[dict[str, object]]:
    return [
        {
            "type": "SystemAssigned",
            "principal_id": principal_id,
            "tenant_id": "tenant-id",
            "identity_ids": [],
        }
    ]


def _user_assigned_app_identity(
    reference: str = "azurerm_user_assigned_identity.deploy.id",
) -> list[dict[str, object]]:
    return [
        {
            "type": "UserAssigned",
            "identity_ids": [reference],
        }
    ]


def _evaluate(resources: list[TerraformResource], *rule_ids: str):
    inventory = AzureNormalizer().normalize(resources)
    boundaries = detect_trust_boundaries(inventory)
    findings = StrideRuleEngine().evaluate(
        inventory,
        boundaries,
        rule_policy=RulePolicy(enabled_rule_ids=frozenset(rule_ids)),
    )
    return inventory, boundaries, findings


def _all_azure_rule_ids() -> tuple[str, ...]:
    return tuple(rule_id for group in AZURE_RULE_GROUP_IDS for rule_id in group)


class AzureManagedIdentityRuleTests(unittest.TestCase):
    def test_managed_identity_broad_subscription_rbac_is_detected(self) -> None:
        _, _, findings = _evaluate(
            [_user_assigned_identity(), _role_assignment(role_definition_name="Owner")],
            "azure-managed-identity-broad-rbac",
        )

        self.assertEqual([finding.rule_id for finding in findings], ["azure-managed-identity-broad-rbac"])
        finding = findings[0]
        self.assertEqual(finding.severity.value, "high")
        self.assertEqual(
            finding.affected_resources,
            ["azurerm_user_assigned_identity.deploy", "azurerm_role_assignment.assignment"],
        )
        evidence = {item.key: item.values for item in finding.evidence}
        self.assertIn("principal_id=principal-id", evidence["managed_identity"])
        self.assertEqual(evidence["breadth_signals"], ["subscription_scope", "broad_builtin_role"])
        self.assertIn("role=Owner", evidence["role_assignments"][0])
        self.assertEqual(evidence["privilege_categories"], ["full-admin", "iam-admin", "policy-admin"])
        self.assertIn("grant_1=role=Owner", evidence["privileged_access"][0])

    def test_reader_at_resource_scope_is_not_broad_rbac(self) -> None:
        _, _, findings = _evaluate(
            [
                _storage_account(),
                _user_assigned_identity(),
                _role_assignment(
                    role_definition_name="Reader",
                    scope="azurerm_storage_account.logs.id",
                ),
            ],
            "azure-managed-identity-broad-rbac",
        )

        self.assertEqual(findings, [])

    def test_app_service_system_identity_broad_rbac_is_detected(self) -> None:
        _, _, findings = _evaluate(
            [
                _app_service(identity=_system_assigned_app_identity()),
                _role_assignment(role_definition_name="Owner"),
            ],
            "azure-managed-identity-broad-rbac",
        )

        self.assertEqual([finding.rule_id for finding in findings], ["azure-managed-identity-broad-rbac"])
        finding = findings[0]
        self.assertEqual(
            finding.affected_resources,
            ["azurerm_linux_web_app.app", "azurerm_role_assignment.assignment"],
        )
        evidence = {item.key: item.values for item in finding.evidence}
        self.assertIn("address=azurerm_linux_web_app.app", evidence["managed_identity"])
        self.assertIn("identity_type=SystemAssigned", evidence["managed_identity"])
        self.assertEqual(evidence["breadth_signals"], ["subscription_scope", "broad_builtin_role"])

    def test_unknown_role_assignment_role_fails_closed(self) -> None:
        # The role may be a broad built-in role, which makes the worst case high, so the
        # finding is reported with the unknown input named rather than going quiet.
        _, _, findings = _evaluate(
            [
                _user_assigned_identity(),
                _role_assignment(
                    role_definition_name=None,
                    unknown_values={"role_definition_name": True},
                ),
            ],
            "azure-managed-identity-broad-rbac",
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "high")
        self.assertIn("only known after apply", findings[0].rationale)
        evidence = {item.key: item.values for item in findings[0].evidence}
        self.assertEqual(evidence["unknown_inputs"], ["azurerm_role_assignment.assignment.role_definition_name"])

    def test_public_user_assigned_identity_path_to_storage_is_detected(self) -> None:
        _, boundaries, findings = _evaluate(
            [
                _storage_account(),
                _user_assigned_identity(),
                *_public_vm_with_user_assigned_identity(),
                _role_assignment(
                    role_definition_name="Storage Blob Data Owner",
                    scope="azurerm_storage_account.logs.id",
                ),
            ],
            "azure-public-workload-sensitive-resource-access",
        )

        self.assertEqual(
            [boundary.identifier for boundary in boundaries],
            ["internet-to-service:internet->azurerm_linux_virtual_machine.web"],
        )
        self.assertEqual(
            [finding.rule_id for finding in findings],
            ["azure-public-workload-sensitive-resource-access"],
        )
        finding = findings[0]
        self.assertEqual(finding.severity.value, "high")
        self.assertEqual(
            finding.affected_resources,
            [
                "azurerm_linux_virtual_machine.web",
                "azurerm_user_assigned_identity.deploy",
                "azurerm_role_assignment.assignment",
                "azurerm_storage_account.logs",
            ],
        )
        self.assertEqual(
            finding.trust_boundary_id,
            "internet-to-service:internet->azurerm_linux_virtual_machine.web",
        )
        evidence = {item.key: item.values for item in finding.evidence}
        self.assertIn("address=azurerm_linux_virtual_machine.web", evidence["public_workloads"][0])
        self.assertIn("target=azurerm_storage_account.logs", evidence["sensitive_resource_assignments"][0])

    def test_public_app_service_system_identity_path_to_storage_is_detected(self) -> None:
        inventory, boundaries, findings = _evaluate(
            [
                _storage_account(),
                _app_service(identity=_system_assigned_app_identity()),
                _role_assignment(
                    role_definition_name="Storage Blob Data Owner",
                    scope="azurerm_storage_account.logs.id",
                ),
            ],
            "azure-public-workload-sensitive-resource-access",
        )

        app = inventory.get_by_address("azurerm_linux_web_app.app")
        assert app is not None
        self.assertEqual(len(azure_facts(app).managed_identity_role_assignments), 1)
        self.assertEqual(boundaries, [])
        self.assertEqual(
            [finding.rule_id for finding in findings],
            ["azure-public-workload-sensitive-resource-access"],
        )
        finding = findings[0]
        self.assertEqual(
            finding.affected_resources,
            [
                "azurerm_linux_web_app.app",
                "azurerm_role_assignment.assignment",
                "azurerm_storage_account.logs",
            ],
        )
        self.assertIsNone(finding.trust_boundary_id)
        evidence = {item.key: item.values for item in finding.evidence}
        self.assertEqual(
            evidence["public_workloads"],
            ["address=azurerm_linux_web_app.app; public_network_access_enabled=true"],
        )
        self.assertIn("address=azurerm_linux_web_app.app", evidence["managed_identity"])
        self.assertIn("target=azurerm_storage_account.logs", evidence["sensitive_resource_assignments"][0])

    def test_public_function_user_assigned_identity_path_to_storage_is_detected(self) -> None:
        _, _, findings = _evaluate(
            [
                _storage_account(),
                _user_assigned_identity(),
                _app_service(
                    resource_type=AzureResourceType.LINUX_FUNCTION_APP,
                    name="fn",
                    identity=_user_assigned_app_identity(),
                ),
                _role_assignment(
                    role_definition_name="Storage Blob Data Owner",
                    scope="azurerm_storage_account.logs.id",
                ),
            ],
            "azure-public-workload-sensitive-resource-access",
        )

        self.assertEqual(
            [finding.rule_id for finding in findings],
            ["azure-public-workload-sensitive-resource-access"],
        )
        finding = findings[0]
        self.assertEqual(
            finding.affected_resources,
            [
                "azurerm_linux_function_app.fn",
                "azurerm_user_assigned_identity.deploy",
                "azurerm_role_assignment.assignment",
                "azurerm_storage_account.logs",
            ],
        )
        evidence = {item.key: item.values for item in finding.evidence}
        self.assertEqual(
            evidence["public_workloads"],
            ["address=azurerm_linux_function_app.fn; public_network_access_enabled=true"],
        )
        self.assertIn("address=azurerm_user_assigned_identity.deploy", evidence["managed_identity"])

    def test_ambiguous_user_assigned_identity_reference_fails_closed_in_any_input_order(self) -> None:
        shared_id = (
            "/subscriptions/sub-0001/resourceGroups/app/providers/"
            "Microsoft.ManagedIdentity/userAssignedIdentities/shared"
        )

        for identity_order in (("assigned", "other"), ("other", "assigned")):
            with self.subTest(order=identity_order):
                identities = {
                    "assigned": _user_assigned_identity(
                        "assigned",
                        resource_id=shared_id,
                        principal_id="principal-id",
                        client_id="assigned-client-id",
                    ),
                    "other": _user_assigned_identity(
                        "other",
                        resource_id=shared_id,
                        principal_id="other-principal-id",
                        client_id="other-client-id",
                    ),
                }
                _, _, findings = _evaluate(
                    [
                        _storage_account(),
                        *(identities[name] for name in identity_order),
                        _app_service(identity=_user_assigned_app_identity(shared_id)),
                        _role_assignment(
                            role_definition_name="Storage Blob Data Owner",
                            scope="azurerm_storage_account.logs.id",
                        ),
                    ],
                    "azure-public-workload-sensitive-resource-access",
                )

                self.assertEqual(findings, [])

    def test_private_workload_sensitive_assignment_is_not_public_path(self) -> None:
        _, _, findings = _evaluate(
            [
                _storage_account(),
                _user_assigned_identity(),
                _role_assignment(
                    role_definition_name="Storage Blob Data Owner",
                    scope="azurerm_storage_account.logs.id",
                ),
            ],
            "azure-public-workload-sensitive-resource-access",
        )

        self.assertEqual(findings, [])

    def test_private_app_service_sensitive_assignment_is_not_public_path(self) -> None:
        _, _, findings = _evaluate(
            [
                _storage_account(),
                _app_service(public_network=False, identity=_system_assigned_app_identity()),
                _role_assignment(
                    role_definition_name="Storage Blob Data Owner",
                    scope="azurerm_storage_account.logs.id",
                ),
            ],
            "azure-public-workload-sensitive-resource-access",
        )

        self.assertEqual(findings, [])

    def test_public_app_without_identity_does_not_invent_sensitive_path(self) -> None:
        _, _, findings = _evaluate(
            [
                _storage_account(),
                _app_service(identity=None),
                _role_assignment(
                    principal_id="external-principal-id",
                    role_definition_name="Storage Blob Data Owner",
                    scope="azurerm_storage_account.logs.id",
                ),
            ],
            "azure-public-workload-sensitive-resource-access",
        )

        self.assertEqual(findings, [])

    def test_reader_assignment_to_sensitive_resource_is_not_sensitive_access_path(self) -> None:
        _, _, findings = _evaluate(
            [
                _storage_account(),
                _user_assigned_identity(),
                *_public_vm_with_user_assigned_identity(),
                _role_assignment(
                    role_definition_name="Reader",
                    scope="azurerm_storage_account.logs.id",
                ),
            ],
            "azure-public-workload-sensitive-resource-access",
        )

        self.assertEqual(findings, [])

    def test_public_compute_without_identity_does_not_create_duplicate_sensitive_findings(self) -> None:
        _, _, findings = _evaluate(
            _public_vm_without_identity(port="22"),
            "azure-public-compute-broad-ingress",
            "azure-public-workload-sensitive-resource-access",
        )

        self.assertEqual([finding.rule_id for finding in findings], ["azure-public-compute-broad-ingress"])

    def test_public_storage_without_identity_does_not_create_duplicate_sensitive_findings(self) -> None:
        _, _, findings = _evaluate(
            [
                _resource(
                    AzureResourceType.STORAGE_ACCOUNT,
                    "logs",
                    {
                        "id": "/subscriptions/sub-0001/resourceGroups/app/providers/Microsoft.Storage/storageAccounts/logs",
                        "name": "logs",
                        "allow_nested_items_to_be_public": True,
                        "shared_access_key_enabled": True,
                        "min_tls_version": "TLS1_1",
                        "public_network_access_enabled": True,
                        "infrastructure_encryption_enabled": True,
                        "customer_managed_key": [
                            {
                                "key_vault_key_id": "azurerm_key_vault_key.storage.id",
                                "user_assigned_identity_id": "azurerm_user_assigned_identity.storage.id",
                            }
                        ],
                        "blob_properties": [
                            {
                                "versioning_enabled": True,
                                "delete_retention_policy": [{"days": 30}],
                                "container_delete_retention_policy": [{"days": 14}],
                                "restore_policy": [{"days": 7}],
                            }
                        ],
                    },
                ),
                _storage_container("blob"),
                _diagnostic_setting(),
            ],
            *_all_azure_rule_ids(),
        )

        self.assertEqual(
            [finding.rule_id for finding in findings],
            [
                "azure-storage-container-public-access",
                "azure-storage-account-nested-public-access-enabled",
                "azure-storage-account-shared-key-enabled",
                "azure-storage-account-minimum-tls-below-1-2",
                "azure-storage-account-public-network-unrestricted",
                "azure-storage-account-missing-private-endpoint",
            ],
        )


if __name__ == "__main__":
    unittest.main()
