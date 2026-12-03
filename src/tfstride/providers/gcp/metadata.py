from __future__ import annotations

from tfstride.providers.gcp.audit_telemetry_disruption_evidence import (
    GcpCloudRunLoggingSinkAuditTelemetryDisruptionPath,
)
from tfstride.providers.gcp.firewall_ingress_evidence import GcpEffectiveFirewallIngress
from tfstride.providers.gcp.firewall_matches import GcpFirewallMatch
from tfstride.providers.gcp.kms_dependency_evidence import GcpKmsEncryptionDependency
from tfstride.providers.gcp.kms_evidence import (
    GcpCloudRunKmsManagementPath,
    GcpCloudRunKmsOperationPath,
    GcpKmsIamGrant,
    GcpKmsKeyRingIamGrant,
)
from tfstride.providers.gcp.message_removal_evidence import (
    GcpCloudRunPubsubMessageRemovalPath,
)
from tfstride.providers.gcp.messaging_topology_destruction_evidence import (
    GcpCloudRunPubsubTopologyDestructionPath,
)
from tfstride.providers.gcp.object_storage_deletion_evidence import (
    GcpCloudRunGcsObjectDeletionPath,
)
from tfstride.providers.gcp.object_storage_topology_destruction_evidence import (
    GcpCloudRunGcsBucketTopologyDestructionPath,
)
from tfstride.providers.gcp.protected_data_evidence import (
    GcpCloudRunGcsAccessPath,
    GcpCloudRunGcsProtectedDataConvergence,
)
from tfstride.providers.gcp.secret_management_evidence import (
    GcpCloudRunSecretManagementPath,
    GcpSecretManagerIamGrant,
)
from tfstride.providers.gcp.structured_data_deletion_evidence import (
    GcpCloudRunFirestoreDeletionPath,
)
from tfstride.providers.gcp.structured_data_topology_destruction_evidence import (
    GcpCloudRunFirestoreDatabaseTopologyDestructionPath,
)
from tfstride.resource_metadata import (
    BoolMetadataField,
    DictListMetadataField,
    DictMetadataField,
    OptionalIntMetadataField,
    OptionalStringMetadataField,
    RecordListMetadataField,
    StringListMetadataField,
)


class GcpResourceMetadata:
    """GCP-owned metadata fields preserved by the provider normalizers."""

    NAME = OptionalStringMetadataField("name")
    SELF_LINK = OptionalStringMetadataField("self_link")
    PROJECT = OptionalStringMetadataField("project")
    REGION = OptionalStringMetadataField("region")
    ZONE = OptionalStringMetadataField("zone")
    NETWORK = OptionalStringMetadataField("network")
    SUBNETWORK = OptionalStringMetadataField("subnetwork")
    CIDR_RANGE = OptionalStringMetadataField("cidr_range")
    PRIVATE_CONNECTIVITY_PURPOSE = OptionalStringMetadataField("private_connectivity_purpose")
    PRIVATE_CONNECTIVITY_ADDRESS_TYPE = OptionalStringMetadataField("private_connectivity_address_type")
    PRIVATE_CONNECTIVITY_ADDRESS = OptionalStringMetadataField("private_connectivity_address")
    PRIVATE_CONNECTIVITY_SERVICE = OptionalStringMetadataField("private_connectivity_service")
    PRIVATE_CONNECTIVITY_PEERING = OptionalStringMetadataField("private_connectivity_peering")
    PRIVATE_CONNECTIVITY_TARGET_SERVICE = OptionalStringMetadataField("private_connectivity_target_service")
    PSC_CONNECTION_ID = OptionalStringMetadataField("psc_connection_id")
    PSC_CONNECTION_STATUS = OptionalStringMetadataField("psc_connection_status")
    PSC_CONNECTION_PREFERENCE = OptionalStringMetadataField("psc_connection_preference")
    PSC_SERVICE_LABEL = OptionalStringMetadataField("psc_service_label")
    PSC_SERVICE_NAME = OptionalStringMetadataField("psc_service_name")
    PSC_SERVICE_CLASS = OptionalStringMetadataField("psc_service_class")
    MACHINE_TYPE = OptionalStringMetadataField("machine_type")
    DATABASE_VERSION = OptionalStringMetadataField("database_version")
    CLOUD_SQL_PRIVATE_NETWORK = OptionalStringMetadataField("cloud_sql_private_network")
    CLOUD_SQL_SSL_MODE = OptionalStringMetadataField("cloud_sql_ssl_mode")
    CLOUD_SQL_AVAILABILITY_TYPE = OptionalStringMetadataField("availability_type")
    CLOUD_SQL_CONNECTOR_ENFORCEMENT = OptionalStringMetadataField("cloud_sql_connector_enforcement")
    CLOUD_SQL_QUERY_INSIGHTS_STATE = OptionalStringMetadataField("cloud_sql_query_insights_state")
    CLOUD_SQL_DELETION_PROTECTION_STATE = OptionalStringMetadataField("cloud_sql_deletion_protection_state")
    FIRESTORE_DATABASE_TYPE = OptionalStringMetadataField("firestore_database_type")
    FIRESTORE_DATABASE_NAME = OptionalStringMetadataField("firestore_database_name")
    FIRESTORE_LOCATION = OptionalStringMetadataField("firestore_location")
    FIRESTORE_CMEK_KEY_NAME = OptionalStringMetadataField("firestore_cmek_key_name")
    FIRESTORE_CMEK_STATE = OptionalStringMetadataField("firestore_cmek_state")
    FIRESTORE_PITR_ENABLEMENT = OptionalStringMetadataField("firestore_pitr_enablement")
    FIRESTORE_PITR_STATE = OptionalStringMetadataField("firestore_pitr_state")
    FIRESTORE_DELETE_PROTECTION_STATE = OptionalStringMetadataField("firestore_delete_protection_state")
    FIRESTORE_DELETE_PROTECTION_ENABLEMENT = OptionalStringMetadataField("firestore_delete_protection_enablement")
    FIRESTORE_TERRAFORM_DELETION_POLICY = OptionalStringMetadataField("firestore_terraform_deletion_policy")
    FIRESTORE_TERRAFORM_DELETION_POLICY_STATE = OptionalStringMetadataField("firestore_terraform_deletion_policy_state")
    IAM_ROLE = OptionalStringMetadataField("iam_role")
    IAM_MEMBER = OptionalStringMetadataField("iam_member")
    IAM_CONDITION = DictMetadataField("iam_condition")
    POLICY_DOCUMENT = DictMetadataField("policy_document")
    IAM_POLICY_DATA_STATE = OptionalStringMetadataField("iam_policy_data_state")
    IAM_SCOPE_REFERENCE_STATE = OptionalStringMetadataField("iam_scope_reference_state")
    IAM_DENY_POLICY_PARENT = OptionalStringMetadataField("iam_deny_policy_parent")
    IAM_DENY_POLICY_PARENT_STATE = OptionalStringMetadataField("iam_deny_policy_parent_state")
    IAM_DENY_POLICY_RULES = DictListMetadataField("iam_deny_policy_rules")
    IAM_DENY_POLICY_COMPLETENESS_STATE = OptionalStringMetadataField("iam_deny_policy_completeness_state")
    IAM_DENY_POLICY_UNCERTAINTIES = StringListMetadataField("iam_deny_policy_uncertainties")
    CUSTOM_ROLE_ID = OptionalStringMetadataField("custom_role_id")
    CUSTOM_ROLE_STAGE = OptionalStringMetadataField("custom_role_stage")
    CUSTOM_ROLE_PERMISSIONS_STATE = OptionalStringMetadataField("custom_role_permissions_state")
    CUSTOM_ROLE_DELETED = BoolMetadataField("custom_role_deleted")
    ORGANIZATION_ID = OptionalStringMetadataField("organization_id")
    FOLDER_ID = OptionalStringMetadataField("folder_id")
    HIERARCHY_PARENT = OptionalStringMetadataField("hierarchy_parent")
    HIERARCHY_UNKNOWN_FIELDS = StringListMetadataField("hierarchy_unknown_fields")
    ORG_POLICY_CONSTRAINT = OptionalStringMetadataField("org_policy_constraint")
    ORG_POLICY_SCOPE = OptionalStringMetadataField("org_policy_scope")
    ORG_POLICY_SCOPE_TYPE = OptionalStringMetadataField("org_policy_scope_type")
    BUCKET_NAME = OptionalStringMetadataField("bucket")
    SERVICE_ACCOUNT_ACCOUNT_ID = OptionalStringMetadataField("service_account_account_id")
    SERVICE_ACCOUNT_EMAIL = OptionalStringMetadataField("service_account_email")
    SERVICE_ACCOUNT_MEMBER = OptionalStringMetadataField("service_account_member")
    SERVICE_ACCOUNT_ID = OptionalStringMetadataField("service_account_id")
    SERVICE_ACCOUNT_REFERENCE = OptionalStringMetadataField("service_account_reference")
    CLOUD_RUN_SERVICE_REFERENCE = OptionalStringMetadataField("cloud_run_service_reference")
    CLOUD_RUN_SECRET_POSTURE_UNCERTAINTIES = StringListMetadataField("cloud_run_secret_posture_uncertainties")
    CLOUD_RUN_SECRET_ACCESS_PATH_UNCERTAINTIES = StringListMetadataField("cloud_run_secret_access_path_uncertainties")
    CLOUD_RUN_SECRET_MANAGEMENT_PATH_UNCERTAINTIES = StringListMetadataField(
        "cloud_run_secret_management_path_uncertainties"
    )
    CLOUD_RUN_GCS_ACCESS_PATH_UNCERTAINTIES = StringListMetadataField("cloud_run_gcs_access_path_uncertainties")
    CLOUD_RUN_GCS_OBJECT_DELETION_PATH_UNCERTAINTIES = StringListMetadataField(
        "cloud_run_gcs_object_deletion_path_uncertainties"
    )
    CLOUD_RUN_GCS_BUCKET_TOPOLOGY_DESTRUCTION_PATH_UNCERTAINTIES = StringListMetadataField(
        "cloud_run_gcs_bucket_topology_destruction_path_uncertainties"
    )
    CLOUD_RUN_GCS_PROTECTED_DATA_CONVERGENCE_UNCERTAINTIES = StringListMetadataField(
        "cloud_run_gcs_protected_data_convergence_uncertainties"
    )
    CLOUD_RUN_PUBSUB_ACCESS_PATH_UNCERTAINTIES = StringListMetadataField("cloud_run_pubsub_access_path_uncertainties")
    CLOUD_RUN_PUBSUB_MESSAGE_REMOVAL_PATH_UNCERTAINTIES = StringListMetadataField(
        "cloud_run_pubsub_message_removal_path_uncertainties"
    )
    CLOUD_RUN_PUBSUB_TOPOLOGY_DESTRUCTION_PATH_UNCERTAINTIES = StringListMetadataField(
        "cloud_run_pubsub_topology_destruction_path_uncertainties"
    )
    CLOUD_RUN_FIRESTORE_ACCESS_PATH_UNCERTAINTIES = StringListMetadataField(
        "cloud_run_firestore_access_path_uncertainties"
    )
    CLOUD_RUN_FIRESTORE_ENTITY_DELETION_PATH_UNCERTAINTIES = StringListMetadataField(
        "cloud_run_firestore_entity_deletion_path_uncertainties"
    )
    CLOUD_RUN_FIRESTORE_DATABASE_TOPOLOGY_DESTRUCTION_PATH_UNCERTAINTIES = StringListMetadataField(
        "cloud_run_firestore_database_topology_destruction_path_uncertainties"
    )
    CLOUD_RUN_LOGGING_SINK_AUDIT_TELEMETRY_DISRUPTION_PATH_UNCERTAINTIES = StringListMetadataField(
        "cloud_run_logging_sink_audit_telemetry_disruption_path_uncertainties"
    )
    CLOUD_RUN_KMS_OPERATION_PATH_UNCERTAINTIES = StringListMetadataField("cloud_run_kms_operation_path_uncertainties")
    CLOUD_RUN_KMS_MANAGEMENT_PATH_UNCERTAINTIES = StringListMetadataField("cloud_run_kms_management_path_uncertainties")
    ARTIFACT_REGISTRY_REPOSITORY_PATH = OptionalStringMetadataField("artifact_registry_repository_path")
    ARTIFACT_REGISTRY_WRITE_PATHS = DictListMetadataField("artifact_registry_write_paths")
    CLOUD_FUNCTION_REFERENCE = OptionalStringMetadataField("cloud_function_reference")
    SERVERLESS_INGRESS = OptionalStringMetadataField("serverless_ingress")
    CLOUD_RUN_INVOKER_IAM_DISABLED = BoolMetadataField("cloud_run_invoker_iam_disabled")
    SERVICE_ACCOUNT_UNIQUE_ID = OptionalStringMetadataField("service_account_unique_id")
    SERVICE_ACCOUNT_KEY_ALGORITHM = OptionalStringMetadataField("service_account_key_algorithm")
    SERVICE_ACCOUNT_PUBLIC_KEY_TYPE = OptionalStringMetadataField("service_account_public_key_type")
    SERVICE_ACCOUNT_KEY_VALID_AFTER = OptionalStringMetadataField("valid_after")
    SERVICE_ACCOUNT_KEY_VALID_BEFORE = OptionalStringMetadataField("valid_before")
    SECRET_ID = OptionalStringMetadataField("secret_id")
    SECRET_REFERENCE = OptionalStringMetadataField("secret_reference")
    SECRET_MANAGER_REPLICATION_MODE = OptionalStringMetadataField("secret_manager_replication_mode")
    SECRET_MANAGER_TTL = OptionalStringMetadataField("secret_manager_ttl")
    SECRET_MANAGER_EXPIRE_TIME = OptionalStringMetadataField("secret_manager_expire_time")
    SECRET_MANAGER_VERSION_DESTROY_TTL = OptionalStringMetadataField("secret_manager_version_destroy_ttl")
    SECRET_MANAGER_VERSION_REFERENCE = OptionalStringMetadataField("secret_manager_version_reference")
    SECRET_MANAGER_VERSION_NUMBER = OptionalStringMetadataField("secret_manager_version_number")
    SECRET_MANAGER_VERSION_SECRET_REFERENCE = OptionalStringMetadataField("secret_manager_version_secret_reference")
    SECRET_MANAGER_VERSION_RESOLVED_SECRET_ADDRESS = OptionalStringMetadataField(
        "secret_manager_version_resolved_secret_address"
    )
    SECRET_MANAGER_VERSION_LIFECYCLE_STATE = OptionalStringMetadataField("secret_manager_version_lifecycle_state")
    SECRET_MANAGER_VERSION_DELETION_POLICY = OptionalStringMetadataField("secret_manager_version_deletion_policy")
    SECRET_MANAGER_VERSION_POSTURE_UNCERTAINTIES = StringListMetadataField(
        "secret_manager_version_posture_uncertainties"
    )
    SECRET_MANAGER_IAM_POSTURE_UNCERTAINTIES = StringListMetadataField("secret_manager_iam_posture_uncertainties")
    PUBSUB_TOPIC_REFERENCE = OptionalStringMetadataField("pubsub_topic_reference")
    PUBSUB_SUBSCRIPTION_REFERENCE = OptionalStringMetadataField("pubsub_subscription_reference")
    PUBSUB_TOPIC_KMS_KEY_NAME = OptionalStringMetadataField("pubsub_topic_kms_key_name")
    PUBSUB_TOPIC_CMEK_STATE = OptionalStringMetadataField("pubsub_topic_cmek_state")
    PUBSUB_TOPIC_MESSAGE_RETENTION_DURATION = OptionalStringMetadataField("pubsub_topic_message_retention_duration")
    PUBSUB_TOPIC_MESSAGE_RETENTION_STATE = OptionalStringMetadataField("pubsub_topic_message_retention_state")
    PUBSUB_SUBSCRIPTION_DEAD_LETTER_POLICY_STATE = OptionalStringMetadataField(
        "pubsub_subscription_dead_letter_policy_state"
    )
    PUBSUB_SUBSCRIPTION_DEAD_LETTER_TOPIC = OptionalStringMetadataField("pubsub_subscription_dead_letter_topic")
    PUBSUB_SUBSCRIPTION_FILTER = OptionalStringMetadataField("pubsub_subscription_filter")
    PUBSUB_SUBSCRIPTION_MESSAGE_RETENTION_DURATION = OptionalStringMetadataField(
        "pubsub_subscription_message_retention_duration"
    )
    PUBSUB_SUBSCRIPTION_MESSAGE_RETENTION_STATE = OptionalStringMetadataField(
        "pubsub_subscription_message_retention_state"
    )
    BIGQUERY_DATASET_ID = OptionalStringMetadataField("bigquery_dataset_id")
    BIGQUERY_DATASET_REFERENCE = OptionalStringMetadataField("bigquery_dataset_reference")
    BIGQUERY_TABLE_ID = OptionalStringMetadataField("bigquery_table_id")
    BIGQUERY_TABLE_REFERENCE = OptionalStringMetadataField("bigquery_table_reference")
    BIGQUERY_DEFAULT_KMS_KEY_NAME = OptionalStringMetadataField("bigquery_default_kms_key_name")
    KMS_CRYPTO_KEY_REFERENCE = OptionalStringMetadataField("kms_crypto_key_reference")
    KMS_KEY_RING = OptionalStringMetadataField("kms_key_ring")
    KMS_PURPOSE = OptionalStringMetadataField("kms_purpose")
    KMS_ROTATION_PERIOD = OptionalStringMetadataField("kms_rotation_period")
    KMS_DESTROY_SCHEDULED_DURATION = OptionalStringMetadataField("kms_destroy_scheduled_duration")
    KMS_CRYPTO_KEY_VERSION_REFERENCE = OptionalStringMetadataField("kms_crypto_key_version_reference")
    KMS_CRYPTO_KEY_VERSION_NAME = OptionalStringMetadataField("kms_crypto_key_version_name")
    KMS_CRYPTO_KEY_VERSION_NUMBER = OptionalStringMetadataField("kms_crypto_key_version_number")
    KMS_CRYPTO_KEY_VERSION_CRYPTO_KEY_REFERENCE = OptionalStringMetadataField(
        "kms_crypto_key_version_crypto_key_reference"
    )
    KMS_CRYPTO_KEY_VERSION_CRYPTO_KEY_PATH = OptionalStringMetadataField("kms_crypto_key_version_crypto_key_path")
    KMS_CRYPTO_KEY_VERSION_KEY_RING = OptionalStringMetadataField("kms_crypto_key_version_key_ring")
    KMS_CRYPTO_KEY_VERSION_RESOLVED_KEY_ADDRESS = OptionalStringMetadataField(
        "kms_crypto_key_version_resolved_key_address"
    )
    KMS_CRYPTO_KEY_VERSION_PURPOSE = OptionalStringMetadataField("kms_crypto_key_version_purpose")
    KMS_CRYPTO_KEY_VERSION_ALGORITHM = OptionalStringMetadataField("kms_crypto_key_version_algorithm")
    KMS_CRYPTO_KEY_VERSION_PROTECTION_LEVEL = OptionalStringMetadataField("kms_crypto_key_version_protection_level")
    KMS_CRYPTO_KEY_VERSION_STATE = OptionalStringMetadataField("kms_crypto_key_version_state")
    KMS_CRYPTO_KEY_VERSION_IMPORT_POSTURE = OptionalStringMetadataField("kms_crypto_key_version_import_posture")
    KMS_CRYPTO_KEY_VERSION_GENERATE_TIME = OptionalStringMetadataField("kms_crypto_key_version_generate_time")
    KMS_CRYPTO_KEY_VERSION_EXTERNAL_KEY_URI = OptionalStringMetadataField("kms_crypto_key_version_external_key_uri")
    KMS_CRYPTO_KEY_VERSION_EKM_CONNECTION_KEY_PATH = OptionalStringMetadataField(
        "kms_crypto_key_version_ekm_connection_key_path"
    )
    KMS_CRYPTO_KEY_VERSION_ROTATION_PERIOD = OptionalStringMetadataField("kms_crypto_key_version_rotation_period")
    KMS_CRYPTO_KEY_VERSION_DESTROY_SCHEDULED_DURATION = OptionalStringMetadataField(
        "kms_crypto_key_version_destroy_scheduled_duration"
    )
    KMS_CRYPTO_KEY_VERSION_DELETION_POLICY = OptionalStringMetadataField("kms_crypto_key_version_deletion_policy")
    KMS_CRYPTO_KEY_VERSION_DELETION_POLICY_STATE = OptionalStringMetadataField(
        "kms_crypto_key_version_deletion_policy_state"
    )
    KMS_CRYPTO_KEY_VERSION_EXTERNAL_PROTECTION_LEVEL_OPTIONS = DictMetadataField(
        "kms_crypto_key_version_external_protection_level_options"
    )
    PUBLIC_ACCESS_PREVENTION = OptionalStringMetadataField("public_access_prevention")
    GCS_DEFAULT_KMS_KEY_NAME = OptionalStringMetadataField("gcs_default_kms_key_name")
    ARTIFACT_REGISTRY_REPOSITORY_ID = OptionalStringMetadataField("artifact_registry_repository_id")
    ARTIFACT_REGISTRY_REPOSITORY_REFERENCE = OptionalStringMetadataField("artifact_registry_repository_reference")
    ARTIFACT_REGISTRY_FORMAT = OptionalStringMetadataField("artifact_registry_format")
    ARTIFACT_REGISTRY_MODE = OptionalStringMetadataField("artifact_registry_mode")
    ARTIFACT_REGISTRY_KMS_KEY_NAME = OptionalStringMetadataField("artifact_registry_kms_key_name")
    ARTIFACT_REGISTRY_ENCRYPTION_STATE = OptionalStringMetadataField("artifact_registry_encryption_state")
    ARTIFACT_REGISTRY_DOCKER_IMMUTABLE_TAGS_STATE = OptionalStringMetadataField(
        "artifact_registry_docker_immutable_tags_state"
    )
    ARTIFACT_REGISTRY_VULNERABILITY_SCANNING_ENABLEMENT_CONFIG = OptionalStringMetadataField(
        "artifact_registry_vulnerability_scanning_enablement_config"
    )
    ARTIFACT_REGISTRY_VULNERABILITY_SCANNING_ENABLEMENT_STATE = OptionalStringMetadataField(
        "artifact_registry_vulnerability_scanning_enablement_state"
    )
    ARTIFACT_REGISTRY_VULNERABILITY_SCANNING_STATE = OptionalStringMetadataField(
        "artifact_registry_vulnerability_scanning_state"
    )
    ARTIFACT_REGISTRY_VULNERABILITY_SCANNING_STATE_REASON = OptionalStringMetadataField(
        "artifact_registry_vulnerability_scanning_state_reason"
    )
    ARTIFACT_REGISTRY_CLEANUP_POLICY_STATE = OptionalStringMetadataField("artifact_registry_cleanup_policy_state")
    ARTIFACT_REGISTRY_CLEANUP_POLICY_DRY_RUN_STATE = OptionalStringMetadataField(
        "artifact_registry_cleanup_policy_dry_run_state"
    )
    ARTIFACT_REGISTRY_DELETION_POLICY = OptionalStringMetadataField("artifact_registry_deletion_policy")
    ARTIFACT_REGISTRY_DELETION_POLICY_STATE = OptionalStringMetadataField("artifact_registry_deletion_policy_state")
    GCS_RETENTION_PERIOD_SECONDS = OptionalIntMetadataField("gcs_retention_period_seconds")
    GCS_SOFT_DELETE_RETENTION_DURATION_SECONDS = OptionalIntMetadataField("gcs_soft_delete_retention_duration_seconds")
    GCS_SOFT_DELETE_STATE = OptionalStringMetadataField("gcs_soft_delete_state")
    PUBSUB_TOPIC_MESSAGE_RETENTION_SECONDS = OptionalIntMetadataField("pubsub_topic_message_retention_seconds")
    PUBSUB_SUBSCRIPTION_ACK_DEADLINE_SECONDS = OptionalIntMetadataField("pubsub_subscription_ack_deadline_seconds")
    PUBSUB_SUBSCRIPTION_DEAD_LETTER_MAX_DELIVERY_ATTEMPTS = OptionalIntMetadataField(
        "pubsub_subscription_dead_letter_max_delivery_attempts"
    )
    PUBSUB_SUBSCRIPTION_MESSAGE_RETENTION_SECONDS = OptionalIntMetadataField(
        "pubsub_subscription_message_retention_seconds"
    )
    PRIVATE_CONNECTIVITY_PREFIX_LENGTH = OptionalIntMetadataField("private_connectivity_prefix_length")
    ROUTE_DEST_RANGE = OptionalStringMetadataField("route_dest_range")
    ROUTE_NEXT_HOP_GATEWAY = OptionalStringMetadataField("route_next_hop_gateway")
    ROUTE_NEXT_HOP_INSTANCE = OptionalStringMetadataField("route_next_hop_instance")
    ROUTE_NEXT_HOP_IP = OptionalStringMetadataField("route_next_hop_ip")
    ROUTE_NEXT_HOP_ILB = OptionalStringMetadataField("route_next_hop_ilb")
    ROUTE_NEXT_HOP_VPN_TUNNEL = OptionalStringMetadataField("route_next_hop_vpn_tunnel")
    ROUTER_REFERENCE = OptionalStringMetadataField("router_reference")
    NAT_SOURCE_SUBNETWORK_IP_RANGES_TO_NAT = OptionalStringMetadataField("source_subnetwork_ip_ranges_to_nat")
    FIREWALL_POLICY_REFERENCE = OptionalStringMetadataField("firewall_policy_reference")
    FIREWALL_POLICY_PARENT = OptionalStringMetadataField("firewall_policy_parent")
    FIREWALL_POLICY_UNKNOWN_FIELDS = StringListMetadataField("firewall_policy_unknown_fields")
    FIREWALL_POLICY_ATTACHMENT_TARGET = OptionalStringMetadataField("firewall_policy_attachment_target")
    FIREWALL_POLICY_ACTION = OptionalStringMetadataField("firewall_policy_action")
    FIREWALL_POLICY_DIRECTION = OptionalStringMetadataField("firewall_policy_direction")
    FIREWALL_DIRECTION = OptionalStringMetadataField("firewall_direction")
    FORWARDING_RULE_IP_ADDRESS = OptionalStringMetadataField("forwarding_rule_ip_address")
    FORWARDING_RULE_LOAD_BALANCING_SCHEME = OptionalStringMetadataField("forwarding_rule_load_balancing_scheme")
    FORWARDING_RULE_TARGET = OptionalStringMetadataField("forwarding_rule_target")
    FORWARDING_RULE_BACKEND_SERVICE = OptionalStringMetadataField("forwarding_rule_backend_service")
    LOAD_BALANCER_URL_MAP = OptionalStringMetadataField("load_balancer_url_map")
    LOAD_BALANCER_SSL_POLICY = OptionalStringMetadataField("load_balancer_ssl_policy")
    LOAD_BALANCER_CERTIFICATE_MAP = OptionalStringMetadataField("load_balancer_certificate_map")
    LOAD_BALANCER_DEFAULT_SERVICE = OptionalStringMetadataField("load_balancer_default_service")
    LOAD_BALANCER_BACKEND_BUCKET_NAME = OptionalStringMetadataField("load_balancer_backend_bucket_name")
    LOAD_BALANCER_BACKEND_SERVICE_PROTOCOL = OptionalStringMetadataField("load_balancer_backend_service_protocol")
    LOAD_BALANCER_BACKEND_SERVICE_LOAD_BALANCING_SCHEME = OptionalStringMetadataField(
        "load_balancer_backend_service_load_balancing_scheme"
    )
    LOAD_BALANCER_BACKEND_SERVICE_SECURITY_POLICY = OptionalStringMetadataField(
        "load_balancer_backend_service_security_policy"
    )
    LOAD_BALANCER_BACKEND_SERVICE_EDGE_SECURITY_POLICY = OptionalStringMetadataField(
        "load_balancer_backend_service_edge_security_policy"
    )
    LOAD_BALANCER_NETWORK_ENDPOINT_TYPE = OptionalStringMetadataField("load_balancer_network_endpoint_type")
    SSL_POLICY_NAME = OptionalStringMetadataField("ssl_policy_name")
    SSL_POLICY_MIN_TLS_VERSION = OptionalStringMetadataField("ssl_policy_min_tls_version")
    SSL_POLICY_PROFILE = OptionalStringMetadataField("ssl_policy_profile")
    SECURITY_POLICY_NAME = OptionalStringMetadataField("security_policy_name")
    SECURITY_POLICY_TYPE = OptionalStringMetadataField("security_policy_type")
    SECURITY_POLICY_DEFAULT_ACTION = OptionalStringMetadataField("security_policy_default_action")
    MANAGED_SSL_CERTIFICATE_NAME = OptionalStringMetadataField("managed_ssl_certificate_name")
    MANAGED_SSL_CERTIFICATE_STATUS = OptionalStringMetadataField("managed_ssl_certificate_status")
    GKE_ENDPOINT = OptionalStringMetadataField("gke_endpoint")
    GKE_WORKLOAD_IDENTITY_POOL = OptionalStringMetadataField("gke_workload_identity_pool")
    WORKLOAD_IDENTITY_POOL_ID = OptionalStringMetadataField("workload_identity_pool_id")
    WORKLOAD_IDENTITY_POOL_MODE = OptionalStringMetadataField("workload_identity_pool_mode")
    WORKLOAD_IDENTITY_POOL_STATE = OptionalStringMetadataField("workload_identity_pool_state")
    WORKLOAD_IDENTITY_POOL_PROVIDER_ID = OptionalStringMetadataField("workload_identity_pool_provider_id")
    WORKLOAD_IDENTITY_POOL_PROVIDER_TYPE = OptionalStringMetadataField("workload_identity_pool_provider_type")
    WORKLOAD_IDENTITY_POOL_PROVIDER_STATE = OptionalStringMetadataField("workload_identity_pool_provider_state")
    WORKLOAD_IDENTITY_POOL_PROVIDER_ISSUER_URI = OptionalStringMetadataField(
        "workload_identity_pool_provider_issuer_uri"
    )
    WORKLOAD_IDENTITY_POOL_PROVIDER_ATTRIBUTE_CONDITION = OptionalStringMetadataField(
        "workload_identity_pool_provider_attribute_condition"
    )
    WORKLOAD_IDENTITY_POOL_PROVIDER_AWS_ACCOUNT_ID = OptionalStringMetadataField(
        "workload_identity_pool_provider_aws_account_id"
    )
    GKE_NODE_SERVICE_ACCOUNT = OptionalStringMetadataField("gke_node_service_account")
    GKE_NODE_METADATA_MODE = OptionalStringMetadataField("gke_node_metadata_mode")
    GKE_LOGGING_SERVICE = OptionalStringMetadataField("gke_logging_service")
    GKE_CONTROL_PLANE_LOGGING_STATE = OptionalStringMetadataField("gke_control_plane_logging_state")
    GKE_NETWORK_POLICY_STATE = OptionalStringMetadataField("gke_network_policy_state")
    GKE_NETWORK_POLICY_PROVIDER = OptionalStringMetadataField("gke_network_policy_provider")
    GKE_DATABASE_ENCRYPTION_STATE = OptionalStringMetadataField("gke_database_encryption_state")
    GKE_DATABASE_ENCRYPTION_KEY_NAME = OptionalStringMetadataField("gke_database_encryption_key_name")
    GKE_SECRETS_ENCRYPTION_STATE = OptionalStringMetadataField("gke_secrets_encryption_state")
    GKE_LEGACY_ABAC_STATE = OptionalStringMetadataField("gke_legacy_abac_state")
    GKE_CLIENT_CERTIFICATE_AUTH_STATE = OptionalStringMetadataField("gke_client_certificate_auth_state")
    GKE_BASIC_AUTH_STATE = OptionalStringMetadataField("gke_basic_auth_state")
    GKE_BASIC_AUTH_USERNAME = OptionalStringMetadataField("gke_basic_auth_username")
    GKE_RELEASE_CHANNEL = OptionalStringMetadataField("gke_release_channel")
    GKE_SHIELDED_NODES_STATE = OptionalStringMetadataField("gke_shielded_nodes_state")
    GKE_BINARY_AUTHORIZATION_EVALUATION_MODE = OptionalStringMetadataField("gke_binary_authorization_evaluation_mode")
    GKE_BINARY_AUTHORIZATION_STATE = OptionalStringMetadataField("gke_binary_authorization_state")
    LOGGING_SINK_NAME = OptionalStringMetadataField("logging_sink_name")
    LOGGING_SINK_DESTINATION = OptionalStringMetadataField("logging_sink_destination")
    LOGGING_SINK_FILTER = OptionalStringMetadataField("logging_sink_filter")
    LOGGING_SINK_WRITER_IDENTITY = OptionalStringMetadataField("logging_sink_writer_identity")
    LOGGING_SINK_SCOPE_TYPE = OptionalStringMetadataField("logging_sink_scope_type")
    LOGGING_SINK_SCOPE = OptionalStringMetadataField("logging_sink_scope")
    LOGGING_EXCLUSION_NAME = OptionalStringMetadataField("logging_exclusion_name")
    LOGGING_EXCLUSION_DESCRIPTION = OptionalStringMetadataField("logging_exclusion_description")
    LOGGING_EXCLUSION_FILTER = OptionalStringMetadataField("logging_exclusion_filter")
    LOGGING_EXCLUSION_SCOPE_TYPE = OptionalStringMetadataField("logging_exclusion_scope_type")
    LOGGING_EXCLUSION_SCOPE = OptionalStringMetadataField("logging_exclusion_scope")
    SCC_ORGANIZATION = OptionalStringMetadataField("scc_organization")
    SCC_ASSET_DISCOVERY_STATE = OptionalStringMetadataField("scc_asset_discovery_state")
    SCC_ASSET_DISCOVERY_INCLUSION_MODE = OptionalStringMetadataField("scc_asset_discovery_inclusion_mode")
    SUBNETWORK_FLOW_LOG_STATE = OptionalStringMetadataField("subnetwork_flow_log_state")
    SUBNETWORK_FLOW_LOG_AGGREGATION_INTERVAL = OptionalStringMetadataField("subnetwork_flow_log_aggregation_interval")
    SUBNETWORK_FLOW_LOG_SAMPLING = OptionalStringMetadataField("subnetwork_flow_log_sampling")
    SUBNETWORK_FLOW_LOG_METADATA = OptionalStringMetadataField("subnetwork_flow_log_metadata")
    SUBNETWORK_FLOW_LOG_FILTER_EXPR = OptionalStringMetadataField("subnetwork_flow_log_filter_expr")

    ROUTE_PRIORITY = OptionalIntMetadataField("route_priority")
    FIREWALL_PRIORITY = OptionalIntMetadataField("firewall_priority")
    FIREWALL_POLICY_PRIORITY = OptionalIntMetadataField("firewall_policy_priority")

    AUTO_CREATE_SUBNETWORKS = BoolMetadataField("auto_create_subnetworks")
    PRIVATE_IP_GOOGLE_ACCESS = BoolMetadataField("private_ip_google_access")
    UNIFORM_BUCKET_LEVEL_ACCESS = BoolMetadataField("uniform_bucket_level_access")
    GCS_VERSIONING_ENABLED = BoolMetadataField("gcs_versioning_enabled")
    PUBSUB_SUBSCRIPTION_RETAIN_ACKED_MESSAGES = BoolMetadataField("pubsub_subscription_retain_acked_messages")
    GCS_RETENTION_POLICY_LOCKED = BoolMetadataField("gcs_retention_policy_locked")
    SERVICE_ACCOUNT_DISABLED = BoolMetadataField("service_account_disabled")
    OS_LOGIN_ENABLED = BoolMetadataField("os_login_enabled")
    CLOUD_SQL_IPV4_ENABLED = BoolMetadataField("cloud_sql_ipv4_enabled")
    CLOUD_SQL_BACKUP_ENABLED = BoolMetadataField("cloud_sql_backup_enabled")
    CLOUD_SQL_POINT_IN_TIME_RECOVERY_ENABLED = BoolMetadataField("cloud_sql_point_in_time_recovery_enabled")
    CLOUD_SQL_REQUIRE_SSL = BoolMetadataField("cloud_sql_require_ssl")
    CLOUD_SQL_QUERY_INSIGHTS_ENABLED = BoolMetadataField("cloud_sql_query_insights_enabled")
    CLOUD_SQL_DELETION_PROTECTION_ENABLED = BoolMetadataField("cloud_sql_deletion_protection_enabled")
    DELETION_PROTECTION = BoolMetadataField("deletion_protection")
    GKE_PRIVATE_ENDPOINT_ENABLED = BoolMetadataField("gke_private_endpoint_enabled")
    GKE_PRIVATE_NODES_ENABLED = BoolMetadataField("gke_private_nodes_enabled")
    GKE_WORKLOAD_IDENTITY_ENABLED = BoolMetadataField("gke_workload_identity_enabled")
    GKE_LEGACY_METADATA_ENDPOINTS_ENABLED = BoolMetadataField("gke_legacy_metadata_endpoints_enabled")
    GKE_LEGACY_ABAC_ENABLED = BoolMetadataField("gke_legacy_abac_enabled")
    GKE_CLIENT_CERTIFICATE_AUTH_ENABLED = BoolMetadataField("gke_client_certificate_auth_enabled")
    GKE_BASIC_AUTH_PASSWORD_CONFIGURED = BoolMetadataField("gke_basic_auth_password_configured")
    GKE_SHIELDED_NODES_ENABLED = BoolMetadataField("gke_shielded_nodes_enabled")
    LOGGING_SINK_DISABLED = BoolMetadataField("logging_sink_disabled")
    LOGGING_SINK_INCLUDE_CHILDREN = BoolMetadataField("logging_sink_include_children")
    LOGGING_SINK_UNIQUE_WRITER_IDENTITY = BoolMetadataField("logging_sink_unique_writer_identity")
    LOGGING_EXCLUSION_DISABLED = BoolMetadataField("logging_exclusion_disabled")
    SCC_ENABLE_ASSET_DISCOVERY = BoolMetadataField("scc_enable_asset_discovery")
    CUSTOMER_MANAGED_ENCRYPTION = BoolMetadataField("customer_managed_encryption")
    FIREWALL_DISABLED = BoolMetadataField("firewall_disabled")
    FIREWALL_POLICY_DISABLED = BoolMetadataField("firewall_policy_disabled")
    FIREWALL_POLICY_ENABLE_LOGGING = BoolMetadataField("firewall_policy_enable_logging")
    FRONTED_BY_INTERNET_FACING_LOAD_BALANCER = BoolMetadataField("fronted_by_internet_facing_load_balancer")
    ORG_POLICY_ENFORCED = BoolMetadataField("org_policy_enforced")
    ORG_POLICY_INHERIT_FROM_PARENT = BoolMetadataField("org_policy_inherit_from_parent")
    ORG_POLICY_RESTORE_DEFAULT = BoolMetadataField("org_policy_restore_default")

    NETWORK_TAGS = StringListMetadataField("network_tags")
    IAM_MEMBERS = StringListMetadataField("iam_members")
    IAM_ASSIGNMENT_POSTURE_UNCERTAINTIES = StringListMetadataField("iam_assignment_posture_uncertainties")
    CUSTOM_ROLE_PERMISSIONS = StringListMetadataField("custom_role_permissions")
    CUSTOM_ROLE_DELETED_UNCERTAINTIES = StringListMetadataField("custom_role_deleted_uncertainties")
    RESOURCE_POLICY_SOURCE_ADDRESSES = StringListMetadataField("gcp_resource_policy_source_addresses")
    GCS_RETENTION_POLICY_UNCERTAINTIES = StringListMetadataField("gcs_retention_policy_uncertainties")
    GCS_SOFT_DELETE_POLICY_UNCERTAINTIES = StringListMetadataField("gcs_soft_delete_policy_uncertainties")
    GCS_VERSIONING_UNCERTAINTIES = StringListMetadataField("gcs_versioning_uncertainties")
    ARTIFACT_REGISTRY_POSTURE_UNCERTAINTIES = StringListMetadataField("artifact_registry_posture_uncertainties")
    ARTIFACT_REGISTRY_IAM_POSTURE_UNCERTAINTIES = StringListMetadataField("artifact_registry_iam_posture_uncertainties")
    ARTIFACT_REGISTRY_WRITE_PATH_UNCERTAINTIES = StringListMetadataField("artifact_registry_write_path_uncertainties")
    CONTAINER_IMAGE_POSTURE_UNCERTAINTIES = StringListMetadataField("container_image_posture_uncertainties")
    PUBSUB_POSTURE_UNCERTAINTIES = StringListMetadataField("pubsub_posture_uncertainties")
    SECRET_MANAGER_KMS_KEY_NAMES = StringListMetadataField("secret_manager_kms_key_names")
    SECRET_MANAGER_POSTURE_UNCERTAINTIES = StringListMetadataField("secret_manager_posture_uncertainties")
    KMS_POSTURE_UNCERTAINTIES = StringListMetadataField("kms_posture_uncertainties")
    KMS_ENCRYPTION_DEPENDENCY_UNCERTAINTIES = StringListMetadataField("kms_encryption_dependency_uncertainties")
    KMS_IAM_POSTURE_UNCERTAINTIES = StringListMetadataField("kms_iam_posture_uncertainties")
    KMS_KEY_RING_IAM_POSTURE_UNCERTAINTIES = StringListMetadataField("kms_key_ring_iam_posture_uncertainties")
    KMS_CRYPTO_KEY_VERSION_POSTURE_UNCERTAINTIES = StringListMetadataField(
        "kms_crypto_key_version_posture_uncertainties"
    )
    CLOUD_SQL_POSTURE_UNCERTAINTIES = StringListMetadataField("cloud_sql_posture_uncertainties")
    FIRESTORE_POSTURE_UNCERTAINTIES = StringListMetadataField("firestore_posture_uncertainties")
    FIRESTORE_IAM_POSTURE_UNCERTAINTIES = StringListMetadataField("firestore_iam_posture_uncertainties")
    PRIVATE_CONNECTIVITY_RESERVED_RANGES = StringListMetadataField("private_connectivity_reserved_ranges")
    PRIVATE_CONNECTIVITY_NAT_SUBNETS = StringListMetadataField("private_connectivity_nat_subnets")
    PRIVATE_CONNECTIVITY_SUBNETWORKS = StringListMetadataField("private_connectivity_subnetworks")
    PRIVATE_CONNECTIVITY_DOMAIN_NAMES = StringListMetadataField("private_connectivity_domain_names")
    PRIVATE_CONNECTIVITY_UNCERTAINTIES = StringListMetadataField("private_connectivity_uncertainties")
    INTERNET_INGRESS_FIREWALLS = StringListMetadataField("internet_ingress_firewalls")
    INTERNET_INGRESS_UNCERTAINTIES = StringListMetadataField("internet_ingress_uncertainties")
    INTERNET_INGRESS_STATE = OptionalStringMetadataField("internet_ingress_state")
    FIREWALL_MATCHES = RecordListMetadataField[GcpFirewallMatch]("firewall_matches")
    EFFECTIVE_FIREWALL_INGRESS = RecordListMetadataField[GcpEffectiveFirewallIngress]("effective_firewall_ingress")
    FIREWALL_SOURCE_RANGES = StringListMetadataField("source_ranges")
    FIREWALL_DESTINATION_RANGES = StringListMetadataField("destination_ranges")
    FIREWALL_TARGET_TAGS = StringListMetadataField("target_tags")
    FIREWALL_SOURCE_TAGS = StringListMetadataField("source_tags")
    FIREWALL_TARGET_SERVICE_ACCOUNTS = StringListMetadataField("target_service_accounts")
    FIREWALL_POLICY_TARGET_RESOURCES = StringListMetadataField("firewall_policy_target_resources")
    FIREWALL_POLICY_TARGET_SERVICE_ACCOUNTS = StringListMetadataField("firewall_policy_target_service_accounts")
    FIREWALL_SOURCE_SERVICE_ACCOUNTS = StringListMetadataField("source_service_accounts")
    ROUTE_TAGS = StringListMetadataField("route_tags")
    FORWARDING_RULE_PORTS = StringListMetadataField("forwarding_rule_ports")
    FORWARDING_RULE_SOURCE_IP_RANGES = StringListMetadataField("forwarding_rule_source_ip_ranges")
    LOAD_BALANCER_SSL_CERTIFICATES = StringListMetadataField("load_balancer_ssl_certificates")
    SSL_POLICY_CUSTOM_FEATURES = StringListMetadataField("ssl_policy_custom_features")
    SSL_POLICY_ENABLED_FEATURES = StringListMetadataField("ssl_policy_enabled_features")
    SECURITY_POLICY_RULE_ACTIONS = StringListMetadataField("security_policy_rule_actions")
    MANAGED_SSL_CERTIFICATE_DOMAINS = StringListMetadataField("managed_ssl_certificate_domains")
    INTERNET_FACING_LOAD_BALANCER_ADDRESSES = StringListMetadataField("internet_facing_load_balancer_addresses")
    GKE_NODE_OAUTH_SCOPES = StringListMetadataField("gke_node_oauth_scopes")
    GKE_LOGGING_COMPONENTS = StringListMetadataField("gke_logging_components")
    WORKLOAD_IDENTITY_POOL_PROVIDER_ALLOWED_AUDIENCES = StringListMetadataField(
        "workload_identity_pool_provider_allowed_audiences"
    )
    WORKLOAD_IDENTITY_POOL_POSTURE_UNCERTAINTIES = StringListMetadataField(
        "workload_identity_pool_posture_uncertainties"
    )
    WORKLOAD_IDENTITY_FEDERATION_TRUST_PATH_UNCERTAINTIES = StringListMetadataField(
        "workload_identity_federation_trust_path_uncertainties"
    )
    GKE_POSTURE_UNCERTAINTIES = StringListMetadataField("gke_posture_uncertainties")
    AUDIT_SECURITY_POSTURE_UNCERTAINTIES = StringListMetadataField("audit_security_posture_uncertainties")
    SUBNETWORK_FLOW_LOG_METADATA_FIELDS = StringListMetadataField("subnetwork_flow_log_metadata_fields")
    NETWORK_TELEMETRY_POSTURE_UNCERTAINTIES = StringListMetadataField("network_telemetry_posture_uncertainties")
    EDGE_PROTECTION_POSTURE_UNCERTAINTIES = StringListMetadataField("edge_protection_posture_uncertainties")
    SCC_ASSET_DISCOVERY_PROJECT_IDS = StringListMetadataField("scc_asset_discovery_project_ids")
    SCC_ASSET_DISCOVERY_FOLDER_IDS = StringListMetadataField("scc_asset_discovery_folder_ids")
    ORG_POLICY_ALLOWED_VALUES = StringListMetadataField("org_policy_allowed_values")
    ORG_POLICY_DENIED_VALUES = StringListMetadataField("org_policy_denied_values")

    FIREWALL_ALLOW = DictListMetadataField("allow")
    FIREWALL_DENY = DictListMetadataField("deny")
    FIREWALL_POLICY_MATCH = DictMetadataField("firewall_policy_match")
    IAM_BINDINGS = DictListMetadataField("iam_bindings")
    # Bindings on a target whose role or members are only known after apply. Kept apart
    # from IAM_BINDINGS so existing consumers only ever see decided bindings; rules use
    # them to report that they could not decide. Entries: source, role, members, and
    # unknown_inputs (`<source address>.<attribute>`).
    UNKNOWN_IAM_BINDINGS = DictListMetadataField("unknown_iam_bindings")
    LOGGING_SINK_EXCLUSIONS = DictListMetadataField("logging_sink_exclusions")
    KMS_ENCRYPTION_DEPENDENCIES = RecordListMetadataField[GcpKmsEncryptionDependency]("kms_encryption_dependencies")
    KMS_IAM_GRANTS = RecordListMetadataField[GcpKmsIamGrant]("kms_iam_grants")
    KMS_KEY_RING_IAM_GRANTS = RecordListMetadataField[GcpKmsKeyRingIamGrant]("kms_key_ring_iam_grants")
    FIRESTORE_IAM_GRANTS = DictListMetadataField("firestore_iam_grants")
    PRIVILEGED_ACCESS_GRANTS = DictListMetadataField("privileged_access_grants")
    WORKLOAD_IDENTITY_FEDERATION_TRUST_PATHS = DictListMetadataField("workload_identity_federation_trust_paths")
    LOAD_BALANCER_BACKENDS = DictListMetadataField("load_balancer_backends")
    LOAD_BALANCER_HOST_RULES = DictListMetadataField("load_balancer_host_rules")
    LOAD_BALANCER_PATH_MATCHERS = DictListMetadataField("load_balancer_path_matchers")
    LOAD_BALANCER_SERVERLESS_ENDPOINTS = DictListMetadataField("load_balancer_serverless_endpoints")
    LOAD_BALANCER_NETWORK_ENDPOINTS = DictListMetadataField("load_balancer_network_endpoints")
    LOAD_BALANCER_FRONTENDS = DictListMetadataField("load_balancer_frontends")
    LOAD_BALANCER_REACHABLE_BACKENDS = DictListMetadataField("load_balancer_reachable_backends")
    SECURITY_POLICY_RULES = DictListMetadataField("security_policy_rules")
    ORG_POLICY_RULES = DictListMetadataField("org_policy_rules")
    GKE_MASTER_AUTHORIZED_NETWORKS = DictListMetadataField("gke_master_authorized_networks")
    GKE_LOGGING_CONFIG = DictMetadataField("gke_logging_config")
    GKE_NETWORK_POLICY = DictMetadataField("gke_network_policy")
    GKE_DATABASE_ENCRYPTION = DictMetadataField("gke_database_encryption")
    GKE_MASTER_AUTH = DictMetadataField("gke_master_auth")
    GKE_CLIENT_CERTIFICATE_CONFIG = DictMetadataField("gke_client_certificate_config")
    GKE_RELEASE_CHANNEL_CONFIG = DictMetadataField("gke_release_channel_config")
    GKE_SHIELDED_NODES_CONFIG = DictMetadataField("gke_shielded_nodes_config")
    GKE_BINARY_AUTHORIZATION = DictMetadataField("gke_binary_authorization")
    WORKLOAD_IDENTITY_POOL_PROVIDER_ATTRIBUTE_MAPPINGS = DictMetadataField(
        "workload_identity_pool_provider_attribute_mappings"
    )
    SCC_ASSET_DISCOVERY_CONFIG = DictMetadataField("scc_asset_discovery_config")
    SUBNETWORK_FLOW_LOG_CONFIG = DictMetadataField("subnetwork_flow_log_config")
    PUBSUB_TOPIC_MESSAGE_STORAGE_POLICY = DictListMetadataField("pubsub_topic_message_storage_policy")
    PUBSUB_TOPIC_SCHEMA_SETTINGS = DictListMetadataField("pubsub_topic_schema_settings")
    PUBSUB_SUBSCRIPTION_DEAD_LETTER_POLICY = DictListMetadataField("pubsub_subscription_dead_letter_policy")
    PUBSUB_SUBSCRIPTION_EXPIRATION_POLICY = DictListMetadataField("pubsub_subscription_expiration_policy")
    PUBSUB_SUBSCRIPTION_PUSH_CONFIG = DictListMetadataField("pubsub_subscription_push_config")
    PUBSUB_SUBSCRIPTION_BIGQUERY_CONFIG = DictListMetadataField("pubsub_subscription_bigquery_config")
    PUBSUB_SUBSCRIPTION_CLOUD_STORAGE_CONFIG = DictListMetadataField("pubsub_subscription_cloud_storage_config")
    PUBSUB_SUBSCRIPTION_DELIVERY_MODE = OptionalStringMetadataField("pubsub_subscription_delivery_mode")
    PUBSUB_SUBSCRIPTION_RETRY_POLICY = DictListMetadataField("pubsub_subscription_retry_policy")
    ARTIFACT_REGISTRY_CLEANUP_POLICIES = DictListMetadataField("artifact_registry_cleanup_policies")
    CLOUD_SQL_AUTHORIZED_NETWORKS = DictListMetadataField("cloud_sql_authorized_networks")
    CLOUD_SQL_BACKUP_CONFIGURATION = DictMetadataField("cloud_sql_backup_configuration")
    CLOUD_SQL_IP_CONFIGURATION = DictMetadataField("cloud_sql_ip_configuration")
    CLOUD_SQL_INSIGHTS_CONFIG = DictMetadataField("cloud_sql_insights_config")
    FIRESTORE_CMEK_CONFIG = DictMetadataField("firestore_cmek_config")
    GCS_VERSIONING_CONFIGURATION = DictMetadataField("gcs_versioning_configuration")
    GCS_ENCRYPTION_CONFIGURATION = DictMetadataField("gcs_encryption_configuration")
    GCS_RETENTION_POLICY_CONFIGURATION = DictMetadataField("gcs_retention_policy_configuration")
    ARTIFACT_REGISTRY_DOCKER_CONFIG = DictMetadataField("artifact_registry_docker_config")
    ARTIFACT_REGISTRY_VULNERABILITY_SCANNING_CONFIG = DictMetadataField(
        "artifact_registry_vulnerability_scanning_config"
    )
    SECRET_MANAGER_REPLICATION = DictMetadataField("secret_manager_replication")
    PSC_CONFIG = DictMetadataField("psc_config")
    PSC_CONSUMER_ACCEPT_LIST = DictListMetadataField("psc_consumer_accept_list")
    PSC_CONSUMER_REJECT_LIST = DictListMetadataField("psc_consumer_reject_list")
    SERVICE_ACCOUNT_KEY_KEEPERS = DictMetadataField("keepers")
    NETWORK_INTERFACES = DictListMetadataField("network_interfaces")
    SERVICE_ACCOUNTS = DictListMetadataField("service_accounts")
    CONTAINER_IMAGE_REFERENCES = DictListMetadataField("container_image_references")
    CLOUD_RUN_SECRET_REFERENCES = DictListMetadataField("cloud_run_secret_references")
    CLOUD_RUN_SECRET_ACCESS_PATHS = DictListMetadataField("cloud_run_secret_access_paths")
    CLOUD_RUN_SECRET_MANAGEMENT_PATHS = RecordListMetadataField[GcpCloudRunSecretManagementPath](
        "cloud_run_secret_management_paths"
    )
    CLOUD_RUN_GCS_ACCESS_PATHS = RecordListMetadataField[GcpCloudRunGcsAccessPath]("cloud_run_gcs_access_paths")
    CLOUD_RUN_GCS_OBJECT_DELETION_PATHS = RecordListMetadataField[GcpCloudRunGcsObjectDeletionPath](
        "cloud_run_gcs_object_deletion_paths"
    )
    CLOUD_RUN_GCS_BUCKET_TOPOLOGY_DESTRUCTION_PATHS = RecordListMetadataField[
        GcpCloudRunGcsBucketTopologyDestructionPath
    ]("cloud_run_gcs_bucket_topology_destruction_paths")
    CLOUD_RUN_GCS_PROTECTED_DATA_CONVERGENCES = RecordListMetadataField[GcpCloudRunGcsProtectedDataConvergence](
        "cloud_run_gcs_protected_data_convergences"
    )
    CLOUD_RUN_PUBSUB_ACCESS_PATHS = DictListMetadataField("cloud_run_pubsub_access_paths")
    CLOUD_RUN_PUBSUB_MESSAGE_REMOVAL_PATHS = RecordListMetadataField[GcpCloudRunPubsubMessageRemovalPath](
        "cloud_run_pubsub_message_removal_paths"
    )
    CLOUD_RUN_PUBSUB_TOPOLOGY_DESTRUCTION_PATHS = RecordListMetadataField[GcpCloudRunPubsubTopologyDestructionPath](
        "cloud_run_pubsub_topology_destruction_paths"
    )
    CLOUD_RUN_FIRESTORE_ACCESS_PATHS = DictListMetadataField("cloud_run_firestore_access_paths")
    CLOUD_RUN_FIRESTORE_ENTITY_DELETION_PATHS = RecordListMetadataField[GcpCloudRunFirestoreDeletionPath](
        "cloud_run_firestore_entity_deletion_paths"
    )
    CLOUD_RUN_FIRESTORE_DATABASE_TOPOLOGY_DESTRUCTION_PATHS = RecordListMetadataField[
        GcpCloudRunFirestoreDatabaseTopologyDestructionPath
    ]("cloud_run_firestore_database_topology_destruction_paths")
    CLOUD_RUN_LOGGING_SINK_AUDIT_TELEMETRY_DISRUPTION_PATHS = RecordListMetadataField[
        GcpCloudRunLoggingSinkAuditTelemetryDisruptionPath
    ]("cloud_run_logging_sink_audit_telemetry_disruption_paths")
    CLOUD_RUN_KMS_OPERATION_PATHS = RecordListMetadataField[GcpCloudRunKmsOperationPath](
        "cloud_run_kms_operation_paths"
    )
    CLOUD_RUN_KMS_MANAGEMENT_PATHS = RecordListMetadataField[GcpCloudRunKmsManagementPath](
        "cloud_run_kms_management_paths"
    )
    SECRET_MANAGER_IAM_GRANTS = RecordListMetadataField[GcpSecretManagerIamGrant]("secret_manager_iam_grants")
    NAT_SUBNETWORKS = DictListMetadataField("nat_subnetworks")
    LABELS = DictMetadataField("labels")
