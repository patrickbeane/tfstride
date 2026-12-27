# Cross-Provider Threat-Path Semantics

`tfstride` runs the same analysis *shape* across AWS, GCP, and AzureRM - shared evidence vocabulary, shared parity tests - while keeping every finding provider-owned, because AWS IAM, GCP IAM, and Azure RBAC are not interchangeable systems. This doc explains that shared shape; see the provider docs ([AWS](../providers/aws.md), [GCP](../providers/gcp.md), [Azure](../providers/azure.md)) for what's actually modeled per cloud.

## The "quiet vs. promoted" rule

A relationship only becomes a finding when it is backed by deterministic modeled evidence. Exact symbolic first-apply references may qualify when resolution is unambiguous. Denied or incompatible evidence stays **quiet**; condition-dependent, ambiguous, unresolved, unsupported, or incomplete expected relationships are retained as uncertainty where the provider model can identify them. Out-of-plan relationships are not inferred. This applies consistently to:

* Workload-to-data mutation and read paths (e.g., an ECS task role, Cloud Run service account, or App Service managed identity reaching a data store)
* Cryptographic-operation paths (decrypt, unwrap, sign, MAC-generate), which additionally require compatible key capabilities and effective operation authorization
* Managed-key administration paths (disruption, authorization delegation), which additionally require exact modeled key or management-target resolution
* Object-storage paths, which distinguish object writes and metadata mutation, object-level deletion, and bucket or container topology deletion while retaining provider-native recovery and prerequisite uncertainty
* Structured-data paths, which separate record mutation, item/entity deletion, and table/database/account/container topology deletion while retaining provider-native protection and recovery evidence
* Messaging paths, which separate send/publish mutation, receive/pull disclosure, message removal, and modeled topology deletion while retaining provider-native delivery and replay evidence
* Audit-telemetry disruption paths, which connect currently public workloads to exact current audit/security telemetry targets through provider-native runtime identity and authorization evidence
* Secret values themselves, which are never retained in evidence or reports

For object-storage paths, recovery uncertainty affects impact evidence, not deterministic deletion authority. Explicitly denied or incompatible deletion paths stay quiet; conditional, incomplete, ambiguous, or unresolved paths remain uncertainty where modeled. See [Object-Storage Paths](object-storage-paths.md) for the provider-native target and recovery boundaries.

For structured-data paths, protection controls can make topology deletion incompatible, while recovery evidence qualifies deterministic item/entity or topology deletion authority. It does not prove successful deletion, restoration, immediate item-level undo, or out-of-plan descendants. See [Structured-Data Paths](structured-data-paths.md) for provider-native target and recovery boundaries.

For messaging paths, delivery and replay posture qualifies impact without proving payload retrieval, successful removal, topology deletion, replay, or recovery. Only modeled queue, topic, subscription, and namespace deletion belongs to this path family; broader service or account destruction remains outside it. See [Messaging Paths](messaging-paths.md) for provider-native boundaries.

## Unknown security inputs

A value Terraform only knows after apply (a policy built with `jsonencode()` over a new ARN, a reference to a resource created in the same plan) must not make a rule go quiet, because a quiet rule lets the policy gate pass with no explanation. When a rule cannot decide because a security input is unknown, it does one of two things:

* **Fail closed:** for high-severity path findings. When every other link of the path is established and only the unknown input is open, the rule scores the path as if the unknown input took its most permissive value. If that worst case is high, the finding is reported at that severity with `unknown_inputs` evidence, and `--fail-on high` fails until the value is known.
* **Observe:** for everything else. The rule reports an `analysis-uncertainty` observation titled ``Rule `<rule-id>` was not evaluated: security input unknown at plan time``, with `rule_id`, `rule_title`, and `unknown_inputs` evidence, and no finding. Single-edge rules (where the unknown input is the whole finding, such as a role's trust policy) and path findings whose worst case is below high take this route.

Known evidence still decides first. A wildcard or privileged grant in a known policy is reported as usual even when another policy on the same role is unknown. Disabled rules never run, so they never produce these observations. Values that are present but unrepresentable (unsupported conditions, malformed JSON) are a different kind of uncertainty and are not treated as unknown inputs.

Coverage so far:

| Rule | Unknown input | Handling |
| --- | --- | --- |
| `aws-role-trust-expansion`, `aws-role-trust-missing-narrowing` | `assume_role_policy` | Observe |
| `aws-iam-wildcard-permissions`, `aws-iam-privileged-role-assignment` | role inline policies, `aws_iam_policy` / `aws_iam_role_policy` documents | Observe |
| `aws-workload-role-sensitive-permissions` | the workload role's permission policies | Fail closed (worst case is always high) |
| `aws-workload-{kms,s3,secretsmanager}-vpc-endpoint-missing` | the workload role's permission policies | Fail closed when the workload is public, otherwise observe |
| `gcp-{pubsub,bigquery,gcs}-public-access`, `gcp-sensitive-resource-iam-external-access` | binding `member` / `members` / `role` on the resource | Observe |
| `gcp-cloud-run-public-invoker`, `gcp-cloud-functions-public-invoker` | invoker binding `member` / `role`, when ingress is already public | Observe |
| `gcp-gcs-public-access-prevention-not-enforced` | bucket binding members | Decided; exposure scored at worst case |
| `gcp-project-iam-privileged-role`, `gcp-org-folder-iam-privileged-role` | `role`, custom-role `permissions` | Observe (an unknown member with a known privileged role is still reported) |
| `gcp-project-iam-broad-principal`, `gcp-org-folder-iam-broad-principal` | `member` / `members` | Observe |
| `gcp-inherited-iam-blast-radius`, `gcp-inherited-iam-sensitive-resource-access` | ancestor grant `role` / `member`, custom-role `permissions` | Decided at worst case when known parts decide it; otherwise fail closed when high, else observe |
| `gcp-public-workload-sensitive-data-access` | invoker binding of a workload with public ingress | Fail closed |
| `aws-private-data-transitive-exposure` | the terminal workload's role policy (via an unknown-authorization boundary) | Observe (the path is at most medium) |
| `gcp-public-workload-sensitive-data-access` | data-store or project IAM bindings (via an unknown-authorization boundary) | Fail closed |
| `gcp-service-account-key-effective-access` | bindings that grant the keyed service account access | Fail closed when high, otherwise observe |
| `azure-managed-identity-broad-rbac`, `azure-public-workload-sensitive-resource-access` | role assignment `role_definition_name` / `role_definition_id` / `scope` | Fail closed (worst case is always high) |
| `azure-managed-identity-broad-rbac`, `azure-public-workload-sensitive-resource-access` | role assignment `principal_id` that names no identity in the plan | Observe |
| `azure-key-vault-privileged-access` | vault-scoped assignment role | Fail closed |
| `azure-key-vault-privileged-access` | assignment `scope` | Observe |
| All 19 `aws-public-ecs-*` path rules | the task role's identity policies | Fail closed (worst case is always high) |
| `azure-public-app-service-diagnostic-setting-disruption` | role assignment `scope` / role | Fail closed |
| `gcp-public-cloud-run-logging-sink-disruption` | project IAM binding `member` / `role`, invoker binding when ingress is public | Fail closed |

An Azure role or scope counts as unknown only when neither the name nor the id (or an in-plan custom role definition) is known after symbolic resolution. An unknown role is evaluated as a broad built-in role, and an unknown scope as the subscription or a sensitive resource. When the unknown value decides *which* resource a finding is about, there is nothing to report against, so the rule observes instead: an unresolved principal for the per-identity rules, or an unknown scope for the per-vault rule. A `principal_id` that references an identity in the plan (`azurerm_user_assigned_identity.x.principal_id`, or a workload's `identity[0].principal_id`) resolves symbolically and is evaluated normally, even though both principal ids are only known after apply.

### Unknown-authorization boundaries

A workload-to-data trust boundary is built even when the authorization that allows the crossing (an AWS role policy, a GCP IAM binding or custom-role permission set) is only known after apply. Such a boundary has `authorization: unknown` and lists its `unknown_inputs`; it appears in the JSON and Markdown reports like any other boundary. An unknown AWS role policy is assumed to reach every bucket and secret in the plan; an unknown GCP grant counts when its role could allow access and its members could include the workload.

Rules see these boundaries only through `RuleEvaluationContext.unknown_authorization_boundaries`, so a rule that has not opted in can never treat an unknown crossing as proven. Path rules that opt in apply the policy above: known paths decide first, and a path whose only open link is an unknown-authorization boundary fails closed when its worst case is high and is observed otherwise.

An unknown GCP member whose configuration expression resolves symbolically to in-plan `google_service_account` resources (`serviceAccount:${google_service_account.x.email}`) is treated as that service account, not as an arbitrary principal: it can never be public, domain-wide, or in a foreign project.

### How worst-case findings are reported

JSON and SARIF keep one finding per rule, so `--fail-on`, suppressions, and baselines stay keyed by rule ID. The Markdown report groups fail-closed findings that wait on the same unknown inputs and enter through the same trust boundary: the group names the inputs, explains once why they are reported, and lists the shared resources and evidence once, followed by a short entry per rule with its own targets, operations, and mitigation. A single fail-closed finding keeps its full entry. The summary counts findings reported at their worst case, and when the policy gate fails the CLI names the inputs to make known.

## Audit-telemetry disruption

Introduced in 0.4.40, this Repudiation path family models how compromise of a currently public workload could disrupt future audit/security telemetry recording or export for an exact plan-local target:

| Provider | Public workload and runtime identity | Exact target and operation | Current proof constraints |
| --- | --- | --- | --- |
| AWS | ECS service and task role | CloudTrail trail via `cloudtrail:StopLogging` or `cloudtrail:DeleteTrail` | Effective IAM (exact trail resources or covering wildcard resources), permissions-boundary compatibility, and current trail/logging state |
| GCP | Cloud Run service and service account | Active user-managed project logging sink via `logging.sinks.delete` | Effective project IAM, IAM deny policies, destination, filter structure (including narrowed audit filters)/exclusions, and sink state |
| Azure | App Service and attached managed identity | Diagnostic-setting ARM extension resource via `Microsoft.Insights/DiagnosticSettings/Delete` | AzureRM state-ID/ARM-target correlation, Actions/NotActions RBAC, destination, documented per-resource-type audit categories, and applicable management locks |

Decorated paths are candidate relationships only. Each public-workload rule revalidates current exposure, runtime identity, authorization, exact target, lifecycle/configuration, and provider-native audit relevance before emission. Findings describe prospective weakening of auditability/accountability; they do not establish a successful destructive call, historical or already-delivered telemetry deletion, destination deletion, broad or out-of-plan disruption, or recovery/restoration.

## Identity and workload data-plane paths are provider-local

Privileged identity assignment posture is normalized into a shared provider-neutral vocabulary for evidence and parity tests, but findings stay provider-owned:

* **AWS** distinguishes ECS execution-role secret delivery from task-role permissions, and connects public ECS services to exact Secrets Manager, S3, SNS/SQS, DynamoDB, and KMS grants.
* **GCP** connects public Cloud Run service accounts to exact Secret Manager, GCS, Pub/Sub, Firestore, and Cloud KMS grants.
* **Azure** connects public App Service or Function App managed identities to exact Key Vault, Storage Account/container, Service Bus, or Cosmos DB for NoSQL authorization.

## Managed-key dependencies

Managed-key dependency analysis preserves provider-native key, alias, version, and vault identity, then enriches disruption findings only with exact modeled encrypted dependents. Ambiguous, unresolved, or unsupported expected dependencies remain uncertainty; incompatible consumers stay quiet, and out-of-plan consumers are not inferred. Full detail: [Managed-Key Paths](managed-key-paths.md).

## Network telemetry and public edge protection are provider-local checks

Both are conceptually the same check, implemented against each provider's native primitive:

| Concept | AWS | GCP | Azure |
| --- | --- | --- | --- |
| Network telemetry | Modeled VPC Flow Logs | Subnet Flow Logs | Modeled Network Watcher flow logs for NSGs |
| Public edge protection | Modeled WAFv2 Web ACL associations for public ALBs | Cloud Armor policy references on public load-balancer backends | Firewall policy or enabled WAF configuration for public Application Gateway listeners |

## Condition narrowing

Condition narrowing focuses on high-signal, provider-specific authorization keys (for example AWS's `SourceArn`, `SourceAccount`, and `ExternalId`) rather than exhaustive coverage of every service-specific authorization condition.

## Boundary support and presentation

Each logical boundary retains its distinct supporting contributions internally, including separate assessments with their original scopes and conditions. An ECS ingress assessment can support the `internet → ALB` crossing within its full `internet → ECS service` path; its target remains the ECS service. The standalone public ALB boundary remains even when no ECS ingress path is established. These support records are not part of `TrustBoundary` serialization.

Boundary presentation selects one complete contribution in canonical order, sorting description and rationale lexically. This intentionally replaces first-writer presentation for duplicate edges with differing prose: contributor order cannot choose the wording, and descriptions and rationales from different contributions are never combined. The choice provides stable presentation, not a ranking of evidence strength. Boundary IDs, edge ordering, and serialized fields retain their existing behavior. Representative AWS/GCP/Azure fixture tests preserve identical boundaries, findings, evidence, and fingerprints; this parity does not promise unchanged prose for custom or other duplicate contributions that previously depended on arrival order.

## Subnet classification

Subnet classification prefers explicit route table associations when available, but does not model main-route-table inheritance or every routing edge case.

Subnet posture in finding evidence resolves references through the provider's typed subnet index using the workload as the source. A uniquely resolved subnet supplies its name and routing posture; ambiguous or unresolved references remain explicit uncertainty, even when an aggregate workload flag says it is in a public subnet. AWS weak subnet IDs require known provider-configuration scope; exact Terraform addresses and subnet ARNs can resolve across configurations. Multiple aliases for one subnet do not duplicate its posture evidence.

Public-to-private subnet boundaries describe separate trust zones within one provider-resolved network. Common network membership does **not** prove packet reachability; routes, security groups, firewall rules, and other traffic controls require separate evaluation.

Network membership uses AWS VPC relationship keys, GCP project-scoped network resolution, or Azure subscription/resource-group-scoped VNet resolution. Exact Terraform addresses and strong native identities can resolve across provider configurations. Exact symbolic identity references from plan ingestion also qualify on first apply. Weak aliases need known provider scope (AWS), project scope (GCP), or subscription and resource-group scope (Azure); equal raw strings alone are insufficient. Unresolved or ambiguous references have no grouping key, and the resolution result retains the reason and modeled candidates. Plans without scope evidence can therefore have fewer subnet boundaries than otherwise equivalent plans that include configuration. This does not remove independently established workload-to-data findings.

Provider boundary contributors supply these resolutions to the shared subnet boundary builder. Disabling a provider's boundary contributor also disables its subnet boundaries; the shared builder never falls back to raw `vpc_id` equality.
