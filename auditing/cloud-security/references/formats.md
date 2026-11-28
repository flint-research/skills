# Cloud configuration adapters

Supply a JSON export and retain the account, stack or cluster scope, the artifact version and the intended policy baseline alongside it. Values in an export describe the input. The report's severity ranks follow-up work.

| Format | Accepted artifact |
|---|---|
| `terraform` | Terraform JSON format 1.x from an owner-supplied plan or state export. Review uses planned after values, known state values, and unknown and sensitive masks. It walks exported child modules and skips data sources, deleted and deposed entries. |
| `cloudformation` | CloudFormation JSON with a `Resources` object. Intrinsics remain unresolved. A resource with a top-level `Condition` or a template `Transform` receives conditional inventory coverage. |
| `kubernetes` | A named JSON object, an array of named objects, or a Kubernetes `List`. The projection checks specific API versions and kinds. |
| `aws-policy` | A single sanitized AWS policy JSON document with a `Statement` array or object. |

Convert YAML to JSON in a trusted workflow. HCL, YAML, remote state pointers, CloudFormation transforms and kubeconfigs are outside the CLI input contract. For cross-snapshot comparisons, pass artifacts from the same environment, provider versions and scope.

## Configuration fields

| Adapter | Declared controls |
|---|---|
| AWS S3 | Canned ACL, all four Block Public Access flags, recognized explicit SSE declarations. Missing encryption fields stay unknown. Bucket, account and policy resources are reviewed independently. |
| AWS security groups | Inline or standalone ingress rules with IPv4 or IPv6 default routes. TCP ranges that include SSH (22) or RDP (3389), or all IP protocols, receive management-ingress priority. |
| AWS CloudTrail | Explicit trail logging flag. Event selectors, log delivery, and coverage across regions require separate evidence. |
| Azure Storage | Account flags for a public network endpoint and whether nested containers can allow anonymous access. Container ACLs, route reachability and firewall defaults require separate review. |
| Azure network security groups | Inline or standalone inbound allow rules for wildcard, Internet or default-route sources. Priority, effective attachment and other rules require separate review. |
| Google Cloud Storage | Public access prevention and uniform bucket access flags. IAM member and binding declarations identify public and all-authenticated audiences separately. Inherited prevention depends on organization policy. |
| Google Cloud firewall | Explicit enabled ingress allows with an all-address source. Rules without an explicit source or direction remain unresolved. Target applicability and effective priorities require separate review. |
| Kubernetes | `v1` Namespace Pod Security admission enforcement label. `networking.k8s.io/v1` NetworkPolicy direction declarations. Selectors, CNI enforcement, other policies and cluster admission defaults require separate review. |

For Terraform the supported policy and resource type list is in the [fixed adapter](../scripts/flint_cloud/controls.py). CloudFormation checks S3 buckets, EC2 security groups and standalone ingress, CloudTrail trails, and IAM policies and roles. Resource types without a control adapter still appear in inventory.

## IAM declarations

AWS IAM policy documents may come from AWS policy JSON, supported Terraform policy resources, or CloudFormation IAM resources. AWS actions compare case-insensitively. The reviewer identifies a covered allow only when a deny in the **same document** is unconditional, both statements use comparable principal selectors, both action and resource selectors match by exact token containment or global `*`, and both statements have no exclusion operators. Pattern containment, variable expansion, trust bindings, separate policies and live access remain unresolved. The package treats missing action or resource selectors as unknown. This includes trust documents that omit a resource.

Kubernetes `rbac.authorization.k8s.io/v1` Role and ClusterRole declarations describe verb and resource scopes. RoleBinding and ClusterRoleBinding records describe subjects and referenced roles. Their rules and bindings remain separate and role aggregation is outside the projection. Google Cloud bucket IAM records describe member and role declarations. Role expansion, binding applicability and policy layers require separate evidence.

Each AWS policy document is capped at 160 statements. The CLI marks larger documents unread and records a gap. A review rejects input beyond 12,000 IAM records per snapshot or 12,000 evidence records per run. Select a smaller scope or split the review at natural policy boundaries.

## Provider references

- [Terraform JSON format 1.x](https://developer.hashicorp.com/terraform/internals/json-format) and [Terraform sensitive values](https://developer.hashicorp.com/terraform/language/manage-sensitive-data).
- [CloudFormation template resource syntax](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/resources-section-structure.html), [AWS IAM evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html), and [S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html).
- [Azure Storage security recommendations](https://learn.microsoft.com/en-us/azure/storage/common/security-recommendations) and [Azure network security groups](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview).
- [Google Cloud Storage public access prevention](https://cloud.google.com/storage/docs/public-access-prevention), [Google Cloud IAM principals](https://cloud.google.com/iam/docs/principal-identifiers), and [Google Cloud firewall rules](https://cloud.google.com/firewall/docs/firewalls).
- [Kubernetes Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/) (stable since v1.25), [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/), and [RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).
