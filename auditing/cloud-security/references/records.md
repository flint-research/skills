# Record contract

Schema version 1.0 uses [JSON Schema Draft 2020-12](../schemas/records-1.0.json). Validate each whole JSON file, or each line for evidence, against the corresponding definition.

| File | Schema definition |
|---|---|
| `run.json` | `run` |
| `resources.json` | `inventory` |
| `iam-edges.json` | `iam` |
| `posture-findings.json` | `posture` |
| `config-diff.json` | `diff` |
| `claims.json` | `claims` |
| `evidence.jsonl` | `evidence` |

A resource ID is a hash of the format and local resource identity. Diff equality compares the allowlisted control values, IAM statement projections as a multiset, and finding rules. Renaming or re-addressing a resource appears as a removal and addition. IAM edge ordinals start at zero within each resource and are local to a snapshot. Scope fingerprints distinguish selected values without embedding policy text. Reordering AWS action and resource lists preserves their fingerprints. Unsupported fields, effective policy and rule-specific selectors outside the projection can change independently.

Each `null` control means the supported adapter could not establish a value in the input. `false` records an explicit false or a negative result for the narrowly defined control. An IAM edge with `shadowed_by_explicit_deny: true` met the documented same-document criteria. `null` leaves that assessment open. The `effect` value `binding` represents a Kubernetes or Google Cloud assignment without expanded permissions. Finding priorities are `high`, `medium`, or `info` for triage. An `observed` claim describes a supplied declaration. An `unknown` claim marks a missing declaration that needs confirmation.

Evidence locators identify the CLI input slots `input:current`, `input:before`, and `input:after`. Match a slot to the original file by SHA-256. The evidence location is an empty string for the root or a JSON pointer through known keys and indices. CloudFormation uses `/Resources@N` for the zero-based entry in the original `Resources` object order so that logical IDs stay out of exports. For a resource missing on one side of a diff, evidence points to the root of that supplied artifact. That is evidence about this comparison's scope.

Timestamps are UTC ISO 8601 with second precision. Set `SOURCE_DATE_EPOCH` to a Unix timestamp in seconds for repeatable evidence timestamps. Run IDs and output directories are unique. All evidence digests are SHA-256.
