# Design model

The CLI accepts the [v1 JSON schema](../schemas/design-1.0.json). A model supplies `schema_version: "1.0"`, a stable `system` identifier, and arrays for the seven collections below. Use an empty array when a collection has no supplied entries. IDs are case-sensitive and unique within each collection. References use the corresponding collection's IDs.

| Collection | What it records |
|---|---|
| `zones` | Trust zones with an owner and a failure-domain label, each nullable. |
| `components` | Actors, gateways, services, stores, queues, control planes, or external services. Each has a nullable zone and owner. |
| `identities` | Users, service identities, operators, and external identities. Each has a nullable owner. |
| `assets` | Public, internal, sensitive, restricted, or unknown classification and a nullable owner. |
| `flows` | Directed `from` and `to` component IDs, a nullable identity, asset IDs, and a declared purpose. |
| `controls` | Typed controls scoped to one flow, transition, or requirement. Each has status, owner, and verification fields. |
| `assumptions` | Specific design assumptions to confirm and their descriptions. |

Each record has a `basis`. Use `stated` for a declaration in the supplied materials and `assumed` for an interpretation that needs confirmation. Use `null` for an unknown reference, owner, or criterion where the schema allows it. An empty asset list means no asset was supplied for that flow. Owners are identifiers such as `platform-team`. A declared source mapping has a normalized relative `path` and one-based inclusive `line_start` and `line_end` fields. Source mappings use UTF-8 text. The link establishes which file and line range the model cites.

## Diagram reconciliation

Use a standalone UTF-8 file with a header such as `flowchart TD`, a bare identifier per node or one `source --> destination` edge per line. The parser also accepts `graph` and the standard orientation labels `TB`, `TD`, `BT`, `RL` and `LR`. Blank lines and plain `%%` comments are ignored. A directed edge reconciles when exactly one model flow has those endpoints. Parallel flows, unknown nodes, labels, subgraphs, and undirected lines remain review decisions where they cannot be reconciled. Zones and ownership come from the JSON model.

## Control review

Trust and failure domains are separate. The reviewer compares the endpoints' zones and failure-domain labels. A known crossing with an assumed endpoint or zone has an assumed basis. A crossing with a missing zone has unknown relation. A documented control can satisfy a matching checklist question if its basis is stated and it has a named owner and verification criterion. A planned control uses the `proposed` status.

The fixed questions include authorization, authentication, and integrity at trust crossings. Queue questions check the identity and integrity of messages at the consumer. A documented producer-authenticity control can address the producer identity question. Separate authorization and integrity questions stay visible. Other checks cover sensitive transit and storage, administrative decision records and privilege scope, and dependency or queue failure. High priority denotes an item for design triage.

## Protocol design

An optional `protocol` block has a platform, states, initial state, transitions, requirements, economic assumptions and failure modes. Each transition records starting and ending states, actor, operation, asset IDs and whether it is privileged. Requirements specify `safety` or `liveness` and optionally name an expected transition. A null transition denotes a system-wide requirement. An expected transition that is absent produces a missing decision. Failure mode references are handled the same way.

The traceability export matches a safety requirement to a `state-invariant` control and a liveness requirement to a `progress-condition` control. The requirement description is a candidate intent for Formal Verification. Chain-specific platform values also select an implementation audit owner. Economic assumptions require confirmation.

## References

- [OWASP threat modeling process and STRIDE categories](https://community.owasp.org/Threat_Modeling_Process).
- [NIST SP 800-160 Vol. 1 Rev. 1](https://csrc.nist.gov/pubs/sp/800/160/v1/r1/final), published November 2022.
- [Mermaid flowchart syntax](https://mermaid.js.org/syntax/flowchart.html). This package uses the small subset described above.
