# Record contract

The [v1 record schema](../schemas/records-1.0.json) defines each JSON artifact. For evidence, apply the indicated definition to each line.

| File | Schema definition | Contents |
|---|---|---|
| `run.json` | `run` | Run ID, operation, input digests, coverage and UTC timestamps. |
| `architecture.json` | `architecture` | Normalized entities and protocol declarations with evidence. |
| `trust-boundaries.json` | `boundaries` | Per-flow trust and failure-domain relationships and evidence basis. |
| `threat-register.json` | `threats` | Scoped STRIDE-style questions, priority, control options and status. |
| `decisions.json` | `decisions` | Missing information, assumed design details, and unresolved diagram or protocol decisions. |
| `diagram-reconciliation.json` | `diagram` | Per-line reconciliation with declared components and flows. |
| `protocol-traceability.json` | `traceability` | Transition references, control status and formal or behavioral review handoffs. |
| `architecture-diff.json` | `diff` | Added, removed and changed records with before and after evidence. |
| `claims.json` | `claims` | Recorded design coverage claims with verdict and evidence. |
| `evidence.jsonl` | `evidence` | Input locator, SHA-256, location, observation and scope limit. |

`report.md`, `control-plan.md`, and `adr-drafts.md` are rendered from the validated records. Threat review IDs are stable SHA-256 fingerprints of scope, entity ID and rule. During a diff, the main outputs show the after design. Diff equality covers normalized declarations and derived decisions. Formatting, source text changes outside the projection, and diagram geometry are outside equality. When an entity is absent on one side, its citation points to that side's design document as scope evidence.

`addressed-in-design` means the scoped documented control matches the checklist question. `open` means applicable documented coverage needs a decision. `unresolved` means data or assurance is unknown or assumed. `observed` claims describe supplied model declarations and checklist outcomes. They establish the observed design coverage.

Locations are JSON pointers for design declarations and one-based numbers for source and diagram lines. Match evidence to `run.json` by locator and SHA-256 digest. UTC timestamps have second precision. Set `SOURCE_DATE_EPOCH` in UNIX seconds for repeatable evidence timestamps. Run IDs stay unique.

Input limits include 512 KiB per model, 128 KiB and 600 lines per diagram, and 32 mapped files of up to 2 MiB each per design. The schema caps record counts. The runtime additionally validates reference integrity and source mapping ranges.
