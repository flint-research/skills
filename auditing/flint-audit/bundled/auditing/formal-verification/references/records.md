# Record contract

The [v1 record schema](../schemas/records-1.0.json) defines each artifact. Validate each JSON file or one evidence line against its listed definition.

| File | Schema definition | Contents |
|---|---|---|
| `run.json` | `run` | Run ID, input hashes, UTC timestamps, abstraction, variables, bounds and tool versions. |
| `properties.json` | `properties` | Descriptions, predicates, source mappings, property hashes, evidence IDs. |
| `assumptions.json` | `assumptions` | Supplied assumptions and justifications with evidence. |
| `proof-runs.json` | `proofRuns` | Per-property status, solver version, bound flag, obligation hash and evidence. |
| `counterexamples.json` | `counterexamples` | Exact typed assignments that passed replay in the mathematical model. |
| `solver-log.json` | `solverLog` | Feasibility and negated-property receipts, observation codes, optional assignment digest, and replay result. |
| `claims.json` | `claims` | Claims with the corresponding outcome and supporting evidence. |
| `evidence.jsonl` | `evidence` | One evidence record per line with input or artifact digest, locator, location and limitation. |
| `proof-report.md`, `report.md` | — | The same human-readable result summary. |

The property SHA-256 covers its full canonical declaration. The obligation SHA-256 covers the variables, exact search bounds, stated premise predicates, and property predicate. It is independent of the choice of engine and timeout. Canonical hashes use UTF-8 JSON with ASCII escapes, sorted object keys and compact separators. Input and log evidence hashes address the original artifact bytes. Use the matching `run.json` input locator for relative source paths. A model mapping uses a JSON pointer for declarations or one-based source line ranges for file evidence.

The solver log's query fields have values `sat`, `unsat`, `skipped`, or `unknown`. `skipped` identifies a query the check did not reach. The receipt reason distinguishes a deadline from other unknowns. `engine_version: null` means the run returned no verified version. A `timeout_ms` value is in milliseconds. `assignment_sha256: null` means the worker supplied no assignment. The counterexample file contains only validated assignments. Every rejected claim links to a replay evidence record.

Times are UTC with second precision. Set `SOURCE_DATE_EPOCH` in Unix seconds for deterministic evidence timestamps. Run IDs stay unique. `validate` checks model shape, mappings and model blockers without invoking a solver. Its `finite_assignments: null` means at least one integer variable has no explicit search bound. A null blocker means the declared model fits the selected engine's input scope. Engine availability is checked during `prove`.
