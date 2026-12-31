# API Security

Offline review of authorized API contracts, route declarations and control metadata.

| Skill | Review output |
|---|---|
| `api-inventory` | Routes, root fields, schema summaries, authentication declarations and scope |
| `api-authz-review` | Caller, role, tenant, object and property authorization matrix |
| `api-input-review` | Request validation, response controls, safe errors, resource limits and outbound policy |
| `api-regression` | Proposed defensive checks for local fixtures and mock services |

Add the [Flint Research catalog](https://github.com/flint-research/skills/blob/main/README.md) and select `flint-api-security`. For a direct Claude Code load, use `claude --plugin-dir /absolute/path/to/api-security`.

## Local CLI

Requires Python 3.11 or later. From this package directory, try the included synthetic example:

```sh
python scripts/api_review.py examples --contract openapi.json \
  --policy policy.json --source route_declarations.py --output-dir ./local-review-runs
```

For a supplied GraphQL introspection export, use:

```sh
python scripts/api_review.py /path/to/project --format graphql \
  --contract introspection.json --policy controls.json
```

Use project-relative input paths. `--policy` is optional. Repeat `--source` for explicitly selected Python files. Without `--output-dir`, the CLI writes a fresh run under `PROJECT/.flint/runs/`. Exit `0` means the run was written, including runs with review items. Exit `2` means invalid input or an operational error.

## Input and scope

- OpenAPI accepts UTF-8 JSON for versions 3.0 and 3.1. It inventories root paths and direct schema constraints, honoring operation-level overrides and anonymous alternatives. It handles bounded in-document JSON Pointer references. External references, schema composition, callbacks and webhooks require separate review.
- GraphQL accepts a local introspection JSON export with a direct `__schema` or `data.__schema` envelope. It inventories query, mutation and subscription root fields. Nested resolvers, directives, execution budgets, authentication and authorization require separate evidence.
- The FastAPI adapter parses the AST of selected files to recognize direct literal decorators on locally declared `FastAPI()` instances. Router registration, middleware behavior and effective deployment require separate review. The CLI compares exact method and route spelling.
- The [v1 control metadata schema](schemas/input-1.0.json) identifies the operation and intended access, then records applicable controls as `true`, `false`, or `null` for unknown. GraphQL policy route names take the form `Query.item` with the method `QUERY`. Optional source citations use a project-relative path, SHA-256 and exact one-based inclusive line range. Digest and range verification confirm the cited bytes, while reviewer judgment establishes what the code implements.

The example's controls are synthetic declarations. The route file is for lexical inspection. The helper does not execute it.

## Outputs

| Artifact | Contents |
|---|---|
| `endpoints.json` | Contract operations, schema and security summaries, and lexical source matches |
| `authz-matrix.json` | Supplied policies and control evidence by endpoint |
| `findings.json` and `claims.json` | Evidence-linked observed declarations and unknowns |
| `regression-plan.md` | Proposed expectations for local synthetic fixtures |
| `report.md`, `run.json`, `evidence.jsonl` | Report, run metadata, pointers, line spans and source hashes |

See the [v1 output schema](schemas/output-1.0.json). An `observed` item identifies a discrepancy in supplied inputs. `unknown` identifies a coverage gap. The CLI produces a bounded summary of the contract and never contacts an API. It omits server URLs, example bodies, defaults and source snippets from reports.

[Flint Research website](https://flintresear.ch/)
