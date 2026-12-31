# Move Audit

Defensive review of authorized Sui and Aptos Move packages.

| Skill | Use |
|---|---|
| `move-review` | Scope and conduct a Move package review. |
| `move-authority` | Review visibility, signers, capability custody, ownership and upgrade rights. |
| `move-resource-model` | Inspect abilities, object and resource lifecycle, state layout and serialization. |
| `move-diff` | Compare two versions for changes to declared functions, layouts, friends and package settings. |
| `move-verify` | Validate evidence links, independent reviewer records and remediation before rendering. |

Add the [Flint Research catalog](https://github.com/flint-research/skills/blob/main/README.md) and select `flint-move-audit`. For a direct Claude Code load, use `claude --plugin-dir /absolute/path/to/move-audit`.

## Local CLI

Requires Python 3.11 or later. Choose one dialect for the entire review or comparison.

```sh
python scripts/move_audit.py review /path/to/project \
  --dialect sui --source sources --manifest Move.toml --output-dir /path/to/runs

python scripts/move_audit.py diff /path/to/before /path/to/after \
  --dialect aptos --old-source sources --new-source sources \
  --old-abi counter.abi.json --new-abi counter.abi.json
```

Use project-relative paths. Source and ABI flags are repeatable. Aptos accepts a bare module ABI or a REST response with an `abi` object. Sui accepts a legacy normalized module, a normalized module map, or the corresponding JSON-RPC result envelope. All inputs are local files. `review` requires source or ABI. `diff` requires comparable declarations on both sides. Exit codes are `0` for a written review or no reported differences, `1` for observed differences, and `2` for invalid input or an operational error.

Try the bundled examples from this package directory:

```sh
python scripts/move_audit.py review examples/sui-counter \
  --dialect sui --source Counter.move --manifest Move.toml

python scripts/move_audit.py review examples/aptos-counter \
  --dialect aptos --source Counter.move --manifest Move.toml --abi counter.abi.json
```

Source observations are lexical. The CLI compares declared interfaces and ordered fields where supported. It reports recognized capability types and operations as hints. It does not resolve imported aliases or installed dependencies, prove compatibility, or determine deployment identity or authorization from a type name. Modern Sui gRPC and GraphQL exports use different formats. The supplied examples are for offline inspection.

## Run artifacts

| File | Contents |
|---|---|
| `run.json` | Scope, input hashes, timing, plugin version and coverage |
| `module-inventory.json` | Module identities, normalized ABI exports and manifest declarations |
| `authority-map.json` | Functions, visibility, entry flags, parameters, friends and lexical markers |
| `layout-model.json` | Structs, enums, ability hints, field order and generic declaration fingerprints |
| `findings.json`, `claims.json` | Checked findings and portable claim records |
| `test-runs.json` | Supplied protective regression outcomes |
| `evidence.jsonl` | Content-derived evidence IDs, source spans or JSON pointers and SHA-256 digests |
| `report.md` | Coverage, reviewed findings, and evidence references |

A review creates a new directory under `--output-dir` or `PROJECT/.flint/runs/`. The [v1 schema](schemas/audit-1.0.json) covers CLI artifacts and diff output. `null` denotes unknown or unavailable facts. Source lines are one-based and inclusive.

Add `--findings path/to/review.json` to render reviewed findings. Supply a v1 object with `schema_version` set to `"1.0"` and a `findings` array:

- Include `claim_id` such as `MOVE-001`, `claim_type`, `title`, `summary`, `severity`, `verdict`, `confidence_rationale`, and `discovered_by`.
- Each optional citation includes `path`, `sha256`, `start_line`, `end_line`, and an exact `quote`. Citations must refer to selected Move source. Existing `evidence_ids` for the same inputs can also be supplied.
- Supported and rejected claims need a `reviewer_record` with `reviewer` and `rationale`. Supported claims also need an independent reviewer, verified citations and `remediation`.

Severity is `critical`, `high`, `medium`, `low`, or `informational`. Verdict is `observed`, `supported`, `rejected`, or `unknown`. The CLI checks source integrity and the submitted records. The reviewer supplies the substantive assessment.

Optionally add `--test-runs` with a v1 object containing a `test_runs` array. Each item records `test_run_id`, `tool`, `tool_version`, `property` and `outcome` (`pass`, `fail` or `inconclusive`). The CLI records these as supplied attestations.

[Flint Research website](https://flintresear.ch/)
