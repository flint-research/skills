# Solidity and EVM Audit

An offline review package for authorized Solidity and EVM code. Use `audit` for the full workflow, or choose a narrower skill.

| Skill | Review output |
|---|---|
| `audit` | Scoped findings, controls and coverage |
| `defi-audit` | Accounting, solvency and dependency review |
| `attack-surface` | Entry points, privileges and external trust boundaries |
| `invariants` | Protective properties and regression assertions |
| `verify` | Independent evidence review of one claim |
| `diff-audit` | Change attribution, caller impact and supplied storage layout comparison |
| `report` | Validated findings, evidence and report artifacts |
| `bytecode-review` | Exact comparison of locally supplied deployed runtime bytes |
| `audit-quality-review` | Citation, scope, duplication and publication checks for an existing report |

See the [catalog instructions](https://github.com/flint-research/skills/blob/main/README.md) and [compatibility notes](https://github.com/flint-research/skills/blob/main/docs/compatibility.md). For a direct load in Claude Code, use `claude --plugin-dir /absolute/path/to/evm-audit`.

## Local CLI

Use Python 3.11 or later. Git is needed for revision and diff checks. Run these commands from this package directory with your own authorized input paths.

```sh
python scripts/swarmsec.py inventory /path/to/project/src --json
python scripts/swarmsec.py init /path/to/project --target src --output-dir /path/to/runs
python scripts/swarmsec.py validate /path/to/runs/latest --root /path/to/project
python scripts/swarmsec.py render /path/to/runs/latest --root /path/to/project
python scripts/swarmsec.py audit-quality-review /path/to/report.json --root /path/to/project
python scripts/swarmsec.py diff HEAD~1..HEAD --root /path/to/project --json
python scripts/swarmsec.py bytecode-review artifact.json runtime.hex
python scripts/swarmsec.py storage-layout before.json after.json
```

For Solidity standard JSON output, use `--contract src/Contract.sol:Contract` for bytecode or `--old-contract` and `--new-contract` for the respective storage layouts. Exact runtime comparison includes metadata, linked addresses and immutable values. Its SHA-256 values describe byte content. Identical layout entries do not establish upgrade safety. Inventory and Git diff are lexical approximations and require source confirmation.

`init` defaults to `PROJECT/.swarmsec-audit/runs/`. Findings live in `findings/` using the [v1 finding schema](schemas/finding.schema.json). Generated reports use the [v1 report schema](schemas/report.schema.json). `render` also exports evidence and claims. Evidence IDs are derived from the finding ID and evidence position. The SHA-256, when present, identifies the local source file as read during rendering. A null hash means no file bytes were associated with that item. Claim verdicts map legacy `candidate` to `observed` and `unresolved` to `unknown`. Other verdicts retain their names.

Exit codes are `0` for a successful check or operation, `1` for validation issues or an observed comparison difference, and `2` for usage, malformed input, or operational errors. Imported scanner JSON is treated as unverified leads. A finding-free report describes reviewed coverage and carries no assurance about omitted code.

## Provenance

This package derives its lexical inventory, diff analysis, schemas, evidence checks and report rendering from [SwarmSec Audit source](https://github.com/flint-research/Audit-plugin/tree/a263393423accdf97f5ad4270ced7081bd737b62). The [upstream MIT notice](LICENSE) applies to those files. The original repository retains its Git history and standalone catalog.

[Flint Research website](https://flintresear.ch/)
