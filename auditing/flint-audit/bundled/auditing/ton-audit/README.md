# TON Audit

Defensive audit workflows for authorized local Tact, Tolk, and FunC code and supplied TON ABI files.

| Skill | Use |
|---|---|
| `ton-review` | Scope and conduct a TON contract review. |
| `ton-message-flow` | Map internal, external, bounced and tick-tock entry points, outbound messages and reserve actions. |
| `ton-state-model` | Check storage, field order, value accounting, serialization and upgrade controls. |
| `ton-diff` | Compare two sets of reported source and ABI declarations. |
| `ton-verify` | Verify source citations, review decisions and remediation before rendering. |

Add the [Flint Research catalog](https://github.com/flint-research/skills/blob/main/README.md) and select `flint-ton-audit`. For a direct Claude Code load, use `claude --plugin-dir /absolute/path/to/ton-audit`.

## Local CLI

Requires Python 3.11 or later. From this package directory, run:

```sh
python scripts/ton_audit.py review /path/to/project \
  --source contracts --abi build/counter.abi.json --output-dir /path/to/runs

python scripts/ton_audit.py diff /path/to/before /path/to/after \
  --old-source contracts --new-source contracts \
  --old-abi build/counter.abi.json --new-abi build/counter.abi.json
```

Sources and ABI files are project-relative. Repeat `--source` for multiple paths. The CLI reads `.tact`, `.tolk`, `.fc`, and `.func` and accepts TON Core/Tact ContractABI or Tolk ABI schema 1.0 JSON. A review supports source, an ABI, or both. A comparison needs source on both sides or two ABIs in the same format. The CLI exits with `0` for a written review or unchanged reported surface, `1` for recorded differences, and `2` for invalid inputs or operational errors.

Try the bundled offline example:

```sh
python scripts/ton_audit.py review examples/counter \
  --source Counter.tact --abi Counter.abi.json --output-dir ./local-audit-runs
```

Source results are lexical observations. Getter signature digests identify recognized parameter declarations. Literal send modes are reported where recognized. Symbolic and computed modes, generated code, manual cell serializers, and effective control flow require source review. ABI signatures fingerprint normalized records and neither decode cells nor establish equivalence to deployed code.

## Run artifacts

| File | Contents |
|---|---|
| `run.json` | Scope, input sizes and hashes, version, and coverage |
| `contract-inventory.json` | Source scope and normalized ABI declarations |
| `message-flow.json` | Handler and action markers, literal modes, getters, and declared tag differences |
| `state-model.json` | Lexical layout declarations and storage or code markers |
| `findings.json` and `claims.json` | Validated findings and portable claim records |
| `test-runs.json` | Supplied protective regression outcomes |
| `evidence.jsonl` | Stable content-derived evidence IDs, source spans or JSON pointers, and SHA-256 digests |
| `report.md` | Coverage, findings, review decisions, and evidence IDs |

Runs are written to a new directory under `--output-dir` or `PROJECT/.flint/runs/`. In the [v1 output schema](schemas/audit-1.0.json), `null` means unknown or unavailable. Source line numbers are one-based and inclusive. ABI tags are unsigned integers and tag lengths are in bits.

To render reviewed findings, add `--findings path/to/findings.json`. The input is an object with `schema_version` set to `"1.0"` and a `findings` array. Each finding includes:

- `claim_id` such as `TON-001`, `claim_type`, `title`, `summary`, `severity`, `verdict`, `confidence_rationale`, and `discovered_by`
- Optional `citations`, each with `path`, `start_line`, `end_line`, the scoped file's `sha256`, and an exact `quote`. Existing `evidence_ids` for the same inputs may also be supplied.
- A `reviewer_record` with `reviewer` and `rationale` for supported or rejected findings. A supported finding needs verified citations, `remediation`, and a different reviewer from the discovery author.

Severity is `critical`, `high`, `medium`, `low`, or `informational`. Verdict is `observed`, `supported`, `rejected`, or `unknown`. Report rendering checks citation and record integrity. The submitted review establishes the claim's substance.

Add `--test-runs` to include existing protective outcomes. Supply a v1 object with a `test_runs` array and record `test_run_id`, `tool`, `tool_version`, `property`, and an `outcome` of `pass`, `fail`, or `inconclusive`. Outcome records are supplied attestations.

[Flint Research website](https://flintresear.ch/)
