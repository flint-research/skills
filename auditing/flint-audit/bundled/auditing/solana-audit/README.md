# Solana Audit

Defensive review of authorized local Solana Rust source and supplied Anchor artifacts.

| Skill | Use |
|---|---|
| `solana-review` | Scope a program review and combine account, CPI and source evidence. |
| `account-model` | Check account ownership, signer and writable declarations, order, authorities and PDA metadata. |
| `cpi-review` | Review callee identity, forwarded privileges and token-program assumptions. |
| `solana-diff` | Compare two program interfaces, serialized type declarations and source declarations. |
| `solana-verify` | Validate evidence, reviewer decisions and remediation before rendering a report. |

Add the [Flint Research catalog](https://github.com/flint-research/skills/blob/main/README.md) and select `flint-solana-audit`. For a direct Claude Code load, use `claude --plugin-dir /absolute/path/to/solana-audit`. The CLI works independently of either host.

## Local CLI

Use Python 3.11 or later. From this package directory, supply your authorized project root and project-relative inputs.

```sh
python scripts/solana_audit.py review /path/to/project \
  --source programs/example/src --idl target/idl/example.json \
  --cargo-lock Cargo.lock --runtime-version 2.1 --output-dir /path/to/runs

python scripts/solana_audit.py diff /path/to/before /path/to/after \
  --old-idl target/idl/example.json --new-idl target/idl/example.json \
  --old-source programs/example/src --new-source programs/example/src
```

`review` accepts source, an IDL, or both. It can read supplied Cargo metadata with `--cargo-metadata` in place of `--cargo-lock`. Each invocation creates a fresh run under the selected directory or `PROJECT/.flint/runs/`. `diff` writes JSON to stdout. Exit status is `0` for a written run or unchanged reported interface, `1` for observed interface or declaration differences, and `2` for invalid inputs or an operational error.

Rust facts are lexical. The helper recognizes common Anchor declarations, native source markers, and certain CPI call forms. Review aliases, imported or generated contexts, native dispatch, ABI layouts, and effective constraints manually. IDL changes and declaration mismatches call for review. Actual deployment, account state and runtime behavior need separate evidence. PDA constant seeds are hashed for comparison and dynamic seed paths are named. The helper does not derive or verify PDA addresses.

## Offline example

From this package directory, review the bundled synthetic source and IDL:

```sh
python scripts/solana_audit.py review examples/counter \
  --source lib.rs --idl counter.json --output-dir ./local-audit-runs
```

The account graph shows the signer declaration, the counter's typed owner check and its `has_one`
constraint. The supplied IDL should produce zero declaration differences. The report still identifies
coverage gaps. This example uses a placeholder program ID and is intended for offline inspection.

## Run artifacts

| File | Contents |
|---|---|
| `run.json` | Version, time, scope input paths, byte lengths, SHA-256 hashes and coverage gaps |
| `program-inventory.json` | Source and normalized IDL declarations, CPI hints and supplied dependencies |
| `account-graph.json` | Per-instruction accounts and source/IDL declaration differences |
| `findings.json` and `claims.json` | Validated review records and a portable claim summary |
| `test-runs.json` | Supplied protective regression outcomes with attestation limits |
| `evidence.jsonl` | Line spans or JSON pointers, source hashes and stable (content-based) evidence IDs |
| `report.md` | Coverage, findings, reviewer rationale and evidence IDs |

The [v1 JSON Schema](schemas/audit-1.0.json) covers the output records and diff result. `null` denotes an unknown or unavailable fact. Empty arrays indicate no entries in the supplied or recognized data. Source line numbers are one-based and inclusive. Digests are lowercase hex SHA-256. Evidence IDs resolve in the same run.

To include reviewed findings, add `--findings path/to/findings.json` to `review`. The input object has `schema_version` set to `"1.0"` and a `findings` array. Each finding has:

- `claim_id` such as `SOL-001`, `claim_type`, `title`, `summary`, `severity`, `verdict`, `confidence_rationale`, and `discovered_by`
- An optional `citations` array with `path`, `start_line`, `end_line`, `sha256`, and an exact `quote` from the selected lines. Existing `evidence_ids` from matching inputs can also be supplied.
- A `reviewer_record` with `reviewer` and `rationale` for supported or rejected findings. A supported finding also requires verified citations, `remediation`, and a reviewer distinct from the discovery author. Use `unknown` for incomplete review.

Severity values are `critical`, `high`, `medium`, `low`, or `informational`. Verdicts are `observed`, `supported`, `rejected`, or `unknown`. The tool checks citation integrity and stated reviewer identity. Whether the review was independent and the claim is sound depends on the submitted information.

Optionally provide `--test-runs` with a v1 object and a `test_runs` array. Entries use `test_run_id`, `tool`, `tool_version`, `property`, and `outcome` (`pass`, `fail`, or `inconclusive`). Keep records focused on protective behavior. The helper records them as supplied and never executes them or promotes a finding from their results alone.

[Flint Research website](https://flintresear.ch/)
