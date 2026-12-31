# Privacy Review

Offline privacy engineering review of authorized processing metadata.

| Skill | Review output |
|---|---|
| `data-inventory` | Field categories, purpose and systems without personal values |
| `privacy-flow-review` | Data flows, recipients, retention and deletion paths |
| `minimization-review` | Collection, access, logging and transfers compared with declared necessity |
| `privacy-controls` | Evidence-linked controls and proposed synthetic validation |

Add the [Flint Research catalog](https://github.com/flint-research/skills/blob/main/README.md) and select `flint-privacy-review`. For a direct Claude Code load, use `claude --plugin-dir /absolute/path/to/privacy-review`.

## Local CLI

Requires Python 3.11 or later. From the plugin directory, run the bundled example:

```sh
python scripts/privacy_review.py examples \
  --inventory inventory.json --samples samples.json --output-dir ./local-review-runs
```

Replace `examples` with your authorized input directory and pass its project-relative file names. Without `--output-dir`, new runs appear under `PROJECT/.flint/runs/`. Exit `0` means the run was written, including runs with review items. Exit `2` means invalid input or an operational error.

## Input model

Use the [v1 metadata schema](schemas/input-1.0.json) and [example inventory](examples/inventory.json). Use opaque IDs for datasets (`D001`), fields (`F001`), systems (`S001`), purposes (`P001`), flows (`X001`), access (`A001`), retention policies (`R001`) and deletion edges (`E001`). Field IDs must be globally unique. Keep actual schema column names and mappings separately in a protected workspace.

- Declare each dataset's collection purpose, origin, persistence and categorized fields.
- Define allowable fields for each purpose. `null` means the allowed fields are unknown. An empty list means no fields are necessary.
- Include downstream flows and access declarations, with independently declared purposes and field sets. Review logs, transfers and exports in addition to primary stores.
- Declare one retention policy per dataset and system. Duration is a whole number of days starting from the declared trigger. `null` means unknown. Zero days is a declared immediate duration.
- Link deletion instructions from the dataset origin to downstream persisted copies. A path is counted when each edge has a declared mechanism. The matrix shows reachability in the supplied model. Confirm retries, actual disposal and backups separately.

Optional sample input uses an object with `schema_version` set to `"1.0"` and a `samples` array. Each batch contains `dataset_id` and `rows`. Keys in sample records correspond to opaque field IDs. The helper counts rows with unmapped fields and omits their names, values and sample hashes. See the [sample format](examples/samples.json). Supply synthetic or redacted rows only.

## Outputs

| Artifact | Contents |
|---|---|
| `data-inventory.json` | Declared categories, systems, purposes and aggregate sample counts |
| `processing-flows.json` | Processing, access and deletion declarations |
| `retention-matrix.json` | Persistence, matching policies and declared deletion reachability |
| `privacy-risk-register.md` and `report.md` | Engineering review items, coverage, controls and proposed checks |
| `controls-checklist.json` | Same review items as structured records |
| `run.json`, `claims.json`, `evidence.jsonl` | Run metadata and evidence-linked claims |

See the [v1 output schema](schemas/output-1.0.json). Evidence uses JSON pointers into supplied declarations and deliberately omits filenames. Samples have no retained digest. Priority orders review work. An `observed` verdict reports a comparison of supplied metadata or aggregate shape. `unknown` reports an unresolved scope or control. The CLI provides engineering observations. Operational enforcement and legal compliance require separate assessment.

The review methodology draws on [NIST's Privacy Framework](https://www.nist.gov/privacy-framework) and the [OWASP privacy risks project](https://owasp.org/projects/top-10-privacy-risks).

[Flint Research website](https://flintresear.ch/)
