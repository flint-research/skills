# Secure Architecture

Review a system before implementation. Map trust zones, assets and identities, then check what each flow relies on for authorization, confidentiality, integrity, and failure handling. Compare design revisions and carry unresolved decisions into draft architecture decision records.

| Skill | Use it for |
|---|---|
| `system-model` | Normalize design notes and diagrams into components, identities, assets and trust zones. |
| `threat-model` | Review STRIDE-style design questions tied to flows and privileged transitions. |
| `design-controls` | Map questions and requirements to owned controls and verification criteria. |
| `architecture-diff` | Compare two revisions for new trust crossings, dependencies, assumptions and unresolved decisions. |

## Install

Register the Flint Research catalog with `codex plugin marketplace add flint-research/skills` and select `flint-secure-architecture`. In Claude Code use `/plugin marketplace add flint-research/skills` followed by `/plugin install flint-secure-architecture@flint-research`. Manage installed copies in the host's plugin settings.

## Local CLI

Run from the package directory with Python 3.11 or later. The CLI uses only the standard library.

```sh
python3 -B scripts/flint-secure-architecture.py review \
  --design examples/before.json --diagram examples/topology.mmd

python3 -B scripts/flint-secure-architecture.py diff \
  --before examples/before.json --after examples/after.json
```

The work approval example starts with an ingress flow missing an authorization decision and a liveness requirement pointing to an omitted expiry transition. The revision adds the ingress policy, message producer verification, and the expiry transition with a progress criterion. It also adds an external archive dependency, which remains a separate design review item. The diagram contains an undirected line to illustrate unresolved notation.

Use the `system-model` skill to translate authorized prose and diagrams into the [v1 design format](references/design.md). The CLI verifies mapped excerpts in local files and reconciles the supported Mermaid subset. A source mapping defaults to the corresponding design's directory. Override it with `--source-root` for review or `--before-source-root` and `--after-source-root` for diff. Accept an optional diagram on either side of a diff with `--before-diagram` or `--after-diagram`.

Each run writes a new private directory under `--out`, which defaults to `.flint/runs/`. The CLI prints the path as JSON and exits 0 for a completed review. Invalid input or output failures exit 2. The [record contract](references/records.md) describes the output files, statuses and evidence. See the [handling guidance](SECURITY.md) before sharing reviews.

A control marked `addressed-in-design` has an applicable declared owner and verification criterion. Implementation, deployment and effectiveness need separate evidence.

[Flint Research website](https://flintresear.ch/)
