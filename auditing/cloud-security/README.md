# Cloud Security

Review supplied infrastructure declarations for public access, broad IAM grants, network exposure, encryption, logging, and Kubernetes admission settings. Compare two snapshots to see which supported controls and IAM statements changed.

| Skill | Use it for |
|---|---|
| `cloud-inventory` | Identify resources and review coverage in a Terraform, CloudFormation, or Kubernetes snapshot. |
| `iam-review` | Review declared principals, actions, resources, conditions, and narrow explicit-deny cases. |
| `cloud-config-review` | Compare declared storage, network, logging, and admission controls with a baseline. |
| `cloud-diff` | Compare two snapshots of the same infrastructure scope. |

## Install

Use `flint-cloud-security` from the Flint Research catalog. For Codex, register the repository with `codex plugin marketplace add flint-research/skills` and select the plugin. For Claude Code, run `/plugin marketplace add flint-research/skills`, then `/plugin install flint-cloud-security@flint-research`. Manage or remove the plugin from its host's plugin settings. The CLI also runs directly from a checkout.

## Local CLI

Use Python 3.11 or later. The CLI requires only the standard library. Run the commands from the package directory.

```sh
python3 -B scripts/flint-cloud-security.py review --format terraform \
  --input examples/terraform-after.json --out .flint/runs

python3 -B scripts/flint-cloud-security.py diff --format terraform \
  --before examples/terraform-before.json --after examples/terraform-after.json --out .flint/runs

python3 -B scripts/flint-cloud-security.py review --format aws-policy \
  --input examples/aws-policy.json --out .flint/runs
```

The Terraform example changes a private S3 bucket ACL to a public declaration and disables one Block Public Access setting. The resulting findings identify those declarations. Account guardrails, ownership settings, and deployment can still affect access. The AWS example includes an allow covered by an unconditional deny in the same policy document.

Set `--format` to `terraform`, `cloudformation`, `kubernetes`, or `aws-policy`. Use `--default-namespace` when supplied Kubernetes objects omit namespaced metadata and the intended namespace differs from `default`. Supply sanitized JSON. See the [adapter reference](references/formats.md) for artifact shapes, supported fields, and policy limits.

A successful command returns JSON with `run_dir` and exits 0 even when it reports findings. Input, argument, and output failures exit 2. Each successful command writes to a new directory under the selected output parent, which defaults to `.flint/runs/`.

## Outputs

| Artifact | Contents |
|---|---|
| `run.json` | Input hashes, operation, timestamps, Python version, and coverage gaps. |
| `resources.json` | Resource IDs, supported control states, and evidence references. |
| `iam-edges.json` | Declared principal, action, and resource scopes, policy condition state, and narrow deny results. |
| `posture-findings.json` | Prioritized observations with a follow-up control to check. |
| `config-diff.json` | Added, removed, and changed projections with before and after evidence. A single review has `compared: false`. |
| `claims.json` | Findings expressed as observed or unknown claims. |
| `evidence.jsonl` | One source record per line with location, input digest, and evidence ID. |
| `report.md` | Findings and coverage rendered from the records. |

In a diff run, resource, IAM, finding and claim files describe the after artifact. The comparison contains both sides. See the [record contract](references/records.md) for schemas, identifiers and unknown values. Keep the [input and output handling guidance](SECURITY.md) with review artifacts.

Live access, effective network reachability and the state of external policy layers require separate evidence. The CLI parses JSON locally and starts no providers, deployments, or cluster operations.

[Flint Research website](https://flintresear.ch/)
