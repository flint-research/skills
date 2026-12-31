# Flint Audit

One plugin for a security review that may span several domains. It inventories an authorized local project, selects the specialist reviews that apply, coordinates them, and writes one report that links back to every original record.

The ten specialist packages from this catalog are bundled inside the plugin. You do not install them separately. Install a [standalone specialist](https://github.com/flint-research/skills#specialist-plugins) instead when you only ever need one domain and want its skills available by name.

## Install

Claude Code:

```text
/plugin marketplace add flint-research/skills
/plugin install flint-audit@flint-research
```

Codex:

```sh
codex plugin marketplace add flint-research/skills
codex plugin add flint-audit@flint-research
```

The bundled CLIs need Python 3.11 or later and use only the standard library. EVM revision and diff checks also use Git. Z3 is optional for Formal Verification.

## Use

Ask for an audit and say what you are authorized to review:

- "I own this repository. Audit it for security issues."
- "Audit `contracts/` and `api/`. Leave `vendor-keys/` unread."
- "Run a full multidisciplinary review of this project."
- "Review only the API and cloud configuration."
- "Compare this checkout with the release in `../v1.2` and review the changes."

The plugin exposes one skill, `security-audit`. In Claude Code you can also call it as `/flint-audit:security-audit`.

## Domains

| Domain | Bundled package | Selected when the scope contains |
|---|---|---|
| `evm` | Solidity and EVM Audit | Solidity source |
| `solana` | Solana Audit | Rust that uses Anchor, `solana-program` or Pinocchio |
| `ton` | TON Audit | Tact, Tolk or FunC source |
| `move` | Move Audit | Move source |
| `api` | API Security | OpenAPI, GraphQL, or route registrations in common web frameworks |
| `cloud` | Cloud Security | Terraform, CloudFormation, Kubernetes, AWS policies, Pulumi, CDK, Bicep or Serverless files |
| `privacy` | Privacy Review | Fields that name personal data, or a privacy inventory |
| `cryptography` | Cryptography Review | Cryptographic library calls, TLS settings, or a cryptography inventory |
| `formal` | Formal Verification | A v1 mathematical model |
| `architecture` | Secure Architecture | A design model or design notes, or two or more of the chain, API and cloud domains together |

Selection has three modes. The default uses the table above. `--domain` reviews only the domains you name. `--full` also includes domains with weaker evidence and adds the formal and architecture reviews when any other domain applies.

Within a domain, capabilities are selected too. For example, `defi-audit` needs oracle, vault or liquidation code, `bytecode-review` needs a build artifact and runtime bytes, and change reviews need a baseline. The plan gives a reason for everything it leaves out.

A project with no match is reported as `unsupported`. A project with only weak evidence, such as a `foundry.toml` without source, is reported as `ambiguous`. Neither gets a guessed domain.

## Local CLI

The skill drives this CLI. You can run it yourself from the package directory:

```sh
python3 -B scripts/flint_audit.py plan /path/to/project \
  --authorization "Owned by our team, full repository, ticket SEC-12" --out /path/to/audits
python3 -B scripts/flint_audit.py run /path/to/audits/RUN
python3 -B scripts/flint_audit.py record /path/to/audits/RUN evm-audit.audit \
  --status completed --reviewer "Reviewer name" --note "Read all of src/"
python3 -B scripts/flint_audit.py report /path/to/audits/RUN
python3 -B scripts/flint_audit.py doctor
```

`run` starts the bundled specialist CLIs in parallel. Use `--sequential` for one at a time. `doctor` verifies the bundle's hashes and reports duplicate plugin copies in the host's plugin cache. Exit code `0` means a clean result, `1` means something is left to resolve, and `2` means invalid input or an operational error.

The CLI output alone is not an audit. Specialist CLIs collect facts and leads, and a person or agent has to review the source. A planned review with no recorded result keeps the report `incomplete`.

## Report

`report.md` and `report.json` contain the scope and revision, selected capabilities, coverage of every planned check, supported findings, conflicting reviews, unverified hypotheses, rejected claims, model results and unresolved limitations. Each finding lists its severity and confidence rationale, remediation, regression test, evidence and original record references.

A finding is `supported` only when someone other than its discoverer reviewed it, at least one citation matches the reviewed file bytes, and it has a remediation and a severity. [The workflow reference](references/workflow.md) covers records, merging and conflicts. The [record schema](schemas/records-1.0.json) defines the formats.

## Limitations

- Technology detection uses file names, JSON keys and text patterns. It can miss an unusual framework or match a comment. Check the plan, and use `--domain` to correct it.
- Specialist CLIs keep their documented input limits. YAML OpenAPI, HCL and YAML manifests are detected but not parsed, so those checks stay incomplete until you supply JSON.
- `run` performs single-revision reviews. For a change review, the reviewer runs the specialist's own `diff` command against the baseline.
- When several IDLs, ABIs or API policies match, the CLI uses none of them and records a gap.
- Reviewer independence is checked by comparing recorded names. The tool cannot prove that two names belong to different reviewers.
- Automatic merging needs the same weakness class and mostly the same lines. Related claims in different files need a reviewer's decision.
- Vyper, Cairo, Clarity, TEAL, LIGO, Scilla, Sway and Aiken files are reported as unsupported.
- A complete report describes the recorded checks. It does not establish that a project is secure.

See [compatibility notes](https://github.com/flint-research/skills/blob/main/docs/compatibility.md) for what has been tested, and [security notes](SECURITY.md) before you share a run directory.

[Flint Research website](https://flintresear.ch/)
