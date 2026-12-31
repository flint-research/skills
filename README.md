# Flint Research Skills

Defensive security review plugins for smart contracts, applications, cloud configuration, and system design. Use the skills in Codex or Claude Code, or run the package CLIs directly on local files.

[Flint Research website](https://flintresear.ch/)

## Start with Flint Audit

[Flint Audit](auditing/flint-audit/) is the unified entry point. Ask it to audit a project you are authorized to review. It works out which domains apply, coordinates the matching specialist reviews, and writes one report. All ten specialists are bundled with it, so this is the only plugin you need to install.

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

Then ask, for example, "I own this repository. Audit it for security issues." See the [Flint Audit README](auditing/flint-audit/README.md) for domain selection, scope options, report contents and limitations.

## Specialist plugins

Each specialist is also an independent plugin with its own skills and CLI. Install one directly when you work in a single domain or want to call its skills by name. Flint Audit uses its own bundled copies, so both can be installed at once.

| Plugin | Use it to review | Catalog name |
|---|---|---|
| [Solidity and EVM Audit](auditing/evm-audit/) | Solidity contracts, DeFi accounting, privileges, bytecode, and storage layout changes | `swarmsec-audit` |
| [Solana Audit](auditing/solana-audit/) | Rust and Anchor programs, account authority, signer requirements, and cross-program invocations | `flint-solana-audit` |
| [TON Audit](auditing/ton-audit/) | Tact, Tolk, and FunC contracts, message handling, state, and ABI changes | `flint-ton-audit` |
| [Move Audit](auditing/move-audit/) | Sui and Aptos packages, resource and object lifecycles, capabilities, and upgrade authority | `flint-move-audit` |
| [API Security](auditing/api-security/) | OpenAPI and GraphQL declarations, caller and tenant authorization, and request controls | `flint-api-security` |
| [Cloud Security](auditing/cloud-security/) | Terraform, CloudFormation, and Kubernetes JSON, IAM declarations, and configuration changes | `flint-cloud-security` |
| [Privacy Review](auditing/privacy-review/) | Data inventories, processing purposes, retention, deletion, and minimization | `flint-privacy-review` |
| [Cryptography Review](auditing/cryptography-review/) | Algorithm choices, key lifecycle, nonce and TLS settings, and test-vector evidence | `flint-cryptography-review` |
| [Formal Verification](auditing/formal-verification/) | Boolean and linear-integer properties checked by exhaustive enumeration or optional Z3 | `flint-formal-verification` |
| [Secure Architecture](auditing/secure-architecture/) | Trust boundaries, design-stage threat models, control decisions, and architecture diffs | `flint-secure-architecture` |

## Install a specialist plugin

### Codex

Run these commands in a shell. Replace `flint-secure-architecture` with a catalog name from the table.

```sh
codex plugin marketplace add flint-research/skills
codex plugin add flint-secure-architecture@flint-research
```

### Claude Code

Run these commands in a Claude Code session.

```text
/plugin marketplace add flint-research/skills
/plugin install flint-secure-architecture@flint-research
```

## Run a local example

The CLIs use Python 3.11 or later. Package READMEs list any additional requirements and provide commands for your own files.

```sh
git clone https://github.com/flint-research/skills.git
cd skills/auditing/secure-architecture
python3 -B scripts/flint-secure-architecture.py review \
  --design examples/before.json --diagram examples/topology.mmd
```

The sample reports an open ingress authorization decision and an omitted expiry transition. The CLI prints the run directory. Open `report.md` for the review summary, `control-plan.md` for the control questions, and `evidence.jsonl` for source references.

## Documentation

- [Release notes](docs/releases.md) lists the current package versions.
- [Compatibility notes](docs/compatibility.md) records supported inputs and what has been verified.
- [Repository architecture](docs/architecture.md) explains the package layout, the Flint Audit bundle and capability routing. The [capability registry](docs/capability-registry.json) maps each skill to its scope.
- Contributors who change a specialist package or the registry should run `python3 tools/build_flint_audit.py` and `python3 -m unittest discover -s tests` before committing.
- [License](LICENSE) covers the repository. The EVM Audit package documents its [upstream provenance](auditing/evm-audit/#provenance).
