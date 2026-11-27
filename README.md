# Flint Research Skills

A catalog of defensive security plugins.

| Package | Catalog name |
|---|---|
| [Solidity and EVM Audit](auditing/evm-audit/) | `swarmsec-audit` |
| [Solana Audit](auditing/solana-audit/) | `flint-solana-audit` |

- **Codex** — register the repository with `codex plugin marketplace add flint-research/skills` and select your package from the Flint Research marketplace.
- **Claude Code** — run `/plugin marketplace add flint-research/skills`, then install `swarmsec-audit@flint-research` or `flint-solana-audit@flint-research` with `/plugin install`.
- **Local CLI** — see the [EVM CLI](auditing/evm-audit/#local-cli) or [Solana CLI](auditing/solana-audit/#local-cli) instructions.

See the [repository architecture](docs/architecture.md), [capability registry](docs/capability-registry.json), and [compatibility notes](docs/compatibility.md).
