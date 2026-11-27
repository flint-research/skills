# Flint Research Skills

A catalog of defensive security plugins. The first package is [Solidity and EVM Audit](auditing/evm-audit/), published in the catalog as `swarmsec-audit` to preserve its existing skill namespace.

- **Codex** — register the repository with `codex plugin marketplace add flint-research/skills` and select `swarmsec-audit` from the Flint Research marketplace.
- **Claude Code** — run `/plugin marketplace add flint-research/skills`, then `/plugin install swarmsec-audit@flint-research`.
- **Local CLI** — use [the audit package guide](auditing/evm-audit/#local-cli) to run the bundled, offline Python helper.

See the [repository architecture](docs/architecture.md), [capability registry](docs/capability-registry.json), and [compatibility notes](docs/compatibility.md).
