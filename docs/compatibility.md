# Compatibility

| Interface | Package contract |
|---|---|
| Codex | Repository marketplace at `.agents/plugins/marketplace.json` and portable package manifest at `auditing/evm-audit/plugin.json`. |
| Claude Code | Repository marketplace at `.claude-plugin/marketplace.json` and a package manifest under `auditing/evm-audit/.claude-plugin/`. |
| Agent Skills | Nine skill directories under `auditing/evm-audit/skills/`. Each refers to resources bundled in the same package. |
| CLI | Python 3.11 or later and Git for local revision and diff checks. Standard library only. |
| Audit records | Legacy v1 finding IDs, verdict fields and report JSON structure. Companion evidence and claims records use v1 independently. |

The existing `swarmsec-audit` package name and seven skill names are preserved. Existing standalone installs refer to their original catalog. The new catalog uses `swarmsec-audit@flint-research`. If both are present, remove or disable the older copy to avoid duplicate skill discovery.

The standalone `run`, `sandbox`, `tools` and `contractmap` CLI entry points are absent in this package. Review uses supplied source, build artifacts, and static-analysis exports. Slither and ContractMap exports can be imported as leads. Reproduced verdicts in existing records need a successful referenced tool record and independent review, with the method and provenance documented.

The catalogs follow the documented host manifest formats. CLI and isolated package checks ran on Linux. Interactive Claude Code and ChatGPT installation, Windows, OpenCode, and model evaluation remain unverified.
