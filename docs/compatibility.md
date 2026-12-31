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

## Flint Audit

`flint-audit` is a standalone Python 3.11+ package with one public skill. It contains generated copies of the ten specialist packages and needs no other plugin. It accepts every input format its bundled specialists accept, with the same limits.

Verified on Linux:

| Check | Result |
|---|---|
| Test suite | Passes on Python 3.11 and 3.13 |
| Claude Code 2.1.358 install | All 11 catalog plugins install and enable together |
| Claude Code 2.1.358 session | Plain-language requests selected the skill and produced a consolidated report on small fixture projects |
| Codex CLI 0.180.0 install | `flint-audit`, `swarmsec-audit` and `flint-cloud-security` install together, and Codex lists the `security-audit` skill |
| Isolation | Installed copies from both hosts plan, run and report with this repository hidden and the network off |

Not verified: a Codex model session, ChatGPT installation, Windows, macOS, OpenCode, and audit accuracy on real projects. The fixtures are small and were written for these tests.

Known constraints:

- Both hosts copy a plugin's own directory into their cache. Codex 0.180.0 omitted symlinks from that copy, so the bundle contains real files.
- Hosts list only skills under the plugin's root `skills/` directory. Bundled specialist skills do not appear by name. Install the standalone plugin if you need that.
- A standalone specialist and Flint Audit can be installed together. `doctor` lists the standalone copies it finds and any second copy of Flint Audit.
- Parallel domain reviews and independent verification need a host with subagents. Without them, domains are reviewed one at a time and claims stay unverified until another person or agent decides them.
- The orchestrator does not start change reviews by itself. The reviewer runs the specialist's `diff` command with the supplied baseline.

## Solana Audit

`flint-solana-audit` is listed in both repository catalogs. Its five workflows and Python 3.11+ helper run from a standalone package. The helper ingests current and legacy Anchor IDL flag names, supplied Cargo metadata v1 or Cargo.lock formats 2–4, and lexical Rust source. Native Solana dispatch and compiler-expanded account semantics require manual review. No build, validator or RPC access is needed.

The Solana v1 evidence and claim records use their own schema and taxonomy. The EVM v1 report contract remains specific to the EVM package. Interactive host installation, Windows and comparative model evaluations for Solana are unverified.

## TON Audit

`flint-ton-audit` runs as a standalone Python 3.11+ package with five skills. The CLI recognizes common Tact, Tolk, and FunC source declarations and accepts TON Core/Tact ABI or Tolk ABI schema 1.0 JSON. Source facts are lexical and native layouts, generated code and TVM behavior require separate confirmation. Interactive host installation, Windows, and model evaluations are unverified.

## Move Audit

`flint-move-audit` is a standalone Python 3.11+ package for Sui and Aptos dialects. The CLI reads lexical Move source, supplied Move.toml, Aptos REST module ABI JSON, or legacy Sui normalized module exports. Modern Sui gRPC and GraphQL signature shapes, VM execution, interactive host installation, Windows, and comparative model evaluation remain unverified.

## Privacy Review

`flint-privacy-review` is a standalone Python 3.11+ package with four skills. Its helper reads v1 JSON metadata and optional synthetic or redacted sample batches locally. No third-party runtime dependencies are needed. The output describes supplied declarations and unresolved coverage. Interactive host installation, Windows and model routing evaluations remain unverified.

## Cryptography Review

`flint-cryptography-review` is a standalone Python 3.11+ package with four skills. The helper reads declared configuration metadata locally and runs fixed public SHA-256 and HMAC-SHA-256 checks in Python. Project-side vector results are accepted as sanitized attestations. Raw source, provider configuration and runtime behavior require manual review. Interactive host installation, Windows and model routing evaluations remain unverified.

## API Security

`flint-api-security` is a standalone Python 3.11+ package with four skills. The offline helper reads OpenAPI 3.0 or 3.1 JSON and GraphQL introspection JSON. Its FastAPI adapter recognizes direct literal route decorators. Handler enforcement, GraphQL nested resolvers, dynamic routes, external references, and deployment settings require separate review. Interactive host installation, Windows and model routing evaluations remain unverified.

## Cloud Security

`flint-cloud-security` is a standalone Python 3.11+ package with four skills. The CLI reads Terraform plan or state JSON 1.x, CloudFormation JSON templates, supported Kubernetes v1 JSON resources and sanitized AWS IAM policy JSON. The [adapter reference](../auditing/cloud-security/references/formats.md) lists the declarations reviewed offline. Interactive host installation, Windows and model routing evaluations remain unverified.

## Formal Verification

`flint-formal-verification` is a standalone Python 3.11+ package. The default engine exhaustively checks Boolean and explicitly bounded integer models. The optional Z3 adapter was tested with `z3-solver==4.16.0.0` on Linux. The JSON model language covers quantifier-free linear integer arithmetic and Booleans. Interactive host installation, Windows and model routing evaluations remain unverified.

## Secure Architecture

`flint-secure-architecture` is a standalone Python 3.11+ package with four skills. The CLI reviews v1 design JSON, checks mapped design excerpts and reconciles a restricted Mermaid flowchart subset. Its protocol traceability records describe design requirements and handoffs. Interactive host installation, Windows and model routing evaluations remain unverified.
