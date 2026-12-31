# Repository architecture

Each shipped plugin owns one capability family and packages all of its runtime resources under its directory. The catalogs list shipped plugins. The capability registry is the source for routing across the shipped plugins.

| Category | Shipped | Planned |
|---|---|---|
| `auditing/` | [Flint Audit](../auditing/flint-audit/), [EVM Audit](../auditing/evm-audit/), [Solana Audit](../auditing/solana-audit/), [TON Audit](../auditing/ton-audit/), [Move Audit](../auditing/move-audit/), [Privacy Review](../auditing/privacy-review/), [Cryptography Review](../auditing/cryptography-review/), [API Security](../auditing/api-security/), [Cloud Security](../auditing/cloud-security/), [Formal Verification](../auditing/formal-verification/), [Secure Architecture](../auditing/secure-architecture/) | — |
| `forensics/` | — | blockchain-forensics, digital-forensics, osint, incident-response, token-intelligence |
| `intelligence/` | — | threat-intelligence, vulnerability-research, security-research |
| `security/` | — | agent-security, supply-chain-security, detection-engineering, malware-analysis |

The shared evidence library is planned under `shared/evidence-core/`. The audit packages bundle their own offline data handling and v1 evidence exporters. Other plugins and shared packages are added when their runtime and user-facing documentation are ready.

## Flint Audit

Flint Audit is the unified security auditing framework. The other `auditing/` packages are specialized capabilities that stay independently installable under their existing names.

```text
project + supplied artifacts
        |
      plan      scope, file hashes, signals -> domains -> capabilities -> waves
        |
      run       bundled specialist CLIs, parallel or sequential
        |
   reviewers    one per domain, following the bundled specialist skills
        |
     record     status of every planned check
        |
     report     collect -> merge -> apply decisions -> evidence gate -> report.md
```

The CLI in `auditing/flint-audit/scripts/` handles the steps that need to be repeatable: selection, hashing, process execution, status tracking and consolidation. The agent does the reviewing, guided by one `security-audit` skill.

### Capability routing

[`capability-registry.json`](capability-registry.json) is the only source of routing data. Version 1.1 adds these fields and keeps the 1.0 fields unchanged.

| Field | Meaning |
|---|---|
| `routing.domain`, `routing.helper` | Domain name and specialist CLI path |
| `routing.signals` | Evidence patterns by file name, extension, JSON keys or text. A `primary` signal selects the domain. Other signals only refine it. |
| `routing.after` | Domains whose records this one can build on. This sets the waves. |
| `routing.activate_with`, `routing.cross_cutting` | When a review that spans domains applies |
| Capability `routing.stage` | `map`, `review`, `change`, `verify`, `report`, or `orchestrate` for Flint Audit itself |
| Capability `routing.when`, `routing.requires` | Any-of evidence that `--full` can override, and all-of evidence that it cannot |
| `boundaries` | Which domain owns a concern when two selected domains overlap |
| `unsupported` | Languages to report because no specialist covers them |

Flint Audit lists the specialists as `dependencies`. Loading the registry fails if dependencies or domain order contain a cycle, or if a specialist capability has the `orchestrate` stage. `plan` also refuses to write inside an existing audit run.

### Bundle

`auditing/flint-audit/bundled/` is generated. Do not edit it. After changing a specialist package or the registry, run:

```sh
python3 tools/build_flint_audit.py
```

The builder copies each package's runtime files and the registry, then writes a manifest of SHA-256 hashes. It leaves out host manifests and rewrites Markdown links that point outside a package to the public repository. The output contains no timestamps, so equal inputs give equal bytes. `--check` writes nothing and reports missing dependencies, stale bundle files, broken links, registry drift, duplicate skill names and catalog conflicts.

Generated files are committed for two reasons. Both hosts copy only the plugin's own directory at install time, so sibling packages are absent at runtime. Codex 0.180.0 also dropped symlinks when it copied a test plugin.

Specialist skills live under `bundled/` and not under `skills/`, so hosts do not list them. This keeps a standalone specialist and Flint Audit from exposing the same skill twice.
