# Repository architecture

Each shipped plugin owns one capability family and packages all of its runtime resources under its directory. The catalogs list shipped plugins. The capability registry is the source for routing within the shipped EVM plugin.

| Category | Shipped | Planned |
|---|---|---|
| `auditing/` | [EVM Audit](../auditing/evm-audit/) | solana-audit, secure-architecture, cryptography-review, formal-verification, api-security, cloud-security, privacy-review |
| `forensics/` | — | blockchain-forensics, digital-forensics, osint, incident-response, token-intelligence |
| `intelligence/` | — | threat-intelligence, vulnerability-research, security-research |
| `security/` | — | agent-security, supply-chain-security, detection-engineering, malware-analysis |

The shared evidence library is planned under `shared/evidence-core/`. EVM Audit bundles its own v1 compatibility and local I/O helpers. Other plugins and shared packages are added when their runtime and user-facing documentation are ready.
