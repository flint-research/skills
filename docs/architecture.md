# Repository architecture

Each shipped plugin owns one capability family and packages all of its runtime resources under its directory. The catalogs list shipped plugins. The capability registry is the source for routing across the shipped plugins.

| Category | Shipped | Planned |
|---|---|---|
| `auditing/` | [EVM Audit](../auditing/evm-audit/), [Solana Audit](../auditing/solana-audit/), [TON Audit](../auditing/ton-audit/), [Move Audit](../auditing/move-audit/), [Privacy Review](../auditing/privacy-review/), [Cryptography Review](../auditing/cryptography-review/), [API Security](../auditing/api-security/), [Cloud Security](../auditing/cloud-security/), [Formal Verification](../auditing/formal-verification/), [Secure Architecture](../auditing/secure-architecture/) | — |
| `forensics/` | — | blockchain-forensics, digital-forensics, osint, incident-response, token-intelligence |
| `intelligence/` | — | threat-intelligence, vulnerability-research, security-research |
| `security/` | — | agent-security, supply-chain-security, detection-engineering, malware-analysis |

The shared evidence library is planned under `shared/evidence-core/`. The audit packages bundle their own offline data handling and v1 evidence exporters. Other plugins and shared packages are added when their runtime and user-facing documentation are ready.
