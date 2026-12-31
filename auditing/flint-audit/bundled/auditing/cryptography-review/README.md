# Cryptography Review

Offline review of authorized cryptographic configuration and test evidence.

| Skill | Review output |
|---|---|
| `crypto-inventory` | Primitives, provider versions, logical keys, generation, storage and retirement |
| `crypto-misuse-review` | Evidence-linked checks for algorithm fit, authentication, nonces, password hashing, KDF and TLS |
| `test-vector-review` | Public known-answer checks and separately recorded application test outcomes |
| `crypto-report` | Configuration observations, corrective controls and unresolved coverage |

Add the [Flint Research catalog](https://github.com/flint-research/skills/blob/main/README.md) and select `flint-cryptography-review`. For a direct Claude Code load, use `claude --plugin-dir /absolute/path/to/cryptography-review`.

## Local CLI

Requires Python 3.11 or later. From the plugin directory, try the synthetic example:

```sh
python scripts/crypto_review.py examples --inventory inventory.json --output-dir ./local-review-runs
```

Replace `examples` with your authorized project root and `inventory.json` with a project-relative input path. Without `--output-dir`, the CLI creates a fresh run under `PROJECT/.flint/runs/`. Exit `0` means the review was written, including runs with review items. Exit `1` means a built-in self-check failed and a run was written. Exit `2` means invalid inputs or an operational error.

## Input model

Use the [v1 metadata schema](schemas/input-1.0.json) and [example inventory](examples/inventory.json). Review source and configuration to populate the inventory.

- A key record uses an opaque ID such as `K001` and declares storage class, generation source, rotation policy and exportability. An operation such as `O001` declares its purpose, primitive, provider, optional logical key and applicable settings.
- For AEAD, declare `aead_direction` and whether the open path requires a valid tag before using plaintext.
- Missing settings and `null` denote unknowns. Use the controlled value `other` for a primitive outside the supported vocabulary. Keep the original source mapping separately.
- In synthetic nonce observations, repeated opaque labels such as `N001` denote the same synthetic nonce within an algorithm and logical-key scope. Use one observation ID per occurrence. The input describes equality only and accepts no actual nonce bytes.
- Imported test metadata declares the operation, case and outcome. A passing negative test means the supplied test observed the expected rejection. `inconclusive` leaves coverage unresolved.

Units for key, tag and nonce sizes are bits. Argon2id memory is in KiB. Work factor means iterations for Argon2id or PBKDF2, log cost for bcrypt, and N for scrypt. For scrypt, block size is r and parallelism is p. See [profile details](references/profile.md) for interpretation.

## Outputs

| File | Contents |
|---|---|
| `crypto-inventory.json` | Declared operations, logical key metadata and synthetic nonce labels |
| `spec-mapping.json` | Checks, profile references, results, evidence IDs and proposed corrections |
| `vector-results.json` | Fixed public checks in Python plus supplied application outcomes |
| `review.md` and `report.md` | Coverage, review items and vector results |
| `run.json`, `claims.json`, `evidence.jsonl` | Run metadata, review claims and evidence pointers |

The [v1 output schema](schemas/output-1.0.json) describes the records. An `observed` result identifies a deviation in the supplied declarations. `unknown` indicates incomplete or unsupported evidence. `consistent` means the supplied settings fit that check. SHA-256 and HMAC-SHA-256 public vectors exercise this CLI's Python runtime. Application AEAD, TLS and provider behavior require separately verified evidence.

[Flint Research website](https://flintresear.ch/)
