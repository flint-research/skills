# Cryptography review profile

The v1 rules compare supplied declarations for a particular purpose. Confirm applicable protocol and provider requirements before treating a deviation as a finding.

| Area | What the CLI checks |
|---|---|
| Algorithm choice | Primitive and purpose. A non-security checksum is distinguished from a security digest. Unsupported primitives produce a coverage gap. |
| AEAD | Declared key width, a 96-bit nonce and full 128-bit tag in this review profile. The nonce policy and synthetic repeats are assessed by algorithm and logical key. Confirm actual provider limits, including protocol-specific profiles and misuse-resistant modes. |
| Key lifecycle | Declared generation, storage, retirement policy and use across different cryptographic roles. A logical key ID alone does not establish actual key identity or storage enforcement. |
| Signatures and KDF | Declared RSA width and signature digests, and purpose-bound HKDF context. Confirm effective parameters, the provider API and protocol binding. |
| Password hashing | OWASP Argon2id and scrypt tradeoffs, PBKDF2-HMAC-SHA256 iteration floor and bcrypt cost. Review legacy constraints, parameter selection and deployment resource budgets separately. |
| TLS | Version range, certificate and identity verification for certificate-mode clients, and this profile's TLS 1.2 key exchange and AEAD expectations. Review PSK identity policy and server-side client authentication separately. |
| Tests | Fixed public SHA-256 and HMAC-SHA-256 known-answer checks and a changed-tag rejection check in Python. Other outcomes are supplied records. |

Reference set reviewed for v0.1.0:

- [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) and [SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final)
- [RFC 5116 for AEAD](https://www.rfc-editor.org/rfc/rfc5116.html), [RFC 8439 for ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc8439.html), and [RFC 8452 for AES-GCM-SIV](https://www.rfc-editor.org/rfc/rfc8452.html)
- [RFC 5869 for HKDF](https://www.rfc-editor.org/rfc/rfc5869.html)
- [RFC 8996 for legacy TLS](https://www.rfc-editor.org/rfc/rfc8996.html), [RFC 9325 for TLS guidance](https://www.rfc-editor.org/rfc/rfc9325.html), and [RFC 10015 for obsolete TLS 1.2 key exchange](https://www.rfc-editor.org/rfc/rfc10015.html)
- [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [NIST secure hashing test program](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing) and [RFC 4231 HMAC vectors](https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2)
