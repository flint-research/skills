# Solana source review

| Boundary | What to document |
|---|---|
| Runtime account model | Account owner program, signer and writable flags, executable status, and where state is read or changed. Distinguish a token account's authority from the program that owns its data. |
| Anchor accounts | Effective wrapper and validation checks. Review `Account`, `InterfaceAccount`, `Signer`, `Program` and `Interface` under the supplied Anchor version. Read explicit owner, address, seeds, bump and relation constraints on unchecked accounts. |
| Native programs | Dispatch, positional or remaining accounts, input decoding, required owner and signer checks, and arithmetic bounds. Source markers locate review points. |
| PDA bindings | Intended seed order, bump, derivation program and authority relationships. Confirm the constraints on accounts used as seed inputs. |
| CPI | Verified callee identity, executable type, forwarded account modes, scope of PDA signatures, and when post-CPI state is reloaded. Track any runtime and deployment assumptions. |
| Token programs | Verify mint, authority and intended program identity. Account for Token-2022 fees and hooks when the supplied mint configuration includes those extensions. Record which amounts and accounts the protocol expects to reconcile. |
| Upgrades | Instruction and account discriminators, account order, layout and existing data compatibility, changes to authorities, and supplied migration evidence. |

Reference documentation reviewed for this package:

- [Solana accounts and runtime concepts](https://solana.com/docs/core)
- [Solana CPI](https://solana.com/docs/core/cpi)
- [Solana PDA accounts](https://solana.com/docs/core/pda/pda-accounts)
- [Anchor account constraints](https://www.anchor-lang.com/docs/references/account-constraints)
- [Anchor IDL](https://www.anchor-lang.com/docs/basics/idl)
- [Token-2022 transfer fees](https://solana.com/docs/tokens/extensions/transfer-fees) and [transfer hooks](https://solana.com/docs/tokens/extensions/transfer-hook)
- [Cargo metadata format](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html)
