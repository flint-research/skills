# TON review boundaries

| Area | What to establish |
|---|---|
| Message routing | Expected internal sender, external authentication, body selector, applicable decoder, and handler precedence. Distinguish a message's bounceability from a message that has already bounced. |
| External inputs | Check signature or equivalent authorization, replay state and expiry relative to paid message acceptance. Confirm the exact bytes and context the contract authorizes. |
| Outbound actions | Record declared recipient, value, reserves, fees, mode and applicable failure behavior. Consider action failures separately from compute failures. |
| Bounced messages | Verify that the handler checks the relevant incoming message properties and reconciles state only when a matching outstanding operation exists. Account for delivery and body availability. |
| State and value | Confirm cell field order, bit widths, references, dictionaries, validation and migration. Track outstanding state across transactions and preserve enough balance for the intended fees. |
| Authority and upgrades | Identify who may change code, persistent data, or administrative state. Review state initialization and the old and new layouts before supporting an upgrade claim. |

- [TON internal messages and bounces](https://docs.ton.org/foundations/messages/internal)
- [TON transaction model](https://docs.ton.org/foundations/messages/overview)
- [FunC standard library and send modes](https://docs.ton.org/languages/func/stdlib)
- [Tolk idioms and interface declarations](https://docs.ton.org/tolk/idioms-conventions)
- [Tact receivers](https://docs.tact-lang.org/book/receive/) and [bounced messages](https://docs.tact-lang.org/book/bounced/)
- [TON Core ContractABI](https://ton-org.github.io/ton-core/types/ContractABI.html)
- [Tolk ABI reference implementation](https://github.com/ton-blockchain/tolk-abi-to-typescript)
