# Move review boundaries

| Area | Sui | Aptos |
|---|---|---|
| Authority | Check the actual ownership and identity of objects passed into a function. Shared-object access and application authority are separate decisions. | Bind signers and delegated authorities to the intended account and location. Inspect resource-account capabilities and object references. |
| State | Check object identity, wrapping, transfer, sharing, freezing, and stores that hold capabilities. | Check resource locations, global storage operations, object ownership, and permissions around resource or object lifecycle. |
| Abilities | Check which values can be copied, dropped, stored or used as objects and what those permissions mean for the module. | Check which types may be published as global resources, stored, copied or dropped and who can use their operations. |
| Upgrade | Inspect package authority, UpgradeCap custody, affected callers and existing objects. | Review the package upgrade policy, authority over the publishing account, affected callers and persisted resources. |

Record abort and rollback assumptions, integer units and bounds, resource conservation, dependency package identities, and any difference between lexical source and ABI. Check ownership and authorization against supplied deployment evidence. Use confirmed chain-specific facts when supporting a finding.

- [Sui object ownership](https://docs.sui.io/develop/objects/object-ownership)
- [Sui package upgrades](https://docs.sui.io/develop/publish-upgrade-packages/upgrade)
- [Sui SDK migration from JSON-RPC](https://sdk.mystenlabs.com/sui/migrations/sui-2.0/json-rpc-migration)
- [Aptos Move resources](https://aptos.dev/network/blockchain/resources)
- [Aptos Move security guidelines](https://aptos.dev/build/smart-contracts/move-security-guidelines)
- [Aptos module ABI](https://aptos.dev/rest-api/operations/get_account_module)
