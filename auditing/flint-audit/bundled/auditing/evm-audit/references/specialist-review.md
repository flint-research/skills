# Specialist checks for EVM contracts

## Bridges

Identify the source of truth for accepted messages and the destinations they may affect. Review sender authentication, domain binding, finality and replay protection against the supplied spec. Reconcile minted or unlocked balances with escrow and pending obligations. Record chain configuration that is outside the supplied checkout.

## Governance

Map proposal creation, voting, queueing, execution, cancellation and emergency roles. Check vote snapshot timing, quorum, timelock enforcement and whether privilege changes pass through the expected approval path. Identify trust assumptions for guardians, multisigs and adapters.

## Wallet contracts

Map signing authorities, delegated privileges, nonce ownership, replay protection, recovery and upgrades. Check that signed intent binds the intended chain, contract and operation. Compare session or delegated permissions with the application’s documented capability boundaries.

## Token integrations

Record expected transfer and accounting semantics, decimal units, rebasing and fees, and whether transfers can invoke callbacks. Review behavior when a dependency reverts, returns unexpected data, or transfers a different amount. Report supported asset assumptions alongside any mitigation.

For each cited issue, identify the control or invariant, the scoped implementation, the conditions required for the issue to matter and a corrective control. Keep missing deployment and configuration evidence explicit.
