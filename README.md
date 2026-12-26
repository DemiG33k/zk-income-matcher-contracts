# zk-income-matcher-contracts

Public Mina Protocol zkApp smart contract for **zk-income-matcher**. This repository contains the verifiable zero-knowledge trust layer only; the Open Banking oracle server, relayer, billing/credits store, Nginx/Docker deployment, and frontend live in the private `zk-income-matcher` repository.

## Release & Contract Sync

- **Tag:** `v0.1.0`
- **o1js version:** `3.1.0` (pinned for reproducible verification keys)
- **Network:** `devnet`
- **zkApp address:** `B62qo5SyjoCp8x2v8ybKTX3JA2vApobW6Awnqq7oL4FFkpAQS8NAGWk`
- **Oracle public key:** `B62qqzcSYsiHuZ2NaExDKGvDrUPTQNoawG4JzuQMzWkXMh6SLFV1uWa`
- **Min oracle version:** `1`
- **Verification key hash:** `10889951424788390199519229884086319871716725793544279850391272091185877844075`
- **GraphQL endpoint:** `https://mina-devnet-graphql.aurowallet.com/graphql`
- **Archive endpoint:** `https://mina-devnet-archive.aurowallet.com/graphql`

Note: `build/` is gitignored here, and `o1js` version alignment matters when syncing `IncomeMatcher.ts` into the private app (avoiding duplicate nested `o1js` instances).

## What `verifyIncome` Proves

1. The transaction sender signed for `tenantPublicKey`.
2. The pinned on-chain oracle public key signed `[ATTESTATION_DOMAIN, monthlyIncome, timestamp, expiresAt, nonce, ...tenantPublicKey.toFields()]`.
3. `timestamp >= minTimestamp` and `expiresAt > timestamp`.
4. `monthlyIncome * 10 >= rentThreshold * multiplierTenths` using exact `UInt64` integer pence math (`1.0x`–`10.0x`).

No bank account details, balances, or exact salary figures ever go on-chain.

## Build & Verify

```bash
npm install
npm run build
node --test build/IncomeMatcher.test.js        # fast circuit & constraint tests
node --test build/IncomeMatcher.proof.test.js  # full Pickles SNARK proving test
npm run vk                                     # reproduce verification key hash
```
