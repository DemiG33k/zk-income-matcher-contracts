# zk-income-matcher-contracts

Public Mina Protocol zkApp smart contract for **zk-income-matcher**. This repository contains the verifiable zero-knowledge trust layer only; the Open Banking oracle server, relayer, billing, and frontend live in a separate private repository.

## Deployed Contract Details

* **o1js version:** `3.1.0` (pinned exactly for reproducible verification keys)
* **Network:** `devnet`
* **zkApp address:** `B62qo5SyjoCp8x2v8ybKTX3JA2vApobW6Awnqq7oL4FFkpAQS8NAGWk`
* **Oracle public key:** `B62qqzcSYsiHuZ2NaExDKGvDrUPTQNoawG4JzuQMzWkXMh6SLFV1uWa`
* **Min oracle version:** `1`
* **Deployed at:** `2026-12-22T20:01:55.118Z`
* **Verification key hash:** `10889951424788390199519229884086319871716725793544279850391272091185877844075`
* **GraphQL endpoint:** `https://mina-devnet-graphql.aurowallet.com/graphql`
* **Archive endpoint:** `https://mina-devnet-archive.aurowallet.com/graphql`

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
