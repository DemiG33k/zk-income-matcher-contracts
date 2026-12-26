import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { AccountUpdate, Field, Mina, PrivateKey, UInt64 } from 'o1js';
import { IncomeMatcher, VerificationSuccessfulEvent } from './IncomeMatcher.js';
import { PublicKey as TestPublicKey, Signature as TestSignature } from 'o1js';
import {
  ATTESTATION_DOMAIN as TEST_ATTESTATION_DOMAIN,
  PrivateIncomeWitness as TestPrivateIncomeWitness,
} from './IncomeMatcher.js';

describe('IncomeMatcher Pickles SNARK proving (proofsEnabled: true)', () => {
  it('atomically deploys, initializes, proves, and verifies a valid SNARK proof', async () => {
    const Local = await Mina.LocalBlockchain({ proofsEnabled: true });
    Mina.setActiveInstance(Local);
    const [deployer, tenant] = Local.testAccounts;

    const oracleKey = PrivateKey.random();
    const monthlyIncome = UInt64.from(510025n); // £5,100.25
    const oracle = {
      publicKey: oracleKey.toPublicKey(),
      async attestFromOpenBanking(
        _accountId: string,
        tenantPublicKey: TestPublicKey,
        options: { timestampMs: bigint }
      ) {
        const timestamp = UInt64.from(options.timestampMs);
        const expiresAt = UInt64.from(options.timestampMs + 30n * 60n * 1000n);
        const nonce = Field.random();
        const oracleSignature = TestSignature.create(oracleKey, [
          TEST_ATTESTATION_DOMAIN,
          monthlyIncome.value,
          timestamp.value,
          expiresAt.value,
          nonce,
          ...tenantPublicKey.toFields(),
        ]);
        return new TestPrivateIncomeWitness({
          monthlyIncome,
          timestamp,
          expiresAt,
          nonce,
          oracleSignature,
        });
      },
    };

    const timestampMs = 1797624000000n;
    const attestation = await oracle.attestFromOpenBanking(
      'acc_proof_01',
      tenant,
      { timestampMs }
    );

    const zkAppKey = PrivateKey.random();
    const adminKey = PrivateKey.random();
    const zkApp = new IncomeMatcher(zkAppKey.toPublicKey());
    await IncomeMatcher.compile();

    const deployTx = await Mina.transaction(deployer, async () => {
      AccountUpdate.fundNewAccount(deployer);
      await zkApp.deploy();
      await zkApp.initialize(oracle.publicKey, adminKey.toPublicKey());
    });
    await deployTx.prove();
    await deployTx.sign([deployer.key, zkAppKey]).send();

    const minTimestamp = UInt64.from(timestampMs - 60_000n);
    const rentThreshold = UInt64.from(150000n); // £1,500.00
    const witness = (attestation);

    const tx = await Mina.transaction(tenant, async () => {
      await zkApp.verifyIncome(
        rentThreshold,
        UInt64.from(30n),
        Field(1042),
        minTimestamp,
        witness
      );
    });
    await tx.prove();
    await tx.sign([tenant.key]).send();

    const events = await zkApp.fetchEvents();
    assert.equal(events.length, 1);
    const ev = events[0].event.data as unknown as VerificationSuccessfulEvent;
    assert.deepEqual(ev.listingId, Field(1042));
    assert.equal(ev.tenantPublicKey.toBase58(), tenant.toBase58());
    assert.equal(ev.rentThreshold.toBigInt(), 150000n);
    assert.equal(ev.multiplierTenths.toBigInt(), 30n);
    assert.equal(ev.minTimestamp.toBigInt(), timestampMs - 60_000n);
    assert.equal(ev.oracleVersion.toBigInt(), 1n);
  });
});
