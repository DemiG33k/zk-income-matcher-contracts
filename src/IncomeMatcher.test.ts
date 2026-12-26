import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  AccountUpdate,
  Field,
  Mina,
  PrivateKey,
  PublicKey,
  Signature,
  UInt64,
  VerificationKey,
} from 'o1js';
import {
  ATTESTATION_DOMAIN,
  IncomeMatcher,
  PrivateIncomeWitness,
  ROTATION_DOMAIN,
  VerificationSuccessfulEvent,
} from './IncomeMatcher.js';
import { Signature as TestSignature } from 'o1js';
import {
  ATTESTATION_DOMAIN as TEST_ATTESTATION_DOMAIN,
  PrivateIncomeWitness as TestPrivateIncomeWitness,
} from './IncomeMatcher.js';

const TEST_NOW_MS = 1797624000000n; // 2026-12-18

const DEFAULT_TTL_MS = 30n * 60n * 1000n;

const TestOracleHelper = {
  toPrivateIncomeWitness(witness: TestPrivateIncomeWitness) {
    return witness;
  },
};

function createSalaryOracle(oracleKey: PrivateKey, salaryPounds: number) {
  const monthlyIncome = UInt64.from(BigInt(Math.round(salaryPounds * 100)));
  return {
    publicKey: oracleKey.toPublicKey(),
    async attestFromOpenBanking(
      _accountId: string,
      tenantPublicKey: PublicKey,
      options?: { timestampMs?: bigint; ttlMs?: bigint }
    ) {
      const timestampMs = options?.timestampMs ?? BigInt(Date.now());
      const timestamp = UInt64.from(timestampMs);
      const expiresAt = UInt64.from(timestampMs + (options?.ttlMs ?? DEFAULT_TTL_MS));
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
}

describe('IncomeMatcher circuit & security constraints', () => {
  async function setupContract(oraclePublicKey: PublicKey) {
    const Local = await Mina.LocalBlockchain({ proofsEnabled: false });
    Mina.setActiveInstance(Local);
    const [deployer, tenant, attacker] = Local.testAccounts;

    const zkAppKey = PrivateKey.random();
    const adminKey = PrivateKey.random();
    const zkApp = new IncomeMatcher(zkAppKey.toPublicKey());

    const deployTx = await Mina.transaction(deployer, async () => {
      AccountUpdate.fundNewAccount(deployer);
      await zkApp.deploy();
      await zkApp.initialize(oraclePublicKey, adminKey.toPublicKey());
    });
    await deployTx.prove();
    await deployTx.sign([deployer.key, zkAppKey]).send();

    return { deployer, tenant, attacker, adminKey, zkAppKey, zkApp };
  }

  it('succeeds at exact 3x rentThreshold in integer pence and emits full event data', async () => {
    const oracleKey = PrivateKey.random();
    const oracle = createSalaryOracle(oracleKey, 4501.5); // 450150 pence
    const { tenant, zkApp } = await setupContract(oracle.publicKey);

    const att = await oracle.attestFromOpenBanking('acc_1', tenant, {
      timestampMs: TEST_NOW_MS,
    });
    const witness = TestOracleHelper.toPrivateIncomeWitness(att);
    const rentThreshold = UInt64.from(150050n); // £1,500.50 -> 3x = 450150 pence
    const minTimestamp = UInt64.from(TEST_NOW_MS - 60_000n);

    const tx = await Mina.transaction(tenant, async () => {
      await zkApp.verifyIncome(rentThreshold, UInt64.from(30n), Field(7), minTimestamp, witness);
    });
    await tx.prove();
    await tx.sign([tenant.key]).send();

    const events = await zkApp.fetchEvents();
    assert.equal(events.length, 1);
    const ev = events[0].event.data as unknown as VerificationSuccessfulEvent;
    assert.deepEqual(ev.listingId, Field(7));
    assert.equal(ev.tenantPublicKey.toBase58(), tenant.toBase58());
    assert.equal(ev.rentThreshold.toBigInt(), 150050n);
    assert.equal(ev.multiplierTenths.toBigInt(), 30n);
    assert.equal(ev.minTimestamp.toBigInt(), TEST_NOW_MS - 60_000n);
    assert.equal(ev.oracleVersion.toBigInt(), 1n);
  });

  it('fails when monthlyIncome is 1 penny below 3x rentThreshold', async () => {
    const oracleKey = PrivateKey.random();
    const oracle = createSalaryOracle(oracleKey, 4501.49); // 450149 pence
    const { tenant, zkApp } = await setupContract(oracle.publicKey);

    const att = await oracle.attestFromOpenBanking('acc_1', tenant, {
      timestampMs: TEST_NOW_MS,
    });
    const witness = TestOracleHelper.toPrivateIncomeWitness(att);

    await assert.rejects(async () => {
      const tx = await Mina.transaction(tenant, async () => {
        await zkApp.verifyIncome(
          UInt64.from(150050n),
          UInt64.from(30n),
          Field(8),
          UInt64.from(0n),
          witness
        );
      });
      await tx.prove();
      await tx.sign([tenant.key]).send();
    }, /below required rent multiplier threshold/);
  });

  it('rejects zero rentThreshold and UInt64 overflow in rentThreshold * 3', async () => {
    const oracleKey = PrivateKey.random();
    const oracle = createSalaryOracle(oracleKey, 5000);
    const { tenant, zkApp } = await setupContract(oracle.publicKey);

    const att = await oracle.attestFromOpenBanking('acc_1', tenant, {
      timestampMs: TEST_NOW_MS,
    });
    const witness = TestOracleHelper.toPrivateIncomeWitness(att);

    await assert.rejects(async () => {
      const tx = await Mina.transaction(tenant, async () => {
        await zkApp.verifyIncome(
          UInt64.from(0n),
          UInt64.from(30n),
          Field(8),
          UInt64.from(0n),
          witness
        );
      });
      await tx.prove();
      await tx.sign([tenant.key]).send();
    }, /greater than zero/);

    await assert.rejects(async () => {
      const tx = await Mina.transaction(tenant, async () => {
        await zkApp.verifyIncome(
          UInt64.MAXINT(),
          UInt64.from(30n),
          Field(8),
          UInt64.from(0n),
          witness
        );
      });
      await tx.prove();
      await tx.sign([tenant.key]).send();
    });
  });

  it('fails if applicant alters monthlyIncome, timestamp, expiresAt, or nonce', async () => {
    const oracleKey = PrivateKey.random();
    const oracle = createSalaryOracle(oracleKey, 3000);
    const { tenant, zkApp } = await setupContract(oracle.publicKey);

    const att = await oracle.attestFromOpenBanking('acc_1', tenant, {
      timestampMs: TEST_NOW_MS,
    });
    const base = TestOracleHelper.toPrivateIncomeWitness(att);

    const variants = [
      new PrivateIncomeWitness({
        ...base,
        monthlyIncome: UInt64.from(600000n),
      }),
      new PrivateIncomeWitness({
        ...base,
        timestamp: base.timestamp.add(UInt64.from(1)),
      }),
      new PrivateIncomeWitness({
        ...base,
        expiresAt: base.expiresAt.add(UInt64.from(1)),
      }),
      new PrivateIncomeWitness({
        ...base,
        nonce: base.nonce.add(Field(1)),
      }),
    ];

    for (const tampered of variants) {
      await assert.rejects(async () => {
        const tx = await Mina.transaction(tenant, async () => {
          await zkApp.verifyIncome(
            UInt64.from(150000n),
            UInt64.from(30n),
            Field(9),
            UInt64.from(0n),
            tampered
          );
        });
        await tx.prove();
        await tx.sign([tenant.key]).send();
      }, /Invalid oracle signature/);
    }
  });

  it('fails if another tenant replays the oracle signature or rogue oracle signs', async () => {
    const oracleKey = PrivateKey.random();
    const trustedOracle = createSalaryOracle(oracleKey, 6000);
    const rogueOracle = createSalaryOracle(PrivateKey.random(), 9000);
    const { tenant, attacker, zkApp } = await setupContract(
      trustedOracle.publicKey
    );

    const att = await trustedOracle.attestFromOpenBanking('acc_1', tenant, {
      timestampMs: TEST_NOW_MS,
    });
    const witness = TestOracleHelper.toPrivateIncomeWitness(att);

    await assert.rejects(async () => {
      const tx = await Mina.transaction(attacker, async () => {
        await zkApp.verifyIncome(
          UInt64.from(150000n),
          UInt64.from(30n),
          Field(10),
          UInt64.from(0n),
          witness
        );
      });
      await tx.prove();
      await tx.sign([attacker.key]).send();
    }, /Invalid oracle signature/);

    const rogueAtt = await rogueOracle.attestFromOpenBanking('acc_1', tenant, {
      timestampMs: TEST_NOW_MS,
    });
    const rogueWitness = TestOracleHelper.toPrivateIncomeWitness(rogueAtt);

    await assert.rejects(async () => {
      const tx = await Mina.transaction(tenant, async () => {
        await zkApp.verifyIncome(
          UInt64.from(150000n),
          UInt64.from(30n),
          Field(11),
          UInt64.from(0n),
          rogueWitness
        );
      });
      await tx.prove();
      await tx.sign([tenant.key]).send();
    }, /Invalid oracle signature/);
  });

  it('rejects re-initialization, invalid domain separation, stale minTimestamp, and invalid validity window', async () => {
    const oracleKey = PrivateKey.random();
    const oracle = createSalaryOracle(oracleKey, 6000);
    const { deployer, tenant, adminKey, zkApp } = await setupContract(
      oracle.publicKey
    );

    await assert.rejects(async () => {
      const tx = await Mina.transaction(deployer, async () => {
        await zkApp.initialize(
          PrivateKey.random().toPublicKey(),
          adminKey.toPublicKey()
        );
      });
      await tx.prove();
      await tx.sign([deployer.key]).send();
    }, /Account_app_state_precondition_unsatisfied|already initialized/);

    const att = await oracle.attestFromOpenBanking('acc_1', tenant, {
      timestampMs: TEST_NOW_MS,
    });
    const witness = TestOracleHelper.toPrivateIncomeWitness(att);

    // Stale relative to required minTimestamp
    await assert.rejects(async () => {
      const tx = await Mina.transaction(tenant, async () => {
        await zkApp.verifyIncome(
          UInt64.from(150000n),
          UInt64.from(30n),
          Field(12),
          UInt64.from(TEST_NOW_MS + 1n),
          witness
        );
      });
      await tx.prove();
      await tx.sign([tenant.key]).send();
    }, /older than required minimum timestamp/);

    // Invalid validity window (expiresAt <= timestamp) even with valid oracle signature
    const badTs = UInt64.from(TEST_NOW_MS);
    const badIncome = UInt64.from(600000n);
    const badNonce = Field(42);
    const badSig = Signature.create(oracleKey, [
      ATTESTATION_DOMAIN,
      badIncome.value,
      badTs.value,
      badTs.value,
      badNonce,
      ...tenant.toFields(),
    ]);
    await assert.rejects(async () => {
      const tx = await Mina.transaction(tenant, async () => {
        await zkApp.verifyIncome(
          UInt64.from(150000n),
          UInt64.from(30n),
          Field(13),
          UInt64.from(0n),
          new PrivateIncomeWitness({
            monthlyIncome: badIncome,
            timestamp: badTs,
            expiresAt: badTs,
            nonce: badNonce,
            oracleSignature: badSig,
          })
        );
      });
      await tx.prove();
      await tx.sign([tenant.key]).send();
    }, /validity window/);

    // Wrong domain separator (missing ATTESTATION_DOMAIN)
    const wrongDomainSig = Signature.create(oracleKey, [
      ROTATION_DOMAIN,
      badIncome.value,
      badTs.value,
      UInt64.from(TEST_NOW_MS + 60_000n).value,
      badNonce,
      ...tenant.toFields(),
    ]);
    await assert.rejects(async () => {
      const tx = await Mina.transaction(tenant, async () => {
        await zkApp.verifyIncome(
          UInt64.from(150000n),
          UInt64.from(30n),
          Field(14),
          UInt64.from(0n),
          new PrivateIncomeWitness({
            monthlyIncome: badIncome,
            timestamp: badTs,
            expiresAt: UInt64.from(TEST_NOW_MS + 60_000n),
            nonce: badNonce,
            oracleSignature: wrongDomainSig,
          })
        );
      });
      await tx.prove();
      await tx.sign([tenant.key]).send();
    }, /Invalid oracle signature/);
  });

  it('supports admin-signed oracle rotation, increments oracleVersion, blocks replay, and locks verificationKey', async () => {
    const oracle1Key = PrivateKey.random();
    const oracle2Key = PrivateKey.random();
    const oracle1 = createSalaryOracle(oracle1Key, 5000);
    const oracle2 = createSalaryOracle(oracle2Key, 5000);
    const { deployer, tenant, attacker, adminKey, zkAppKey, zkApp } =
      await setupContract(oracle1.publicKey);

    // Wrong signer rejected
    const badAdminSig = Signature.create(attacker.key, [
      ROTATION_DOMAIN,
      ...oracle2.publicKey.toFields(),
      UInt64.from(1).value,
      ...zkApp.address.toFields(),
    ]);
    await assert.rejects(async () => {
      const tx = await Mina.transaction(deployer, async () => {
        await zkApp.rotateOracle(oracle2.publicKey, badAdminSig);
      });
      await tx.prove();
      await tx.sign([deployer.key]).send();
    }, /Invalid admin signature/);

    // Valid admin rotation from version 1 -> 2
    const validAdminSig = Signature.create(adminKey, [
      ROTATION_DOMAIN,
      ...oracle2.publicKey.toFields(),
      UInt64.from(1).value,
      ...zkApp.address.toFields(),
    ]);
    const rotTx = await Mina.transaction(deployer, async () => {
      await zkApp.rotateOracle(oracle2.publicKey, validAdminSig);
    });
    await rotTx.prove();
    await rotTx.sign([deployer.key]).send();

    assert.equal(
      zkApp.oraclePublicKey.get().toBase58(),
      oracle2.publicKey.toBase58()
    );
    assert.equal(zkApp.oracleVersion.get().toBigInt(), 2n);

    // Replay of version-1 admin signature rejected
    await assert.rejects(async () => {
      const tx = await Mina.transaction(deployer, async () => {
        await zkApp.rotateOracle(oracle2.publicKey, validAdminSig);
      });
      await tx.prove();
      await tx.sign([deployer.key]).send();
    }, /Invalid admin signature/);

    // Old oracle1 attestation rejected
    const oldAtt = await oracle1.attestFromOpenBanking('acc_1', tenant, {
      timestampMs: TEST_NOW_MS,
    });
    await assert.rejects(async () => {
      const tx = await Mina.transaction(tenant, async () => {
        await zkApp.verifyIncome(
          UInt64.from(150000n),
          UInt64.from(30n),
          Field(20),
          UInt64.from(0n),
          TestOracleHelper.toPrivateIncomeWitness(oldAtt)
        );
      });
      await tx.prove();
      await tx.sign([tenant.key]).send();
    }, /Invalid oracle signature/);

    // New oracle2 attestation accepted and emits oracleVersion = 2
    const newAtt = await oracle2.attestFromOpenBanking('acc_1', tenant, {
      timestampMs: TEST_NOW_MS,
    });
    const okTx = await Mina.transaction(tenant, async () => {
      await zkApp.verifyIncome(
        UInt64.from(150000n),
        UInt64.from(30n),
        Field(21),
        UInt64.from(0n),
        TestOracleHelper.toPrivateIncomeWitness(newAtt)
      );
    });
    await okTx.prove();
    await okTx.sign([tenant.key]).send();

    const events = await zkApp.fetchEvents();
    assert.equal(events.length, 1);
    const ev = events[0].event.data as unknown as VerificationSuccessfulEvent;
    assert.equal(ev.oracleVersion.toBigInt(), 2n);

    // zkApp private key cannot replace verificationKey (locked in deploy())
    await assert.rejects(async () => {
      const tx = await Mina.transaction(deployer, async () => {
        const update = AccountUpdate.createSigned(zkApp.address);
        update.account.verificationKey.set(await VerificationKey.dummy());
      });
      await tx.sign([deployer.key, zkAppKey]).send();
    }, /verificationKey|permission|impossible|cannot update/i);
  });

  it('supports 2.5x boundary in integer pence and rejects 1 penny below or out-of-range multipliers', async () => {
    const oracleKey = PrivateKey.random();
    const oracle = createSalaryOracle(oracleKey, 3750.0); // 375000 pence = exact 2.5x of £1,500.00
    const { tenant, zkApp } = await setupContract(oracle.publicKey);

    const att = await oracle.attestFromOpenBanking('acc_1', tenant, {
      timestampMs: TEST_NOW_MS,
    });
    const witness = TestOracleHelper.toPrivateIncomeWitness(att);
    const rentThreshold = UInt64.from(150000n); // £1,500.00
    const minTimestamp = UInt64.from(TEST_NOW_MS - 60_000n);

    // Exact 2.5x passes and emits multiplierTenths = 25
    const okTx = await Mina.transaction(tenant, async () => {
      await zkApp.verifyIncome(
        rentThreshold,
        UInt64.from(25n),
        Field(250),
        minTimestamp,
        witness
      );
    });
    await okTx.prove();
    await okTx.sign([tenant.key]).send();

    const events = await zkApp.fetchEvents();
    assert.equal(events.length, 1);
    const ev = events[0].event.data as unknown as VerificationSuccessfulEvent;
    assert.equal(ev.multiplierTenths.toBigInt(), 25n);
    assert.equal(ev.rentThreshold.toBigInt(), 150000n);

    // 1 penny above £1,500.00 -> 2.5x requires 375002.5 pence (> 375000)
    await assert.rejects(async () => {
      const tx = await Mina.transaction(tenant, async () => {
        await zkApp.verifyIncome(
          UInt64.from(150001n),
          UInt64.from(25n),
          Field(251),
          minTimestamp,
          witness
        );
      });
      await tx.prove();
      await tx.sign([tenant.key]).send();
    }, /below required rent multiplier threshold/);

    // Below minimum multiplier (< 10 tenths / 1.0x)
    await assert.rejects(async () => {
      const tx = await Mina.transaction(tenant, async () => {
        await zkApp.verifyIncome(
          rentThreshold,
          UInt64.from(9n),
          Field(252),
          minTimestamp,
          witness
        );
      });
      await tx.prove();
      await tx.sign([tenant.key]).send();
    }, /at least 1.0x/);

    // Above maximum multiplier (> 100 tenths / 10.0x)
    await assert.rejects(async () => {
      const tx = await Mina.transaction(tenant, async () => {
        await zkApp.verifyIncome(
          rentThreshold,
          UInt64.from(101n),
          Field(253),
          minTimestamp,
          witness
        );
      });
      await tx.prove();
      await tx.sign([tenant.key]).send();
    }, /at most 10.0x/);
  });
});
