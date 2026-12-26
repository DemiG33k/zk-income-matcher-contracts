import {
  Bool,
  DeployArgs,
  Field,
  Group,
  Permissions,
  Provable,
  PublicKey,
  Signature,
  SmartContract,
  State,
  Struct,
  UInt64,
  method,
  state,
} from 'o1js';

export const ATTESTATION_DOMAIN = Field(1);
export const ROTATION_DOMAIN = Field(2);

export class PrivateIncomeWitness extends Struct({
  monthlyIncome: UInt64, // Integer pence (e.g. £2,500.50 = 250050)
  timestamp: UInt64, // Unix epoch ms when oracle issued the attestation
  expiresAt: UInt64, // Unix epoch ms upper bound set by oracle
  nonce: Field, // Unique per-attestation nonce
  oracleSignature: Signature,
}) {}

export class VerificationSuccessfulEvent extends Struct({
  listingId: Field,
  tenantPublicKey: PublicKey,
  rentThreshold: UInt64, // Integer pence
  multiplierTenths: UInt64, // e.g. 30 = 3.0x, 25 = 2.5x (range 10..100)
  minTimestamp: UInt64, // Unix epoch ms lower bound checked in circuit
  oracleVersion: UInt64, // Active oracle key generation at proof time
}) {}

export class IncomeMatcher extends SmartContract {
  @state(PublicKey) oraclePublicKey = State<PublicKey>();
  @state(PublicKey) adminPublicKey = State<PublicKey>();
  @state(UInt64) oracleVersion = State<UInt64>();

  events = {
    VerificationSuccessful: VerificationSuccessfulEvent,
  };

  async deploy(args?: DeployArgs) {
    await super.deploy(args);
    this.account.permissions.set({
      ...Permissions.default(),
      editState: Permissions.proof(),
      send: Permissions.proof(),
      setVerificationKey:
        Permissions.VerificationKey.impossibleDuringCurrentVersion(),
      setPermissions: Permissions.impossible(),
      setDelegate: Permissions.impossible(),
      setZkappUri: Permissions.impossible(),
      setTokenSymbol: Permissions.impossible(),
      setVotingFor: Permissions.impossible(),
      setTiming: Permissions.impossible(),
    });
  }

  /**
   * One-time initialization executed atomically inside the deploy transaction
   * (same Mina.transaction as deploy()) to prevent front-running.
   */
  @method async initialize(
    initialOraclePublicKey: PublicKey,
    initialAdminPublicKey: PublicKey
  ) {
    // Use pure preconditions (requireEquals) instead of getAndRequireEquals()
    // so initialize() can run atomically in the same tx as deploy() before
    // the account exists in the ledger.
    this.account.provedState.requireEquals(Bool(false));
    this.oraclePublicKey.requireEquals(PublicKey.empty());
    this.adminPublicKey.requireEquals(PublicKey.empty());
    this.oracleVersion.requireEquals(UInt64.from(0));

    initialOraclePublicKey
      .equals(PublicKey.empty())
      .assertFalse('Oracle public key cannot be empty');
    initialAdminPublicKey
      .equals(PublicKey.empty())
      .assertFalse('Admin public key cannot be empty');

    this.oraclePublicKey.set(initialOraclePublicKey);
    this.adminPublicKey.set(initialAdminPublicKey);
    this.oracleVersion.set(UInt64.from(1));
  }

  /**
   * Rotates the trusted oracle key using a domain-separated signature from
   * adminPublicKey bound to the current oracleVersion and contract address.
   */
  @method async rotateOracle(
    newOraclePublicKey: PublicKey,
    adminSignature: Signature
  ) {
    const currentAdmin = this.adminPublicKey.getAndRequireEquals();
    const isAdminEmpty = currentAdmin.equals(PublicKey.empty());
    isAdminEmpty.assertFalse('Admin public key is not configured');
    const safeAdminKey = Provable.if(
      isAdminEmpty,
      PublicKey.fromGroup(Group.generator),
      currentAdmin
    );

    const currentVersion = this.oracleVersion.getAndRequireEquals();
    newOraclePublicKey
      .equals(PublicKey.empty())
      .assertFalse('New oracle public key cannot be empty');

    const isValidAdminSig = adminSignature.verify(safeAdminKey, [
      ROTATION_DOMAIN,
      ...newOraclePublicKey.toFields(),
      currentVersion.value,
      ...this.address.toFields(),
    ]);
    isValidAdminSig.assertTrue('Invalid admin signature for oracle rotation');

    this.oraclePublicKey.set(newOraclePublicKey);
    this.oracleVersion.set(currentVersion.add(UInt64.from(1)));
  }

  /**
   * Proves in zero knowledge that:
   * 1. The transaction sender owns tenantPublicKey.
   * 2. The pinned oracle signed (ATTESTATION_DOMAIN, monthlyIncome, timestamp, expiresAt, nonce, tenantPublicKey).
   * 3. timestamp >= minTimestamp and expiresAt > timestamp.
   * 4. monthlyIncome * 10 >= rentThreshold * multiplierTenths (UInt64 exact math, 1.0x–10.0x).
   */
  @method async verifyIncome(
    rentThreshold: UInt64,
    multiplierTenths: UInt64,
    listingId: Field,
    minTimestamp: UInt64,
    witness: PrivateIncomeWitness
  ) {
    const trustedOracle = this.oraclePublicKey.getAndRequireEquals();
    const isOracleEmpty = trustedOracle.equals(PublicKey.empty());
    isOracleEmpty.assertFalse('Trusted oracle public key is not configured');
    const safeOracleKey = Provable.if(
      isOracleEmpty,
      PublicKey.fromGroup(Group.generator),
      trustedOracle
    );

    const oracleVersion = this.oracleVersion.getAndRequireEquals();
    const sender = this.sender.getAndRequireSignature();

    rentThreshold.assertGreaterThan(
      UInt64.from(0),
      'Rent threshold must be greater than zero'
    );
    multiplierTenths.assertGreaterThanOrEqual(
      UInt64.from(10),
      'Rent multiplier must be at least 1.0x (10 tenths)'
    );
    multiplierTenths.assertLessThanOrEqual(
      UInt64.from(100),
      'Rent multiplier must be at most 10.0x (100 tenths)'
    );

    const isValidSignature = witness.oracleSignature.verify(safeOracleKey, [
      ATTESTATION_DOMAIN,
      witness.monthlyIncome.value,
      witness.timestamp.value,
      witness.expiresAt.value,
      witness.nonce,
      ...sender.toFields(),
    ]);
    isValidSignature.assertTrue('Invalid oracle signature');

    witness.expiresAt.assertGreaterThan(
      witness.timestamp,
      'Invalid attestation validity window'
    );
    witness.timestamp.assertGreaterThanOrEqual(
      minTimestamp,
      'Income attestation is older than required minimum timestamp'
    );

    const scaledIncome = witness.monthlyIncome.mul(UInt64.from(10));
    const requiredScaledIncome = rentThreshold.mul(multiplierTenths);
    scaledIncome.assertGreaterThanOrEqual(
      requiredScaledIncome,
      'Monthly income is below required rent multiplier threshold'
    );

    this.emitEvent(
      'VerificationSuccessful',
      new VerificationSuccessfulEvent({
        listingId,
        tenantPublicKey: sender,
        rentThreshold,
        multiplierTenths,
        minTimestamp,
        oracleVersion,
      })
    );
  }
}
