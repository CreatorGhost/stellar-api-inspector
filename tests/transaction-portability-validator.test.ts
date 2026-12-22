import {
  Account,
  Address,
  Asset,
  Keypair,
  Networks,
  Operation,
  SorobanDataBuilder,
  StrKey,
  TransactionBuilder,
  xdr,
} from '@stellar/stellar-sdk';
import { validateTransactionPortability } from '../src/services/transaction-portability-validator';
import { formatTransactionPortabilityReport } from '../src/output/transaction-portability-report';
import { parseAccountSnapshots } from '../src/cli/commands/transaction-portability';

const signer = Keypair.random();
const dest = Keypair.random().publicKey();
const issuer = Keypair.random().publicKey();
const AT = new Date('2026-06-01T00:00:00Z');
const AT_S = Math.floor(AT.getTime() / 1000);

interface BuildOpts {
  passphrase?: string;
  sign?: boolean;
  seq?: string;
  fee?: string;
  timebounds?: { minTime: number; maxTime: number };
  asset?: Asset;
}

function build(opts: BuildOpts = {}): string {
  const builder = new TransactionBuilder(new Account(signer.publicKey(), opts.seq ?? '41'), {
    fee: opts.fee ?? '100',
    networkPassphrase: opts.passphrase ?? Networks.TESTNET,
    timebounds: opts.timebounds,
  }).addOperation(
    Operation.payment({ destination: dest, asset: opts.asset ?? Asset.native(), amount: '1' }),
  );
  if (!opts.timebounds) builder.setTimeout(0);
  const tx = builder.build();
  if (opts.sign ?? true) tx.sign(signer);
  return tx.toXDR();
}

function sorobanTx(): string {
  const contractId = StrKey.encodeContract(Buffer.alloc(32, 7));
  const contract = new Address(contractId);
  const footprintKey = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: contract.toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent(),
    }),
  );
  const sorobanData = new SorobanDataBuilder()
    .setReadOnly([footprintKey])
    .setResourceFee('5000')
    .build();
  const auth = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
      new xdr.SorobanAddressCredentials({
        address: new Address(signer.publicKey()).toScAddress(),
        nonce: xdr.Int64.fromString('1'),
        signatureExpirationLedger: 100,
        signature: xdr.ScVal.scvVoid(),
      }),
    ),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: contract.toScAddress(),
          functionName: 'hello',
          args: [],
        }),
      ),
      subInvocations: [],
    }),
  });
  const tx = new TransactionBuilder(new Account(signer.publicKey(), '41'), {
    fee: '6000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.invokeHostFunction({
        func: xdr.HostFunction.hostFunctionTypeInvokeContract(
          new xdr.InvokeContractArgs({
            contractAddress: contract.toScAddress(),
            functionName: 'hello',
            args: [],
          }),
        ),
        auth: [auth],
      }),
    )
    .setSorobanData(sorobanData)
    .setTimeout(0)
    .build();
  tx.sign(signer);
  return tx.toXDR();
}

const check = (report: ReturnType<typeof validateTransactionPortability>, property: string) =>
  report.checks.find((c) => c.property === property);

describe('validateTransactionPortability', () => {
  it('requires explicit source and target networks', () => {
    const env = build();
    expect(
      validateTransactionPortability(env, { sourceNetwork: '', targetNetwork: 'public' }).status,
    ).toBe('failed');
    const r = validateTransactionPortability(env, { sourceNetwork: 'testnet', targetNetwork: ' ' });
    expect(r.status).toBe('failed');
    expect(r.findings[0]).toContain('target network');
  });

  it('rejects malformed envelopes before analysis', () => {
    const r = validateTransactionPortability('not-xdr', {
      sourceNetwork: 'testnet',
      targetNetwork: 'public',
    });
    expect(r.status).toBe('failed');
    expect(r.findings[0]).toContain('Malformed');
    expect(
      validateTransactionPortability('', { sourceNetwork: 'testnet', targetNetwork: 'public' })
        .status,
    ).toBe('failed');
  });

  it('treats identical source and target networks as portable', () => {
    const r = validateTransactionPortability(build(), {
      sourceNetwork: 'testnet',
      targetNetwork: Networks.TESTNET,
      knownSigners: [signer.publicKey()],
      targetAccounts: [{ accountId: signer.publicKey(), sequence: '41' }],
      evaluationTime: AT,
    });
    expect(r.samePassphrase).toBe(true);
    expect(r.source?.transactionHash).toBe(r.target?.transactionHash);
    expect(check(r, 'signatures')?.classification).toBe('portable');
    expect(r.status).toBe('portable');
  });

  it('identifies passphrase differences and never treats signatures as valid on the target', () => {
    const r = validateTransactionPortability(build(), {
      sourceNetwork: 'testnet',
      targetNetwork: 'public',
      knownSigners: [signer.publicKey()],
      evaluationTime: AT,
    });
    expect(r.samePassphrase).toBe(false);
    expect(r.source?.knownNetwork).toBe('testnet');
    expect(r.target?.knownNetwork).toBe('public');
    expect(r.source?.networkId).not.toBe(r.target?.networkId);
    expect(check(r, 'network_passphrase')?.classification).toBe('requires_reconstruction');
    expect(check(r, 'transaction_hash')?.classification).toBe('requires_reconstruction');
    const sig = check(r, 'signatures');
    expect(sig?.classification).toBe('requires_reconstruction');
    expect(sig?.detail).toContain('1 verified on source, 0 verified on target');
    expect(r.status).toBe('requires_reconstruction');
  });

  it('flags signatures that do not match the declared source network', () => {
    const r = validateTransactionPortability(build({ passphrase: Networks.PUBLIC }), {
      sourceNetwork: 'testnet',
      targetNetwork: 'futurenet',
      knownSigners: [signer.publicKey()],
      evaluationTime: AT,
    });
    expect(r.findings.join(' ')).toContain('do not verify against the source network');
  });

  it('treats unsigned envelopes as having nothing to carry over', () => {
    const r = validateTransactionPortability(build({ sign: false }), {
      sourceNetwork: 'testnet',
      targetNetwork: 'public',
      evaluationTime: AT,
    });
    expect(check(r, 'signatures')?.classification).toBe('portable');
  });

  it('evaluates sequence assumptions with supplied account snapshots', () => {
    const base = { sourceNetwork: 'testnet', targetNetwork: 'public', evaluationTime: AT };
    const env = build({ seq: '41' }); // transaction sequence 42
    expect(
      check(validateTransactionPortability(env, base), 'sequence_number')?.classification,
    ).toBe('unverifiable');
    const match = validateTransactionPortability(env, {
      ...base,
      targetAccounts: [{ accountId: signer.publicKey(), sequence: '41' }],
    });
    expect(check(match, 'sequence_number')?.classification).toBe('portable');
    const stale = validateTransactionPortability(env, {
      ...base,
      targetAccounts: [{ accountId: signer.publicKey(), sequence: '99' }],
    });
    const seq = check(stale, 'sequence_number');
    expect(seq?.classification).toBe('requires_reconstruction');
    expect(seq?.detail).toContain('100');
  });

  it('checks time bounds against the evaluation time', () => {
    const opts = { sourceNetwork: 'testnet', targetNetwork: 'testnet', evaluationTime: AT };
    const expired = validateTransactionPortability(
      build({ timebounds: { minTime: 0, maxTime: AT_S - 60 } }),
      opts,
    );
    expect(check(expired, 'time_bounds')?.classification).toBe('requires_reconstruction');
    const open = validateTransactionPortability(
      build({ timebounds: { minTime: 0, maxTime: AT_S + 60 } }),
      opts,
    );
    expect(check(open, 'time_bounds')?.classification).toBe('portable');
    const future = validateTransactionPortability(
      build({ timebounds: { minTime: AT_S + 60, maxTime: 0 } }),
      opts,
    );
    expect(check(future, 'time_bounds')?.detail).toContain('not valid before');
    const none = validateTransactionPortability(build(), opts);
    expect(check(none, 'time_bounds')?.detail).toContain('no upper limit');
  });

  it('flags fees below the target minimum', () => {
    const r = validateTransactionPortability(build({ fee: '100' }), {
      sourceNetwork: 'testnet',
      targetNetwork: 'public',
      targetMinBaseFee: 200,
      evaluationTime: AT,
    });
    expect(check(r, 'fee')?.classification).toBe('requires_reconstruction');
  });

  it('reports issued asset references as unverifiable across networks', () => {
    const r = validateTransactionPortability(build({ asset: new Asset('USDC', issuer) }), {
      sourceNetwork: 'testnet',
      targetNetwork: 'public',
      evaluationTime: AT,
    });
    expect(check(r, 'asset_references')?.detail).toContain('USDC');
  });

  it('reports Soroban footprint, resources and auth as network-bound', () => {
    const r = validateTransactionPortability(sorobanTx(), {
      sourceNetwork: 'testnet',
      targetNetwork: 'public',
      evaluationTime: AT,
    });
    expect(check(r, 'soroban_footprint')?.classification).toBe('requires_reconstruction');
    expect(check(r, 'soroban_footprint')?.detail).toContain('derived from the network ID');
    expect(check(r, 'soroban_resources')?.detail).toContain('5000');
    expect(check(r, 'soroban_authorization')?.classification).toBe('requires_reconstruction');
  });

  it('handles fee-bump envelopes', () => {
    const inner = TransactionBuilder.fromXDR(build(), Networks.TESTNET);
    const feeSource = Keypair.random();
    const bump = TransactionBuilder.buildFeeBumpTransaction(
      feeSource,
      '200',
      inner as Parameters<typeof TransactionBuilder.buildFeeBumpTransaction>[2],
      Networks.TESTNET,
    );
    bump.sign(feeSource);
    const r = validateTransactionPortability(bump.toXDR(), {
      sourceNetwork: 'testnet',
      targetNetwork: 'public',
      knownSigners: [signer.publicKey(), feeSource.publicKey()],
      evaluationTime: AT,
    });
    expect(r.envelopeType).toBe('fee_bump');
    expect(check(r, 'signatures')?.detail).toContain('2 existing signature(s)');
  });

  it('notes custom passphrases', () => {
    const r = validateTransactionPortability(build(), {
      sourceNetwork: 'testnet',
      targetNetwork: 'My Private Network ; 2026',
      evaluationTime: AT,
    });
    expect(r.target?.knownNetwork).toBe('custom');
    expect(r.findings.join(' ')).toContain('custom network passphrase');
  });

  it('leaves the original XDR unchanged', () => {
    const env = build();
    const copy = String(env);
    validateTransactionPortability(env, { sourceNetwork: 'testnet', targetNetwork: 'public' });
    expect(env).toBe(copy);
    expect(TransactionBuilder.fromXDR(env, Networks.TESTNET).toXDR()).toBe(copy);
  });

  it('produces JSON-serialisable and human-readable reports', () => {
    const r = validateTransactionPortability(build(), {
      sourceNetwork: 'testnet',
      targetNetwork: 'public',
      evaluationTime: AT,
    });
    const json = JSON.parse(JSON.stringify(r));
    expect(json.readOnly).toBe(true);
    expect(json.schemaVersion).toBe(1);
    const text = formatTransactionPortabilityReport(r);
    expect(text).toContain('Transaction Portability Assessment');
    expect(text).toContain('network_passphrase');
    expect(text).toContain('nothing was rewritten, signed, or submitted');
  });
});

describe('parseAccountSnapshots', () => {
  it('accepts arrays and single Horizon records', () => {
    expect(parseAccountSnapshots([{ accountId: 'GA', sequence: 5 }])).toEqual([
      { accountId: 'GA', sequence: '5' },
    ]);
    expect(parseAccountSnapshots({ id: 'GB', sequence: '7' })).toEqual([
      { accountId: 'GB', sequence: '7' },
    ]);
    expect(() => parseAccountSnapshots([{ sequence: '1' }])).toThrow('accountId');
  });
});
