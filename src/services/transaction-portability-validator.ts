/**
 * ISSUE-387: Multi-Network Transaction Portability Validator.
 *
 * Evaluates whether a transaction envelope created for one Stellar network can
 * be interpreted and prepared for another network. The analysis is offline and
 * read-only: the envelope is never rewritten, signed, or submitted.
 */

import {
  Asset,
  FeeBumpTransaction,
  Networks,
  Transaction,
  TransactionBuilder,
  hash,
  xdr,
} from '@stellar/stellar-sdk';
import { resolveNetworkPassphrase, verifyTransactionSignatures } from './signature-verifier';

export const PORTABILITY_SCHEMA_VERSION = 1;

/** Minimum base fee (stroops per operation) on the standard Stellar networks. */
export const DEFAULT_MIN_BASE_FEE = 100;

export type PortabilityClassification = 'portable' | 'requires_reconstruction' | 'unverifiable';

export type PortabilityStatus = 'portable' | 'requires_reconstruction' | 'inconclusive' | 'failed';

export interface PortabilityCheck {
  /** Stable machine-readable identifier of the inspected property. */
  property: string;
  classification: PortabilityClassification;
  /** Short explanation of why the property received this classification. */
  detail: string;
  /** Suggested next step for the developer, when one applies. */
  action?: string;
}

export interface NetworkContext {
  /** Network label or passphrase exactly as supplied. */
  requested: string;
  networkPassphrase: string;
  /** Well-known network name, or "custom" for an unrecognised passphrase. */
  knownNetwork: string;
  /** SHA-256 of the passphrase, hex-encoded (the network ID). */
  networkId: string;
  /** Transaction hash derived for this network context. */
  transactionHash: string;
}

/** Optional account snapshot from the target network (e.g. saved Horizon output). */
export interface TargetAccountSnapshot {
  accountId: string;
  /** Current sequence number of the account on the target network. */
  sequence: string;
}

export interface PortabilityOptions {
  /** Source network alias or passphrase. Required. */
  sourceNetwork: string;
  /** Target network alias or passphrase. Required. */
  targetNetwork: string;
  /** Known signer public keys used to verify signature hints. */
  knownSigners?: string[];
  /** Account snapshots taken on the target network. */
  targetAccounts?: TargetAccountSnapshot[];
  /** Clock used to evaluate time bounds on the target network (defaults to now). */
  evaluationTime?: Date;
  /** Minimum base fee per operation on the target network (stroops). */
  targetMinBaseFee?: number;
}

export interface PortabilityReport {
  schemaVersion: number;
  status: PortabilityStatus;
  envelopeType: 'transaction' | 'fee_bump' | null;
  source: NetworkContext | null;
  target: NetworkContext | null;
  samePassphrase: boolean;
  operationCount: number;
  checks: PortabilityCheck[];
  summary: Record<PortabilityClassification, number>;
  findings: string[];
  limitations: string[];
  evaluationTime: string;
  /** Always true: the envelope is never modified, signed, or submitted. */
  readOnly: true;
}

const KNOWN_NETWORKS: Record<string, string> = {
  [Networks.PUBLIC]: 'public',
  [Networks.TESTNET]: 'testnet',
  [Networks.FUTURENET]: 'futurenet',
  [Networks.STANDALONE]: 'standalone',
};

export const PORTABILITY_LIMITATIONS = [
  'Analysis is offline: account existence, balances, trustlines, signer weights, and thresholds on the target network are not queried.',
  'A "portable" property is not a guarantee that the transaction will be accepted on the target network.',
  'Signatures, Soroban authorization entries, and contract IDs are bound to the network ID and must be recreated on the target network.',
  'This command never rewrites, signs, or submits the supplied transaction.',
];

function failure(message: string, evaluationTime: Date): PortabilityReport {
  return {
    schemaVersion: PORTABILITY_SCHEMA_VERSION,
    status: 'failed',
    envelopeType: null,
    source: null,
    target: null,
    samePassphrase: false,
    operationCount: 0,
    checks: [],
    summary: { portable: 0, requires_reconstruction: 0, unverifiable: 0 },
    findings: [message],
    limitations: PORTABILITY_LIMITATIONS,
    evaluationTime: evaluationTime.toISOString(),
    readOnly: true,
  };
}

function networkContext(requested: string, passphrase: string, txHash: string): NetworkContext {
  return {
    requested,
    networkPassphrase: passphrase,
    knownNetwork: KNOWN_NETWORKS[passphrase] ?? 'custom',
    networkId: hash(Buffer.from(passphrase)).toString('hex'),
    transactionHash: txHash,
  };
}

function collectAssets(ops: Transaction['operations']): Asset[] {
  const assets: Asset[] = [];
  const add = (value: unknown) => {
    if (value instanceof Asset && !value.isNative()) assets.push(value);
  };
  for (const op of ops) {
    const record = op as unknown as Record<string, unknown>;
    for (const key of ['asset', 'sendAsset', 'destAsset', 'selling', 'buying', 'line']) {
      add(record[key]);
    }
    if (Array.isArray(record.path)) record.path.forEach(add);
  }
  const unique = new Map<string, Asset>();
  for (const a of assets) unique.set(`${a.getCode()}:${a.getIssuer()}`, a);
  return [...unique.values()];
}

function signatureCheck(
  envelopeXdr: string,
  source: string,
  target: string,
  samePassphrase: boolean,
  knownSigners: string[],
  findings: string[],
): PortabilityCheck {
  const onSource = verifyTransactionSignatures(envelopeXdr, source, knownSigners).result;
  const onTarget = verifyTransactionSignatures(envelopeXdr, target, knownSigners).result;
  if (!onSource || !onTarget) {
    return {
      property: 'signatures',
      classification: 'unverifiable',
      detail: 'Signatures could not be decoded for verification.',
    };
  }
  const all = [...onSource.signatures, ...onSource.innerSignatures];
  if (all.length === 0) {
    return {
      property: 'signatures',
      classification: 'portable',
      detail: 'Envelope carries no signatures; nothing network-specific to carry over.',
      action: 'Sign the transaction for the target network before submission.',
    };
  }

  if (onSource.invalidCount > 0) {
    findings.push(
      `${onSource.invalidCount} signature(s) do not verify against the source network hash; the selected source network may not be the one the envelope was signed for.`,
    );
  }
  const targetValid = onTarget.validCount;

  if (samePassphrase) {
    const verified = onSource.validCount;
    const unknown = onSource.unknownCount;
    return {
      property: 'signatures',
      classification: unknown > 0 && verified === 0 ? 'unverifiable' : 'portable',
      detail:
        `Source and target share the network passphrase, so the ${all.length} signature(s) sign the same hash ` +
        `(${verified} verified, ${onSource.invalidCount} invalid, ${unknown} without a known signer).`,
      action: unknown > 0 ? 'Supply --signer keys to verify the remaining signatures.' : undefined,
    };
  }

  if (targetValid > 0) {
    // Only possible with a hash collision; report rather than assume.
    findings.push(
      `${targetValid} signature(s) unexpectedly verify against the target hash; review the selected networks.`,
    );
  }
  return {
    property: 'signatures',
    classification: 'requires_reconstruction',
    detail:
      `The ${all.length} existing signature(s) commit to the source network ID and transaction hash. ` +
      'Changing the network passphrase changes the hash, so they cannot be assumed valid on the target network ' +
      `(${onSource.validCount} verified on source, ${targetValid} verified on target).`,
    action: 'Rebuild the transaction for the target network and collect new signatures there.',
  };
}

function sequenceCheck(
  tx: Transaction,
  samePassphrase: boolean,
  accounts: TargetAccountSnapshot[],
): PortabilityCheck {
  const snapshot = accounts.find((a) => a.accountId === tx.source);
  if (!snapshot) {
    return {
      property: 'sequence_number',
      classification: 'unverifiable',
      detail: `Sequence ${tx.sequence} for ${tx.source} cannot be checked without the account's current sequence on the target network.`,
      action: 'Supply a target account snapshot (--accounts) to evaluate the sequence assumption.',
    };
  }
  let current: bigint;
  try {
    current = BigInt(snapshot.sequence);
  } catch {
    return {
      property: 'sequence_number',
      classification: 'unverifiable',
      detail: `Account snapshot for ${tx.source} has an invalid sequence value '${snapshot.sequence}'.`,
    };
  }
  const expected = current + 1n;
  const actual = BigInt(tx.sequence);
  if (actual === expected) {
    return {
      property: 'sequence_number',
      classification: 'portable',
      detail: `Sequence ${tx.sequence} is the next sequence for ${tx.source} on the target network.`,
    };
  }
  return {
    property: 'sequence_number',
    classification: 'requires_reconstruction',
    detail:
      `Sequence ${tx.sequence} does not match the next target sequence ${expected.toString()} for ${tx.source}` +
      (samePassphrase ? '.' : '; account sequences are independent on each network.'),
    action: 'Rebuild the transaction from the target account state.',
  };
}

function timeBoundsCheck(tx: Transaction, at: Date): PortabilityCheck {
  const bounds = tx.timeBounds;
  if (!bounds) {
    return {
      property: 'time_bounds',
      classification: 'portable',
      detail: 'No time bounds are set; the transaction never expires by time.',
    };
  }
  const now = Math.floor(at.getTime() / 1000);
  const min = Number(bounds.minTime);
  const max = Number(bounds.maxTime);
  const iso = (s: number) => new Date(s * 1000).toISOString();
  if (max !== 0 && now > max) {
    return {
      property: 'time_bounds',
      classification: 'requires_reconstruction',
      detail: `Time bounds expired at ${iso(max)} (evaluated at ${at.toISOString()}).`,
      action: 'Rebuild the transaction with new time bounds for the target network.',
    };
  }
  if (min !== 0 && now < min) {
    return {
      property: 'time_bounds',
      classification: 'portable',
      detail: `Transaction is not valid before ${iso(min)}; it cannot be included until then.`,
    };
  }
  return {
    property: 'time_bounds',
    classification: 'portable',
    detail:
      max === 0
        ? 'Time bounds have no upper limit at the evaluation time.'
        : `Time bounds are open until ${iso(max)} at the evaluation time.`,
  };
}

function feeCheck(tx: Transaction, envelopeFee: string, minBaseFee: number): PortabilityCheck {
  const ops = Math.max(tx.operations.length, 1);
  const fee = Number(envelopeFee);
  const perOp = Math.floor(fee / ops);
  if (perOp < minBaseFee) {
    return {
      property: 'fee',
      classification: 'requires_reconstruction',
      detail: `Fee ${fee} stroops (${perOp} per operation) is below the target minimum base fee of ${minBaseFee}.`,
      action: 'Raise the fee when rebuilding for the target network.',
    };
  }
  return {
    property: 'fee',
    classification: 'portable',
    detail: `Fee ${fee} stroops (${perOp} per operation) meets the minimum base fee of ${minBaseFee}; surge pricing on the target network is not evaluated.`,
  };
}

function v1Envelope(envelope: xdr.TransactionEnvelope): xdr.TransactionV1Envelope | null {
  const type = envelope.switch();
  if (type === xdr.EnvelopeType.envelopeTypeTx()) return envelope.v1();
  if (type === xdr.EnvelopeType.envelopeTypeTxFeeBump())
    return envelope.feeBump().tx().innerTx().v1();
  return null;
}

function preconditionChecks(v1: xdr.TransactionV1Envelope | null): PortabilityCheck[] {
  if (!v1) return [];
  const cond = v1.tx().cond();
  if (cond.switch() !== xdr.PreconditionType.precondV2()) return [];
  const v2 = cond.v2();
  const checks: PortabilityCheck[] = [];
  const ledgerBounds = v2.ledgerBounds();
  if (ledgerBounds) {
    checks.push({
      property: 'ledger_bounds',
      classification: 'unverifiable',
      detail: `Ledger bounds ${ledgerBounds.minLedger()}..${ledgerBounds.maxLedger() || '∞'} refer to ledger numbers that differ between networks.`,
      action: 'Compare against the current target ledger, or rebuild with target ledger bounds.',
    });
  }
  const minSeqNum = v2.minSeqNum();
  if (minSeqNum || Number(v2.minSeqAge().toString()) > 0 || v2.minSeqLedgerGap() > 0) {
    checks.push({
      property: 'sequence_preconditions',
      classification: 'unverifiable',
      detail:
        'minSeqNum / minSeqAge / minSeqLedgerGap depend on target account state that was not supplied.',
    });
  }
  if (v2.extraSigners().length > 0) {
    checks.push({
      property: 'extra_signers',
      classification: 'requires_reconstruction',
      detail: `${v2.extraSigners().length} extra signer precondition(s) require signatures produced on the target network.`,
    });
  }
  return checks;
}

function sorobanChecks(
  v1: xdr.TransactionV1Envelope | null,
  samePassphrase: boolean,
): PortabilityCheck[] {
  if (!v1) return [];
  const body = v1.tx();
  const ext = body.ext();
  const checks: PortabilityCheck[] = [];
  const hasSorobanData = ext.switch() === 1;
  let authEntries = 0;
  let addressCredentials = 0;
  for (const op of body.operations()) {
    if (op.body().switch() !== xdr.OperationType.invokeHostFunction()) continue;
    for (const entry of op.body().invokeHostFunctionOp().auth()) {
      authEntries += 1;
      if (entry.credentials().switch() === xdr.SorobanCredentialsType.sorobanCredentialsAddress()) {
        addressCredentials += 1;
      }
    }
  }
  if (!hasSorobanData && authEntries === 0) return checks;

  if (hasSorobanData) {
    const data = ext.sorobanData();
    const fp = data.resources().footprint();
    const keys = [...fp.readOnly(), ...fp.readWrite()];
    const contractKeys = keys.filter(
      (k) =>
        k.switch() === xdr.LedgerEntryType.contractData() ||
        k.switch() === xdr.LedgerEntryType.contractCode(),
    ).length;
    checks.push({
      property: 'soroban_footprint',
      classification: samePassphrase ? 'portable' : 'requires_reconstruction',
      detail: samePassphrase
        ? `Footprint (${keys.length} ledger key(s)) refers to the same network.`
        : `Footprint has ${keys.length} ledger key(s), ${contractKeys} contract-related. Contract IDs (including Stellar Asset Contracts) are derived from the network ID, so these references do not resolve to the same contracts on the target network.`,
      action: samePassphrase
        ? undefined
        : 'Re-resolve contract IDs on the target network and re-simulate the transaction.',
    });
    checks.push({
      property: 'soroban_resources',
      classification: samePassphrase ? 'unverifiable' : 'requires_reconstruction',
      detail: `Declared resource fee ${data.resourceFee().toString()} stroops was simulated against source ledger state.`,
      action: 'Re-simulate on the target network to obtain resources and resource fee.',
    });
  }
  if (authEntries > 0) {
    checks.push({
      property: 'soroban_authorization',
      classification:
        samePassphrase || addressCredentials === 0 ? 'portable' : 'requires_reconstruction',
      detail:
        addressCredentials > 0 && !samePassphrase
          ? `${addressCredentials} of ${authEntries} authorization entr(ies) are signed over a preimage that includes the source network ID.`
          : `${authEntries} authorization entr(ies) do not carry network-bound address signatures.`,
      action:
        addressCredentials > 0 && !samePassphrase
          ? 'Request fresh authorization signatures on the target network.'
          : undefined,
    });
  }
  return checks;
}

/**
 * Validate whether a transaction envelope can be prepared for a different network.
 * Never mutates, signs, or submits the envelope.
 */
export function validateTransactionPortability(
  envelopeXdr: string,
  options: PortabilityOptions,
): PortabilityReport {
  const at = options.evaluationTime ?? new Date();
  if (Number.isNaN(at.getTime()))
    return failure('Evaluation time is not a valid date.', new Date());
  const xdrText = (envelopeXdr ?? '').trim();
  if (!xdrText) return failure('Transaction envelope XDR is required.', at);
  if (!options.sourceNetwork?.trim())
    return failure('A source network must be supplied explicitly.', at);
  if (!options.targetNetwork?.trim())
    return failure('A target network must be supplied explicitly.', at);

  const sourcePassphrase = resolveNetworkPassphrase(options.sourceNetwork.trim());
  const targetPassphrase = resolveNetworkPassphrase(options.targetNetwork.trim());
  const minBaseFee = options.targetMinBaseFee ?? DEFAULT_MIN_BASE_FEE;
  if (!Number.isFinite(minBaseFee) || minBaseFee < 0) {
    return failure('Target minimum base fee must be a non-negative number.', at);
  }

  let envelope: xdr.TransactionEnvelope;
  let sourceTx: Transaction | FeeBumpTransaction;
  let targetTx: Transaction | FeeBumpTransaction;
  try {
    envelope = xdr.TransactionEnvelope.fromXDR(xdrText, 'base64');
    sourceTx = TransactionBuilder.fromXDR(xdrText, sourcePassphrase);
    targetTx = TransactionBuilder.fromXDR(xdrText, targetPassphrase);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return failure(`Malformed or unsupported transaction envelope XDR: ${message}`, at);
  }

  const findings: string[] = [];
  const checks: PortabilityCheck[] = [];
  const samePassphrase = sourcePassphrase === targetPassphrase;
  const isFeeBump = sourceTx instanceof FeeBumpTransaction;
  const innerTx = isFeeBump
    ? (sourceTx as FeeBumpTransaction).innerTransaction
    : (sourceTx as Transaction);
  const source = networkContext(
    options.sourceNetwork,
    sourcePassphrase,
    sourceTx.hash().toString('hex'),
  );
  const target = networkContext(
    options.targetNetwork,
    targetPassphrase,
    targetTx.hash().toString('hex'),
  );

  if (source.knownNetwork === 'custom' || target.knownNetwork === 'custom') {
    findings.push(
      'A custom network passphrase was supplied; confirm it matches the intended network exactly.',
    );
  }
  if (envelope.switch() === xdr.EnvelopeType.envelopeTypeTxV0()) {
    findings.push(
      'Legacy v0 transaction envelope; rebuilding produces a v1 envelope with a different encoding.',
    );
  }

  checks.push({
    property: 'network_passphrase',
    classification: samePassphrase ? 'portable' : 'requires_reconstruction',
    detail: samePassphrase
      ? `Source and target use the same passphrase (${source.knownNetwork}).`
      : `Source (${source.knownNetwork}) and target (${target.knownNetwork}) passphrases differ, so the network ID and transaction hash change.`,
  });
  checks.push({
    property: 'transaction_hash',
    classification:
      source.transactionHash === target.transactionHash ? 'portable' : 'requires_reconstruction',
    detail:
      source.transactionHash === target.transactionHash
        ? 'Transaction hash is identical in both network contexts.'
        : `Hash changes from ${source.transactionHash.slice(0, 12)}… to ${target.transactionHash.slice(0, 12)}…`,
  });
  checks.push(
    signatureCheck(
      xdrText,
      sourcePassphrase,
      targetPassphrase,
      samePassphrase,
      options.knownSigners ?? [],
      findings,
    ),
  );
  checks.push(sequenceCheck(innerTx, samePassphrase, options.targetAccounts ?? []));
  checks.push(timeBoundsCheck(innerTx, at));
  checks.push(...preconditionChecks(v1Envelope(envelope)));
  checks.push(
    feeCheck(innerTx, isFeeBump ? (sourceTx as FeeBumpTransaction).fee : innerTx.fee, minBaseFee),
  );

  const assets = collectAssets(innerTx.operations);
  if (assets.length > 0 && !samePassphrase) {
    checks.push({
      property: 'asset_references',
      classification: 'unverifiable',
      detail: `${assets.length} issued asset(s) (${assets.map((a) => `${a.getCode()}:${a.getIssuer().slice(0, 6)}…`).join(', ')}) must have issuers and trustlines on the target network.`,
      action: 'Check issuer accounts and trustlines on the target network before reuse.',
    });
  }
  checks.push(...sorobanChecks(v1Envelope(envelope), samePassphrase));

  const summary: Record<PortabilityClassification, number> = {
    portable: 0,
    requires_reconstruction: 0,
    unverifiable: 0,
  };
  for (const c of checks) summary[c.classification] += 1;

  let status: PortabilityStatus = 'portable';
  if (summary.requires_reconstruction > 0) status = 'requires_reconstruction';
  else if (summary.unverifiable > 0) status = 'inconclusive';

  for (const c of checks) {
    if (c.classification !== 'portable' && c.action) findings.push(`[${c.property}] ${c.action}`);
  }

  return {
    schemaVersion: PORTABILITY_SCHEMA_VERSION,
    status,
    envelopeType: isFeeBump ? 'fee_bump' : 'transaction',
    source,
    target,
    samePassphrase,
    operationCount: innerTx.operations.length,
    checks,
    summary,
    findings,
    limitations: PORTABILITY_LIMITATIONS,
    evaluationTime: at.toISOString(),
    readOnly: true,
  };
}
