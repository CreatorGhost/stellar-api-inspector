/**
 * CLI command for ISSUE-387: Multi-Network Transaction Portability Validator.
 */

import { Command } from 'commander';
import fs from 'fs';
import chalk from 'chalk';
import {
  TargetAccountSnapshot,
  validateTransactionPortability,
} from '../../services/transaction-portability-validator';
import { formatTransactionPortabilityReport } from '../../output/transaction-portability-report';

function collect(value: string, previous: string[]): string[] {
  return previous.concat([value]);
}

function fail(message: string, json?: boolean): never {
  // Same `{ ok: false, error, code }` envelope as outputJsonError in output/json.
  if (json)
    process.stdout.write(JSON.stringify({ ok: false, error: message, code: 1 }, null, 2) + '\n');
  else process.stderr.write(`Error: ${message}\n`);
  process.exit(1);
}

/** Accepts `[{ accountId|id|account_id, sequence }]` or a single Horizon account record. */
export function parseAccountSnapshots(raw: unknown): TargetAccountSnapshot[] {
  const list = Array.isArray(raw) ? raw : [raw];
  return list.map((entry, i) => {
    const rec = (entry ?? {}) as Record<string, unknown>;
    const accountId = rec.accountId ?? rec.account_id ?? rec.id;
    const sequence = rec.sequence;
    if (
      typeof accountId !== 'string' ||
      (typeof sequence !== 'string' && typeof sequence !== 'number')
    ) {
      throw new Error(`Account snapshot #${i + 1} needs an accountId and a sequence.`);
    }
    return { accountId, sequence: String(sequence) };
  });
}

export function registerTransactionPortabilityCommands(program: Command): void {
  program
    .command('tx-portability <envelopeXdr>')
    .description(
      'Check whether a transaction envelope can be prepared for another Stellar network (read-only, ISSUE-387)',
    )
    .requiredOption(
      '--source <network>',
      'Source network alias (public, testnet, futurenet, standalone) or passphrase',
    )
    .requiredOption('--target <network>', 'Target network alias or passphrase')
    .option('-s, --signer <publicKey>', 'Known signer public key (repeatable)', collect, [])
    .option(
      '--accounts <path>',
      'JSON file with target-network account snapshots ({accountId, sequence})',
    )
    .option('--at <iso-time>', 'Evaluate time bounds at this time instead of now')
    .option(
      '--min-base-fee <stroops>',
      'Minimum base fee per operation on the target network',
      '100',
    )
    .option('-j, --json', 'Output raw JSON')
    .option('-o, --output <path>', 'Save output to file')
    .action(
      (
        envelopeXdr: string,
        options: {
          source: string;
          target: string;
          signer: string[];
          accounts?: string;
          at?: string;
          minBaseFee: string;
          json?: boolean;
          output?: string;
        },
      ) => {
        let targetAccounts: TargetAccountSnapshot[] = [];
        if (options.accounts) {
          try {
            targetAccounts = parseAccountSnapshots(
              JSON.parse(fs.readFileSync(options.accounts, 'utf8')),
            );
          } catch (err) {
            fail(
              `Unable to read account snapshots: ${err instanceof Error ? err.message : String(err)}`,
              options.json,
            );
          }
        }
        const minBaseFee = Number(options.minBaseFee);
        const report = validateTransactionPortability(envelopeXdr, {
          sourceNetwork: options.source,
          targetNetwork: options.target,
          knownSigners: options.signer,
          targetAccounts,
          evaluationTime: options.at ? new Date(options.at) : undefined,
          targetMinBaseFee: minBaseFee,
        });
        if (report.status === 'failed') fail(report.findings[0], options.json);

        const out = options.json
          ? JSON.stringify({ ok: true, data: report }, null, 2)
          : formatTransactionPortabilityReport(report);
        if (options.output) {
          // eslint-disable-next-line no-control-regex
          fs.writeFileSync(options.output, out.replace(/\u001b\[[0-9;]*m/g, ''), 'utf8');
          process.stderr.write(chalk.green(`[SUCCESS] Output saved to ${options.output}\n`));
        } else {
          process.stdout.write(out + '\n');
        }
      },
    );
}
