import chalk from 'chalk';
import { formatTable } from '../utils/formatters';
import {
  PortabilityClassification,
  PortabilityReport,
} from '../services/transaction-portability-validator';

const LABELS: Record<PortabilityClassification, string> = {
  portable: 'PORTABLE',
  requires_reconstruction: 'RECONSTRUCT',
  unverifiable: 'UNVERIFIABLE',
};

function colour(c: PortabilityClassification): string {
  if (c === 'portable') return chalk.green(LABELS[c]);
  if (c === 'requires_reconstruction') return chalk.yellow(LABELS[c]);
  return chalk.gray(LABELS[c]);
}

export function formatTransactionPortabilityReport(report: PortabilityReport): string {
  let text = `\n${chalk.bold('=== Transaction Portability Assessment ===')}\n`;
  text += `${chalk.cyan('Status:')} ${chalk.bold(report.status.toUpperCase())}\n`;
  if (report.source && report.target) {
    text += `${chalk.cyan('Source network:')} ${report.source.requested} (${report.source.knownNetwork})\n`;
    text += `${chalk.cyan('Target network:')} ${report.target.requested} (${report.target.knownNetwork})\n`;
    text += `${chalk.cyan('Envelope type:')} ${report.envelopeType ?? 'unknown'}, ${report.operationCount} operation(s)\n`;
    text += `${chalk.cyan('Source hash:')} ${report.source.transactionHash}\n`;
    text += `${chalk.cyan('Target hash:')} ${report.target.transactionHash}\n`;
  }
  text += `${chalk.cyan('Evaluated at:')} ${report.evaluationTime}\n`;
  text += `${chalk.cyan('Read-only:')} Yes; nothing was rewritten, signed, or submitted.\n\n`;

  if (report.checks.length > 0) {
    text += formatTable([
      ['Property', 'Result', 'Detail'],
      ...report.checks.map((c) => [c.property, colour(c.classification), c.detail]),
    ]);
    text += `\nPortable: ${report.summary.portable}  Requires reconstruction: ${report.summary.requires_reconstruction}  Unverifiable: ${report.summary.unverifiable}\n`;
  }
  if (report.findings.length > 0) {
    text += `\n${chalk.bold.cyan('--- Findings ---')}\n`;
    for (const f of report.findings) text += `- ${f}\n`;
  }
  text += `\n${chalk.bold.cyan('--- Limitations ---')}\n`;
  for (const l of report.limitations) text += `- ${l}\n`;
  return text;
}
