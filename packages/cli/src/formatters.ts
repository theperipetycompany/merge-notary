/**
 * Safe Terminal, Markdown, and JSON Output Formatters for MergeNotary CLI.
 * Passes all rendered text through `redactSecrets()` and strips control sequences.
 */

import { redactSecrets, renderAuditMarkdownSummary } from '../../core/src/index.ts';
import type { RepositoryAuditReport } from '../../core/src/index.ts';

export function sanitizeTerminalText(raw: string): string {
  return String(raw)
    .replace(/\u001b\[[0-9;?]*[A-Za-z]/g, '')
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '')
    .trim();
}

export function formatAuditTerminal(report: RepositoryAuditReport, noColor = false): string {
  const c = {
    reset: noColor ? '' : '\u001b[0m',
    bold: noColor ? '' : '\u001b[1m',
    dim: noColor ? '' : '\u001b[2m',
    red: noColor ? '' : '\u001b[31m',
    yellow: noColor ? '' : '\u001b[33m',
    green: noColor ? '' : '\u001b[32m',
    cyan: noColor ? '' : '\u001b[36m',
  };

  const lines: string[] = [
    `${c.bold}${c.cyan}MergeNotary AI-PR Segregation-of-Duties Audit${c.reset} — ${sanitizeTerminalText(report.repository)}`,
    `${c.dim}Window: ${report.windowDays}d | Scanned: ${report.totalPrsScanned} PRs | Bot PRs: ${report.botPrCount} | External/Local Agent PRs: ${report.externalLocalAgentPrCount}${c.reset}`,
    `Compliance Score: ${report.complianceScore >= 85 ? c.green : c.red}${c.bold}${report.complianceScore}/100${c.reset} (${report.grade.toUpperCase()})`,
    '',
    `[Track 1: Deterministic GitHub-Triggered Bots] ${report.deterministicBotFindings.length} finding(s)`,
  ];

  for (const f of report.deterministicBotFindings) {
    lines.push(
      `  ${c.red}${f.severity.toUpperCase()}${c.reset} [${f.ruleId}] PR #${f.prNumber}: ${sanitizeTerminalText(f.title)}`,
    );
    lines.push(`    Trigger: ${sanitizeTerminalText(f.triggerActor ?? 'unresolved')} | Approvers: ${sanitizeTerminalText(f.approvers.join(', ') || 'none')} | Fix: ${sanitizeTerminalText(f.remediation.commands[0] ?? '')}`);
  }

  lines.push('');
  lines.push(`[Track 2: External-UI & Local Coding Agents] ${report.externalLocalAgentFindings.length} finding(s)`);
  for (const f of report.externalLocalAgentFindings) {
    lines.push(
      `  ${c.yellow}${f.severity.toUpperCase()}${c.reset} [${f.ruleId}] PR #${f.prNumber} (${f.confidence}): ${sanitizeTerminalText(f.title)}`,
    );
  }

  if (report.humanGovernanceFindings.length > 0) {
    lines.push('');
    lines.push(`[Track 3: Branch Protection / Human Governance] ${report.humanGovernanceFindings.length} finding(s)`);
    for (const f of report.humanGovernanceFindings) {
      lines.push(
        `  ${c.red}${f.severity.toUpperCase()}${c.reset} [${f.ruleId}] PR #${f.prNumber}: ${sanitizeTerminalText(f.title)}`,
      );
    }
  }

  if (report.findings.length === 0) {
    lines.push(`  ${c.green}PASS: Zero SoD or post-approval integrity violations detected.${c.reset}`);
  }

  return redactSecrets(`${lines.join('\n')}\n`);
}

export function formatAuditOutput(
  report: RepositoryAuditReport,
  format: 'json' | 'terminal' | 'markdown',
  noColor = false,
): string {
  if (format === 'json') {
    return redactSecrets(`${JSON.stringify(report, null, 2)}\n`);
  }
  if (format === 'markdown') {
    return redactSecrets(renderAuditMarkdownSummary(report));
  }
  return formatAuditTerminal(report, noColor);
}
