/**
 * MergeNotary Zero-Auth MIT CLI (`mergenotary` / `npx @mergenotary/cli`).
 *
 * AX ERGONOMICS CONTRACT:
 * - Auto-JSON when `!process.stdout.isTTY` + explicit `--json`
 * - Strict `stdout` (pure JSON or requested output) vs `stderr` (human diagnostics)
 * - 100% non-interactive (`--yes` / `--no-interactive`, zero stdin prompts)
 * - `--dry-run` previews mutations cleanly and returns exit code `10`
 * - Deterministic semantic exit codes:
 *     0 = clean / verified / applied
 *     1 = error / verification failed
 *     2 = usage / validation / firewall error
 *     3 = not found (repo / file / PR)
 *     4 = auth error (missing/invalid GitHub token or API key)
 *     5 = SoD policy violation detected
 *    10 = dry-run passed
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  assertNoPrototypePollution,
  assertZeroCustomerPayload,
  buildEvidenceBinderPackage,
  createSignedSessionDigest,
  CustomerPayloadRejectedError,
  evaluatePullRequestSod,
  evaluateRepositoryAudit,
  EXIT_CODES,
  randomHex,
  RawSecretDetectedError,
  redactSecrets,
  renderAuditMarkdownSummary,
  selectKeyFromJwks,
  sha256Hex,
  validateOutboundUrl,
  verifyEvidenceBinderPackage,
  verifyNotaryReceipt,
} from '../../core/src/index.ts';
import type {
  AgentSessionDigestPayload,
  ComplianceFrameworkId,
  ExitCode,
  NotaryReceipt,
  PullRequestEvidenceInput,
  RepositoryAuditReport,
} from '../../core/src/index.ts';
import { createDemoPullRequests } from './demo-data.ts';
import { formatAuditOutput, sanitizeTerminalText } from './formatters.ts';
import { resolveGitHubToken } from './gh-auth.ts';
import {
  buildPostCommitHookScript,
  buildPrepareCommitMsgHookScript,
  computeLocalContentSha256,
  detectRepoSlugFromGitDir,
  ensureLocalHookSigningKey,
  findGitRoot,
  isWithinRoot,
  loadLocalSessionDigests,
  readBoundedFile,
  resolveSafeInputFile,
  writeContainedRegularFile,
} from './git-local.ts';
import {
  fetchMergedPrEvidencePopulation,
  fetchRepoWorkflowRuns,
  fetchSinglePullRequestEvidence,
  GitHubApiError,
} from './github-audit.ts';
import type { FetchLike } from './github-audit.ts';

export const CLI_VERSION = '0.1.0';

export interface CliIo {
  readonly stdout: (chunk: string) => void;
  readonly stderr: (chunk: string) => void;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly cwd: string;
  readonly isTty: boolean;
  readonly fetchImpl?: FetchLike;
  readonly resolveGhToken?: () => string | null;
  readonly noColor?: boolean;
  readonly now?: Date;
}

function defaultIo(): CliIo {
  return {
    stdout: (chunk: string) => {
      process.stdout.write(chunk);
    },
    stderr: (chunk: string) => {
      process.stderr.write(chunk);
    },
    env: process.env,
    cwd: process.cwd(),
    isTty: Boolean(process.stdout.isTTY),
  };
}

class CliError extends Error {
  readonly exitCode: ExitCode;
  readonly code: string;
  readonly remediation: {
    readonly summary: string;
    readonly commands: readonly string[];
    readonly docsUrl: string;
  };

  constructor(
    exitCode: ExitCode,
    code: string,
    message: string,
    remediation?: { readonly summary: string; readonly commands?: readonly string[]; readonly docsUrl?: string },
  ) {
    super(message);
    this.name = 'CliError';
    this.exitCode = exitCode;
    this.code = code;
    this.remediation = {
      summary: remediation?.summary ?? message,
      commands: remediation?.commands ?? ['mergenotary --help'],
      docsUrl: remediation?.docsUrl ?? 'https://mergenotary.dev/docs',
    };
  }
}

interface ParsedArgs {
  readonly command: string;
  readonly subcommand: string;
  readonly positionals: readonly string[];
  readonly flags: ReadonlyMap<string, string | boolean>;
}

interface CommandSchema {
  readonly booleanFlags: ReadonlySet<string>;
  readonly valueFlags: ReadonlySet<string>;
}

const GLOBAL_BOOLEAN_FLAGS = new Set<string>([
  'help',
  'version',
  'json',
  'yes',
  'no-interactive',
  'dry-run',
  'no-color',
  'quiet',
]);

const COMMAND_SCHEMAS: Readonly<Record<string, CommandSchema>> = {
  '': { booleanFlags: GLOBAL_BOOLEAN_FLAGS, valueFlags: new Set(['format']) },
  help: { booleanFlags: GLOBAL_BOOLEAN_FLAGS, valueFlags: new Set() },
  audit: {
    booleanFlags: new Set([
      ...GLOBAL_BOOLEAN_FLAGS,
      'demo',
      'strict-bot-attribution',
      'no-fail',
      'allow-insecure-localhost',
    ]),
    valueFlags: new Set([
      'repo',
      'days',
      'max-prs',
      'token-env',
      'github-api',
      'input',
      'out',
      'binder-dir',
      'sample-size',
      'seed',
      'format',
    ]),
  },
  verify: {
    booleanFlags: new Set([...GLOBAL_BOOLEAN_FLAGS, 'binder', 'allow-insecure-localhost']),
    valueFlags: new Set(['pubkey', 'jwks', 'receipt', 'format']),
  },
  'init-hooks': {
    booleanFlags: new Set([...GLOBAL_BOOLEAN_FLAGS, 'force']),
    valueFlags: new Set(['agent', 'dir', 'format']),
  },
  'hook record': {
    booleanFlags: new Set([...GLOBAL_BOOLEAN_FLAGS, 'trailer']),
    valueFlags: new Set([
      'agent',
      'model',
      'operator',
      'prompt-file',
      'prompt-hash',
      'diff-hash',
      'commit',
      'repo',
      'dir',
      'format',
    ]),
  },
  notarize: {
    booleanFlags: new Set([...GLOBAL_BOOLEAN_FLAGS, 'no-fail', 'allow-insecure-localhost']),
    valueFlags: new Set([
      'repo',
      'pr',
      'input',
      'event-path',
      'api-url',
      'api-key',
      'api-key-env',
      'token-env',
      'github-api',
      'out',
      'format',
    ]),
  },
  binder: {
    booleanFlags: new Set([...GLOBAL_BOOLEAN_FLAGS, 'demo', 'allow-insecure-localhost']),
    valueFlags: new Set([
      'repo',
      'input',
      'out-dir',
      'sample-size',
      'seed',
      'framework',
      'days',
      'token-env',
      'format',
    ]),
  },
};

export function parseArgv(argv: readonly string[]): ParsedArgs {
  const nonFlagIdx: number[] = [];
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i]!;
    if (tok === '--') break;
    if (!tok.startsWith('-')) {
      nonFlagIdx.push(i);
      if (nonFlagIdx.length === 1 && tok !== 'hook') break;
      if (nonFlagIdx.length === 2) break;
      continue;
    }
    if (
      tok === '-h' ||
      tok === '--help' ||
      tok === '-v' ||
      tok === '--version' ||
      tok === '--json' ||
      tok === '--yes' ||
      tok === '-y' ||
      tok === '--no-interactive' ||
      tok === '--dry-run' ||
      tok === '--no-color' ||
      tok === '--quiet'
    ) {
      continue;
    }
    break;
  }

  let command = '';
  let subcommand = '';
  const consumedIndices = new Set<number>();

  if (nonFlagIdx.length > 0) {
    const first = argv[nonFlagIdx[0]!]!;
    command = first;
    consumedIndices.add(nonFlagIdx[0]!);
    if (first === 'hook' && nonFlagIdx.length > 1) {
      subcommand = argv[nonFlagIdx[1]!]!;
      consumedIndices.add(nonFlagIdx[1]!);
    }
  }

  const schemaKey = subcommand ? `${command} ${subcommand}` : command;
  const schema = COMMAND_SCHEMAS[schemaKey];
  if (command && !schema) {
    const flags = new Map<string, string | boolean>();
    if (argv.includes('--json')) flags.set('json', true);
    if (argv.includes('--help') || argv.includes('-h')) flags.set('help', true);
    return { command, subcommand, positionals: [], flags };
  }

  const activeSchema = schema ?? COMMAND_SCHEMAS['']!;
  const positionals: string[] = [];
  const flags = new Map<string, string | boolean>();

  let i = 0;
  while (i < argv.length) {
    const tok = argv[i]!;
    if (consumedIndices.has(i)) {
      i += 1;
      continue;
    }
    if (tok === '--') {
      for (let j = i + 1; j < argv.length; j++) positionals.push(argv[j]!);
      break;
    }
    if (tok === '-h') {
      flags.set('help', true);
      i += 1;
      continue;
    }
    if (tok === '-v') {
      flags.set('version', true);
      i += 1;
      continue;
    }
    if (tok === '-y') {
      flags.set('yes', true);
      i += 1;
      continue;
    }
    if (tok.startsWith('--')) {
      const stripped = tok.slice(2);
      const eq = stripped.indexOf('=');
      const key = eq !== -1 ? stripped.slice(0, eq) : stripped;
      const inlineVal = eq !== -1 ? stripped.slice(eq + 1) : undefined;

      if (activeSchema.booleanFlags.has(key)) {
        if (inlineVal !== undefined) {
          const low = inlineVal.toLowerCase();
          if (low === 'true' || low === '1') flags.set(key, true);
          else if (low === 'false' || low === '0') flags.set(key, false);
          else throw new CliError(EXIT_CODES.USAGE, 'INVALID_FLAG_VALUE', `Invalid boolean value "${inlineVal}" for --${key}`);
        } else {
          flags.set(key, true);
        }
        i += 1;
        continue;
      }

      if (activeSchema.valueFlags.has(key)) {
        if (inlineVal !== undefined) {
          flags.set(key, inlineVal);
          i += 1;
          continue;
        }
        const next = argv[i + 1];
        if (next === undefined || (next.startsWith('-') && next !== '-')) {
          throw new CliError(EXIT_CODES.USAGE, 'MISSING_FLAG_VALUE', `Missing value for flag --${key}`);
        }
        flags.set(key, next);
        i += 2;
        continue;
      }

      throw new CliError(EXIT_CODES.USAGE, 'UNKNOWN_FLAG', `Unknown flag "--${key}" for "${schemaKey || 'mergenotary'}".`);
    }

    if (tok.startsWith('-') && tok.length > 1) {
      throw new CliError(EXIT_CODES.USAGE, 'UNKNOWN_FLAG', `Unknown flag "${tok}". Run "mergenotary --help" for usage.`);
    }

    positionals.push(tok);
    i += 1;
  }

  return { command, subcommand, positionals, flags };
}

function boolFlag(flags: ReadonlyMap<string, string | boolean>, name: string): boolean {
  return flags.get(name) === true;
}

function strFlag(flags: ReadonlyMap<string, string | boolean>, name: string): string | undefined {
  const v = flags.get(name);
  return typeof v === 'string' ? v : undefined;
}

function resolveOutputFormat(parsed: ParsedArgs, io: CliIo): 'json' | 'terminal' | 'markdown' {
  if (boolFlag(parsed.flags, 'json')) return 'json';
  const explicit = strFlag(parsed.flags, 'format')?.toLowerCase();
  if (explicit === 'json' || explicit === 'terminal' || explicit === 'markdown') {
    return explicit;
  }
  if (explicit !== undefined) {
    throw new CliError(EXIT_CODES.USAGE, 'INVALID_FORMAT', `Unsupported --format "${explicit}". Expected json | terminal | markdown.`);
  }
  // Auto-JSON when stdout is non-TTY (agents, pipes, CI)
  return io.isTty ? 'terminal' : 'json';
}

function emitJson(io: CliIo, payload: unknown): void {
  io.stdout(redactSecrets(`${JSON.stringify(payload, null, 2)}\n`));
}

function diag(io: CliIo, message: string, quiet = false): void {
  if (quiet) return;
  io.stderr(`${redactSecrets(sanitizeTerminalText(`[mergenotary] ${message}`))}\n`);
}

function renderHelpText(): string {
  return [
    'MergeNotary CLI — AI-PR Segregation-of-Duties (SoD) & Cryptographic Notary',
    '',
    'Usage:',
    '  mergenotary audit [dir-or-owner/repo] [options]',
    '  mergenotary verify <receipt.json | binder-dir> [options]',
    '  mergenotary init-hooks [dir] [options]',
    '  mergenotary hook record [options]',
    '  mergenotary notarize [options]',
    '  mergenotary binder [options]',
    '',
    'Core Options:',
    '  --json                   Emit machine-readable JSON on stdout (auto-enabled on non-TTY)',
    '  --dry-run                Preview changes/uploads without modifying disk or calling write APIs (exit 10)',
    '  --yes, --no-interactive  Run strictly non-interactively (default behavior)',
    '  --demo                   Audit realistic offline demo PRs without GitHub credentials',
    '  --days <n>               Lookback window for merged PRs (default: 90)',
    '  --max-prs <n>            Maximum merged PRs to evaluate (default: 100)',
    '  --binder-dir <dir>       Write 6-artifact RFC-8785 auditor evidence binder',
    '  --pubkey <file|jwk>      Ed25519 public key JWK for offline receipt verification',
    '  --jwks <file|url>        JWKS file or https://.../.well-known/jwks.json endpoint',
    '  --help, -h               Show help',
    '  --version, -v            Show version',
    '',
    'Exit Codes: 0=clean, 1=error/invalid, 2=usage, 3=not-found, 4=auth, 5=SoD-violation, 10=dry-run',
    '',
  ].join('\n');
}

function resolveRepositoryTarget(positional: string | undefined, repoFlag: string | undefined, cwd: string): {
  readonly repoSlug: string | null;
  readonly gitRoot: string | null;
} {
  if (repoFlag) {
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repoFlag.trim())) {
      throw new CliError(EXIT_CODES.USAGE, 'INVALID_REPO_SLUG', `Invalid repository "${repoFlag}". Expected owner/repo.`);
    }
    return { repoSlug: repoFlag.trim(), gitRoot: findGitRoot(cwd) };
  }
  if (positional && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(positional.trim())) {
    return { repoSlug: positional.trim(), gitRoot: findGitRoot(cwd) };
  }
  const searchDir = positional ? path.resolve(cwd, positional) : cwd;
  if (!fs.existsSync(searchDir)) {
    throw new CliError(EXIT_CODES.NOT_FOUND, 'PATH_NOT_FOUND', `Target directory "${positional ?? cwd}" does not exist.`);
  }
  const gitRoot = findGitRoot(searchDir);
  const slug = gitRoot ? detectRepoSlugFromGitDir(gitRoot) : null;
  return { repoSlug: slug, gitRoot };
}

async function handleAudit(parsed: ParsedArgs, io: CliIo, format: 'json' | 'terminal' | 'markdown'): Promise<number> {
  const quiet = boolFlag(parsed.flags, 'quiet');
  const dryRun = boolFlag(parsed.flags, 'dry-run');
  const demo = boolFlag(parsed.flags, 'demo');
  const strictBot = boolFlag(parsed.flags, 'strict-bot-attribution');
  const noFail = boolFlag(parsed.flags, 'no-fail');
  const allowLocalhost = boolFlag(parsed.flags, 'allow-insecure-localhost');
  const noColor = io.noColor || boolFlag(parsed.flags, 'no-color');

  const daysRaw = strFlag(parsed.flags, 'days');
  const days = daysRaw ? Number.parseInt(daysRaw, 10) : 90;
  if (!Number.isInteger(days) || days < 1 || days > 365) {
    throw new CliError(EXIT_CODES.USAGE, 'INVALID_DAYS', '--days must be an integer between 1 and 365');
  }

  const maxPrsRaw = strFlag(parsed.flags, 'max-prs');
  const maxPrs = maxPrsRaw ? Number.parseInt(maxPrsRaw, 10) : 100;
  if (!Number.isInteger(maxPrs) || maxPrs < 1 || maxPrs > 250) {
    throw new CliError(EXIT_CODES.USAGE, 'INVALID_MAX_PRS', '--max-prs must be an integer between 1 and 250');
  }

  const inputFile = strFlag(parsed.flags, 'input');
  const outFile = strFlag(parsed.flags, 'out');
  const binderDir = strFlag(parsed.flags, 'binder-dir');
  const sampleSizeRaw = strFlag(parsed.flags, 'sample-size');
  const sampleSize = sampleSizeRaw ? Number.parseInt(sampleSizeRaw, 10) : 25;
  const seed = strFlag(parsed.flags, 'seed');

  let repoSlug: string;
  let prs: PullRequestEvidenceInput[];

  if (demo) {
    repoSlug = strFlag(parsed.flags, 'repo') ?? 'acme-ai-eng/payments-api';
    prs = await createDemoPullRequests(repoSlug);
    diag(io, `Running offline demo audit on ${repoSlug} (${prs.length} PRs)`, quiet);
  } else if (inputFile) {
    let absInput: string;
    try {
      absInput = resolveSafeInputFile(inputFile, io.cwd);
    } catch {
      throw new CliError(EXIT_CODES.NOT_FOUND, 'INPUT_NOT_FOUND', `Audit input file "${inputFile}" not found.`);
    }
    const parsedJson = JSON.parse(readBoundedFile(absInput)) as unknown;
    assertNoPrototypePollution(parsedJson);
    assertZeroCustomerPayload(parsedJson, 'audit-input');
    const arr = Array.isArray(parsedJson)
      ? parsedJson
      : parsedJson && typeof parsedJson === 'object' && Array.isArray((parsedJson as { prs?: unknown[] }).prs)
        ? (parsedJson as { prs: unknown[] }).prs
        : null;
    if (!arr) {
      throw new CliError(EXIT_CODES.USAGE, 'INVALID_INPUT_JSON', 'Input JSON must be an array of PR records or { prs: [...] }');
    }
    prs = arr as PullRequestEvidenceInput[];
    repoSlug = strFlag(parsed.flags, 'repo') ?? prs[0]?.repository ?? 'local/repository';
  } else {
    const resolved = resolveRepositoryTarget(parsed.positionals[0], strFlag(parsed.flags, 'repo'), io.cwd);
    if (!resolved.repoSlug) {
      throw new CliError(
        EXIT_CODES.NOT_FOUND,
        'REPO_NOT_DETECTED',
        'Could not detect a GitHub repository remote in current directory.',
        {
          summary: 'Pass --repo <owner/repo> explicitly, run inside a cloned GitHub repo, or test offline with --demo.',
          commands: ['mergenotary audit --repo owner/repo --json', 'mergenotary audit --demo --json'],
        },
      );
    }
    repoSlug = resolved.repoSlug;

    const tokenRes = resolveGitHubToken(io.env, {
      tokenEnvName: strFlag(parsed.flags, 'token-env'),
      ghAuthFallback: io.resolveGhToken,
    });
    if (!tokenRes.token) {
      throw new CliError(
        EXIT_CODES.AUTH,
        'GITHUB_AUTH_REQUIRED',
        'No GitHub authentication token found (checked GITHUB_TOKEN, GH_TOKEN, and `gh auth token`).',
        {
          summary: 'Export GITHUB_TOKEN or authenticate with GitHub CLI, or run --demo to evaluate offline sample PRs.',
          commands: ['gh auth login', 'export GITHUB_TOKEN=ghp_...', 'mergenotary audit --demo --json'],
        },
      );
    }

    if (dryRun) {
      const preview = {
        ok: true,
        dryRun: true,
        exitCode: EXIT_CODES.DRY_RUN,
        repository: repoSlug,
        windowDays: days,
        maxPrs,
        tokenSource: tokenRes.source,
        message: `Dry-run validated GitHub repo ${repoSlug} and token source (${tokenRes.source}).`,
      };
      if (format === 'json') emitJson(io, preview);
      else io.stdout(`${preview.message}\n`);
      return EXIT_CODES.DRY_RUN;
    }

    diag(io, `Auditing ${repoSlug} (last ${days}d, max ${maxPrs} merged PRs via ${tokenRes.source})...`, quiet);
    const localDigests = resolved.gitRoot ? loadLocalSessionDigests(resolved.gitRoot) : [];

    try {
      prs = await fetchMergedPrEvidencePopulation({
        repository: repoSlug,
        token: tokenRes.token,
        apiBaseUrl: strFlag(parsed.flags, 'github-api'),
        windowDays: days,
        maxPrs,
        fetchImpl: io.fetchImpl,
        allowInsecureLocalhost: allowLocalhost,
        localSessionDigests: localDigests,
        now: io.now,
      });
    } catch (err) {
      if (err instanceof GitHubApiError) {
        if (err.status === 401 || err.status === 403) {
          throw new CliError(EXIT_CODES.AUTH, 'GITHUB_API_UNAUTHORIZED', err.message, {
            summary: 'Refresh your GitHub token with repo read access.',
            commands: ['gh auth refresh -s repo', 'mergenotary audit . --json'],
          });
        }
        if (err.status === 404) {
          throw new CliError(EXIT_CODES.NOT_FOUND, 'GITHUB_REPO_NOT_FOUND', err.message);
        }
      }
      throw err;
    }
  }

  const report: RepositoryAuditReport = await evaluateRepositoryAudit(repoSlug, prs, {
    strictBotAttribution: strictBot,
    windowDays: days,
    generatedAt: io.now?.toISOString(),
  });

  if (dryRun) {
    const preview = {
      ok: true,
      dryRun: true,
      exitCode: EXIT_CODES.DRY_RUN,
      repository: report.repository,
      totalPrsScanned: report.totalPrsScanned,
      findingsCount: report.findings.length,
      wouldWriteOutFile: outFile ?? null,
      wouldWriteBinderDir: binderDir ?? null,
    };
    if (format === 'json') emitJson(io, preview);
    else io.stdout(`Dry-run complete: scanned ${report.totalPrsScanned} PR(s), ${report.findings.length} finding(s).\n`);
    return EXIT_CODES.DRY_RUN;
  }

  if (outFile) {
    const content = format === 'markdown' ? renderAuditMarkdownSummary(report) : `${JSON.stringify(report, null, 2)}\n`;
    writeContainedRegularFile(io.cwd, outFile, redactSecrets(content));
    diag(io, `Audit report written to ${outFile}`, quiet);
  }

  if (binderDir) {
    const pkg = await buildEvidenceBinderPackage({
      binderId: `bnd_${sha256Hex(`${report.repository}:${report.generatedAt}`).slice(0, 16)}`,
      orgId: report.repository.split('/')[0] ?? 'local',
      report,
      sampleSize,
      seed,
    });
    for (const art of pkg.artifacts) {
      writeContainedRegularFile(io.cwd, path.join(binderDir, art.filename), art.content);
    }
    diag(io, `RFC-8785 6-artifact auditor binder written to ${binderDir}`, quiet);
  }

  io.stdout(formatAuditOutput(report, format, noColor));

  if (report.failedCount > 0 && !noFail) {
    diag(
      io,
      `Audit completed with ${report.failedCount} failed PR(s) (${report.deterministicBotFindings.length} bot-track, ${report.externalLocalAgentFindings.length} external/local-track). Exiting with code 5.`,
      quiet,
    );
    return EXIT_CODES.SOD_VIOLATION;
  }
  return EXIT_CODES.CLEAN;
}

async function resolveVerifyKey(
  pubkeyArg: string | undefined,
  jwksArg: string | undefined,
  keyId: string,
  io: CliIo,
  allowLocalhost: boolean,
): Promise<JsonWebKey> {
  if (pubkeyArg) {
    if (pubkeyArg.trim().startsWith('{')) {
      const parsed = JSON.parse(pubkeyArg) as JsonWebKey;
      assertNoPrototypePollution(parsed);
      return parsed;
    }
    if (!fs.existsSync(path.resolve(io.cwd, pubkeyArg))) {
      throw new CliError(EXIT_CODES.NOT_FOUND, 'PUBKEY_NOT_FOUND', `Public key file "${pubkeyArg}" not found.`);
    }
    const raw = readBoundedFile(resolveSafeInputFile(pubkeyArg, io.cwd), 64 * 1024);
    const parsed = JSON.parse(raw) as unknown;
    assertNoPrototypePollution(parsed);
    if (parsed && typeof parsed === 'object' && 'keys' in parsed) {
      const selected = selectKeyFromJwks(parsed, keyId);
      if (!selected) throw new CliError(EXIT_CODES.NOT_FOUND, 'KEY_NOT_IN_JWKS', `No matching Ed25519 key for kid "${keyId}"`);
      return selected;
    }
    return parsed as JsonWebKey;
  }

  if (jwksArg) {
    if (/^https?:\/\//i.test(jwksArg)) {
      const safe = validateOutboundUrl(jwksArg, { allowInsecureLocalhost: allowLocalhost });
      const fetchFn = io.fetchImpl ?? globalThis.fetch.bind(globalThis);
      const res = await fetchFn(safe.toString(), { method: 'GET', redirect: 'error', signal: AbortSignal.timeout(10_000) });
      if (!res.ok) throw new CliError(EXIT_CODES.ERROR, 'JWKS_FETCH_FAILED', `Failed to fetch JWKS (${res.status})`);
      const jwks = (await res.json()) as unknown;
      assertNoPrototypePollution(jwks);
      const selected = selectKeyFromJwks(jwks, keyId);
      if (!selected) throw new CliError(EXIT_CODES.NOT_FOUND, 'KEY_NOT_IN_JWKS', `No matching key "${keyId}" in JWKS`);
      return selected;
    }
    if (!fs.existsSync(path.resolve(io.cwd, jwksArg))) {
      throw new CliError(EXIT_CODES.NOT_FOUND, 'JWKS_NOT_FOUND', `JWKS file "${jwksArg}" not found.`);
    }
    const jwks = JSON.parse(readBoundedFile(resolveSafeInputFile(jwksArg, io.cwd), 256 * 1024)) as unknown;
    assertNoPrototypePollution(jwks);
    const selected = selectKeyFromJwks(jwks, keyId);
    if (!selected) throw new CliError(EXIT_CODES.NOT_FOUND, 'KEY_NOT_IN_JWKS', `No matching key "${keyId}" in JWKS`);
    return selected;
  }

  throw new CliError(
    EXIT_CODES.USAGE,
    'VERIFICATION_KEY_REQUIRED',
    'Provide --pubkey <file-or-jwk> or --jwks <file-or-url> for verification.',
    {
      summary: 'Supply an Ed25519 JWK file or MergeNotary JWKS endpoint.',
      commands: [
        'mergenotary verify receipt.json --jwks https://mergenotary.dev/.well-known/jwks.json',
        'mergenotary verify receipt.json --pubkey key.pub.jwk',
      ],
    },
  );
}

async function handleVerify(parsed: ParsedArgs, io: CliIo, format: 'json' | 'terminal' | 'markdown'): Promise<number> {
  const target = parsed.positionals[0] ?? strFlag(parsed.flags, 'receipt');
  const isBinder = boolFlag(parsed.flags, 'binder');
  const pubkeyArg = strFlag(parsed.flags, 'pubkey');
  const jwksArg = strFlag(parsed.flags, 'jwks');
  const allowLocalhost = boolFlag(parsed.flags, 'allow-insecure-localhost');

  if (!target) {
    throw new CliError(EXIT_CODES.USAGE, 'MISSING_RECEIPT_PATH', 'Missing receipt or binder path. Usage: mergenotary verify <receipt.json> --pubkey <file>');
  }

  const absTarget = path.resolve(io.cwd, target);
  if (!fs.existsSync(absTarget)) {
    throw new CliError(EXIT_CODES.NOT_FOUND, 'TARGET_NOT_FOUND', `Verification target "${target}" does not exist.`);
  }
  const targetStat = fs.lstatSync(absTarget);
  if (targetStat.isSymbolicLink()) {
    throw new CliError(EXIT_CODES.USAGE, 'SYMLINK_REJECTED', `Refusing to verify symlink target "${target}".`);
  }

  if (isBinder || targetStat.isDirectory()) {
    if (!targetStat.isDirectory()) {
      throw new CliError(EXIT_CODES.USAGE, 'NOT_A_DIRECTORY', `--binder target "${target}" must be a directory.`);
    }
    const realTarget = fs.realpathSync(absTarget);
    const manifestPath = path.join(realTarget, 'manifest.sha256.json');
    if (!fs.existsSync(manifestPath) || fs.lstatSync(manifestPath).isSymbolicLink()) {
      throw new CliError(EXIT_CODES.NOT_FOUND, 'MANIFEST_NOT_FOUND', `Missing manifest.sha256.json inside "${target}"`);
    }
    const manifestRaw = readBoundedFile(manifestPath, 1024 * 1024);
    const manifest = JSON.parse(manifestRaw);
    assertNoPrototypePollution(manifest);
    const files = new Map<string, string>();
    for (const art of manifest.artifacts ?? []) {
      if (
        typeof art?.filename !== 'string' ||
        art.filename.length === 0 ||
        art.filename.includes('/') ||
        art.filename.includes('\\') ||
        art.filename === '.' ||
        art.filename === '..'
      ) {
        throw new CliError(EXIT_CODES.USAGE, 'INVALID_MANIFEST_FILENAME', 'Manifest contains unsafe artifact filename');
      }
      const fpath = path.resolve(realTarget, art.filename);
      if (!isWithinRoot(realTarget, fpath)) {
        throw new CliError(EXIT_CODES.USAGE, 'PATH_TRAVERSAL_REJECTED', 'Manifest artifact escapes binder directory');
      }
      if (fs.existsSync(fpath)) {
        const fst = fs.lstatSync(fpath);
        if (fst.isSymbolicLink() || !fst.isFile()) {
          throw new CliError(EXIT_CODES.USAGE, 'SYMLINK_REJECTED', `Refusing to read non-regular artifact "${art.filename}"`);
        }
        files.set(art.filename, readBoundedFile(fpath, 10 * 1024 * 1024));
      }
    }
    const pubKey = pubkeyArg || jwksArg
      ? await resolveVerifyKey(pubkeyArg, jwksArg, String(manifest.keyId ?? ''), io, allowLocalhost)
      : undefined;
    const res = await verifyEvidenceBinderPackage({ manifest, files, publicKeyJwk: pubKey });
    const out = {
      ok: res.valid,
      kind: 'evidence_binder',
      binderId: manifest.binderId,
      binderChainSha256: manifest.binderChainSha256,
      reasons: res.reasons,
    };
    if (format === 'json') emitJson(io, out);
    else io.stdout(`${res.valid ? 'VERIFIED' : 'FAILED'}: binder ${manifest.binderId} (${res.reasons.join(', ') || 'all 6 artifacts match RFC-8785 SHA-256'})\n`);
    return res.valid ? EXIT_CODES.CLEAN : EXIT_CODES.ERROR;
  }

  const raw = readBoundedFile(resolveSafeInputFile(target, io.cwd), 2 * 1024 * 1024);
  const parsedJson = JSON.parse(raw) as unknown;
  assertNoPrototypePollution(parsedJson);
  assertZeroCustomerPayload(parsedJson, 'verify-receipt');
  const receipt = (
    parsedJson && typeof parsedJson === 'object' && 'receipt' in parsedJson
      ? (parsedJson as { receipt: NotaryReceipt }).receipt
      : parsedJson
  ) as NotaryReceipt;

  const key = await resolveVerifyKey(pubkeyArg, jwksArg, receipt.keyId ?? '', io, allowLocalhost);
  const verifyRes = await verifyNotaryReceipt(receipt, key);
  const output = {
    ok: verifyRes.valid,
    receiptId: receipt.receiptId,
    repository: receipt.repository,
    prNumber: receipt.prNumber,
    keyId: receipt.keyId,
    chainHash: receipt.chainHash,
    signatureValid: verifyRes.signatureValid,
    chainHashValid: verifyRes.chainHashValid,
    rfc3161Checked: verifyRes.rfc3161Checked,
    rfc3161Valid: verifyRes.rfc3161Valid,
    ...(verifyRes.rfc3161GenTime ? { rfc3161GenTime: verifyRes.rfc3161GenTime } : {}),
    ...(verifyRes.reason ? { reason: verifyRes.reason } : {}),
  };

  if (format === 'json') {
    emitJson(io, output);
  } else {
    io.stdout(
      `${verifyRes.valid ? 'VERIFIED' : 'VERIFICATION FAILED'}: ${receipt.receiptId} (${receipt.repository}#${receipt.prNumber}) sig=${verifyRes.signatureValid} chain=${verifyRes.chainHashValid}${verifyRes.rfc3161Checked ? ` rfc3161=${verifyRes.rfc3161Valid}` : ''}${verifyRes.reason ? ` — ${verifyRes.reason}` : ''}\n`,
    );
  }

  return verifyRes.valid ? EXIT_CODES.CLEAN : EXIT_CODES.ERROR;
}

async function handleInitHooks(parsed: ParsedArgs, io: CliIo, format: 'json' | 'terminal' | 'markdown'): Promise<number> {
  const dryRun = boolFlag(parsed.flags, 'dry-run');
  const force = boolFlag(parsed.flags, 'force');
  const dirArg = parsed.positionals[0] ?? strFlag(parsed.flags, 'dir') ?? io.cwd;
  const agent = (strFlag(parsed.flags, 'agent') ?? 'auto').toLowerCase();

  const validAgents = new Set(['auto', 'claude-code', 'codex', 'cursor', 'devin']);
  if (!validAgents.has(agent)) {
    throw new CliError(EXIT_CODES.USAGE, 'INVALID_AGENT', `Unsupported --agent "${agent}". Expected auto | claude-code | codex | cursor | devin.`);
  }

  const gitRoot = findGitRoot(path.resolve(io.cwd, dirArg));
  if (!gitRoot) {
    throw new CliError(EXIT_CODES.NOT_FOUND, 'GIT_REPO_NOT_FOUND', `No .git directory found from "${dirArg}".`);
  }

  const hooksDir = path.join(gitRoot, '.git', 'hooks');
  const prepPath = path.join(hooksDir, 'prepare-commit-msg');
  const postPath = path.join(hooksDir, 'post-commit');
  const configPath = path.join(gitRoot, '.mergenotary', 'config.json');

  if (!dryRun && !force) {
    for (const [hookName, hookPath] of [
      ['prepare-commit-msg', prepPath],
      ['post-commit', postPath],
    ] as const) {
      if (fs.existsSync(hookPath)) {
        const existing = readBoundedFile(hookPath, 64 * 1024);
        if (existing && !existing.includes('MergeNotary')) {
          throw new CliError(
            EXIT_CODES.USAGE,
            'EXISTING_HOOK_CONFLICT',
            `Existing non-MergeNotary git hook found at .git/hooks/${hookName}. Pass --force to overwrite.`,
          );
        }
      }
    }
  }

  const keyInfo = await ensureLocalHookSigningKey(gitRoot, dryRun);
  const configObj = {
    schemaVersion: 'mergenotary.hook-config.v1',
    defaultAgent: agent,
    zeroCodeInvariant: true,
    keyId: keyInfo.keyPair.keyId,
    publicKeyJwk: keyInfo.keyPair.publicKeyJwk,
    digestsDir: '.mergenotary/digests',
  };

  if (!dryRun) {
    writeContainedRegularFile(gitRoot, prepPath, buildPrepareCommitMsgHookScript(), 0o755);
    writeContainedRegularFile(gitRoot, postPath, buildPostCommitHookScript(), 0o755);
    writeContainedRegularFile(gitRoot, configPath, `${JSON.stringify(configObj, null, 2)}\n`, 0o644);
  }

  const result = {
    ok: true,
    dryRun,
    gitRoot,
    keyId: keyInfo.keyPair.keyId,
    keyCreated: keyInfo.created,
    signingKeyPath: '.git/mergenotary-key.jwk',
    hooks: ['.git/hooks/prepare-commit-msg', '.git/hooks/post-commit'],
    configPath: '.mergenotary/config.json',
    zeroCodeInvariant: 'Private key kept in .git/; hooks compute SHA-256 prompt/diff digests locally with zero code egress.',
  };

  if (format === 'json') emitJson(io, result);
  else io.stdout(`${dryRun ? '[DRY-RUN] Would install' : 'Installed'} MergeNotary zero-code hooks in ${gitRoot} (keyId=${keyInfo.keyPair.keyId}).\n`);

  return dryRun ? EXIT_CODES.DRY_RUN : EXIT_CODES.CLEAN;
}

async function handleHookRecord(parsed: ParsedArgs, io: CliIo, format: 'json' | 'terminal' | 'markdown'): Promise<number> {
  const dryRun = boolFlag(parsed.flags, 'dry-run');
  const trailerOnly = boolFlag(parsed.flags, 'trailer');
  const dirArg = strFlag(parsed.flags, 'dir') ?? io.cwd;
  const gitRoot = findGitRoot(path.resolve(io.cwd, dirArg));
  if (!gitRoot) {
    throw new CliError(EXIT_CODES.NOT_FOUND, 'GIT_REPO_NOT_FOUND', `No .git directory found from "${dirArg}".`);
  }

  const rawAgent = (strFlag(parsed.flags, 'agent') ?? io.env.MERGENOTARY_AGENT ?? 'claude-code').toLowerCase();
  const allowedTools = new Set(['claude-code', 'codex', 'cursor', 'devin', 'copilot', 'other']);
  const agentTool = (allowedTools.has(rawAgent) ? rawAgent : 'other') as AgentSessionDigestPayload['agentTool'];
  const model = strFlag(parsed.flags, 'model') ?? io.env.MERGENOTARY_MODEL ?? 'unspecified';
  const operatorId = strFlag(parsed.flags, 'operator') ?? io.env.MERGENOTARY_OPERATOR ?? io.env.USER ?? 'local-operator';
  const commitSha = strFlag(parsed.flags, 'commit');
  if (commitSha !== undefined && !/^[0-9a-f]{7,40}$/i.test(commitSha)) {
    throw new CliError(EXIT_CODES.USAGE, 'INVALID_COMMIT_SHA', '--commit must be a 7-40 character hex commit SHA');
  }
  const repoSlug = strFlag(parsed.flags, 'repo') ?? detectRepoSlugFromGitDir(gitRoot) ?? undefined;

  let promptSha256 = strFlag(parsed.flags, 'prompt-hash') ?? io.env.MERGENOTARY_PROMPT_SHA256;
  const promptFile = strFlag(parsed.flags, 'prompt-file');
  if (!promptSha256 && promptFile) {
    const absPrompt = resolveSafeInputFile(promptFile, io.cwd);
    promptSha256 = computeLocalContentSha256(readBoundedFile(absPrompt, 2 * 1024 * 1024));
  }
  if (!promptSha256) promptSha256 = '0'.repeat(64);
  if (!/^[0-9a-f]{64}$/i.test(promptSha256)) {
    throw new CliError(EXIT_CODES.USAGE, 'INVALID_PROMPT_HASH', '--prompt-hash must be a 64-char SHA-256 hex digest');
  }

  const diffSha256 = strFlag(parsed.flags, 'diff-hash') ?? io.env.MERGENOTARY_DIFF_SHA256 ?? '0'.repeat(64);
  if (!/^[0-9a-f]{64}$/i.test(diffSha256)) {
    throw new CliError(EXIT_CODES.USAGE, 'INVALID_DIFF_HASH', '--diff-hash must be a 64-char SHA-256 hex digest');
  }

  const keyInfo = await ensureLocalHookSigningKey(gitRoot, dryRun);
  const digestId = `msd_${randomHex(8)}`;
  const digest = await createSignedSessionDigest({
    digestId,
    repository: repoSlug,
    operatorId,
    agentTool,
    model,
    promptSha256,
    diffSha256,
    commitSha,
    createdAt: io.now?.toISOString(),
    privateKeyJwk: keyInfo.keyPair.privateKeyJwk,
    publicKeyJwk: keyInfo.keyPair.publicKeyJwk,
    keyId: keyInfo.keyPair.keyId,
  });

  const relOut = `.mergenotary/digests/${commitSha ? commitSha.slice(0, 12) : digestId}.json`;
  if (!dryRun && !trailerOnly) {
    writeContainedRegularFile(gitRoot, relOut, `${JSON.stringify(digest, null, 2)}\n`, 0o644);
  }

  if (trailerOnly) {
    io.stdout(
      [
        `MergeNotary-Operator: ${operatorId}`,
        `MergeNotary-Agent: ${agentTool}`,
        `MergeNotary-Model: ${model}`,
        `MergeNotary-Prompt-SHA256: ${digest.promptSha256}`,
        `MergeNotary-Diff-SHA256: ${digest.diffSha256}`,
        `MergeNotary-Digest-Sig: ${digest.signatureB64Url}`,
        '',
      ].join('\n'),
    );
    return dryRun ? EXIT_CODES.DRY_RUN : EXIT_CODES.CLEAN;
  }

  if (format === 'json') {
    emitJson(io, { ok: true, dryRun, path: relOut, digest });
  } else {
    io.stdout(`${dryRun ? '[DRY-RUN] ' : ''}Recorded signed Agent Session Digest ${digestId} -> ${relOut}\n`);
  }
  return dryRun ? EXIT_CODES.DRY_RUN : EXIT_CODES.CLEAN;
}

async function handleNotarize(parsed: ParsedArgs, io: CliIo, format: 'json' | 'terminal' | 'markdown'): Promise<number> {
  const dryRun = boolFlag(parsed.flags, 'dry-run');
  const noFail = boolFlag(parsed.flags, 'no-fail');
  const allowLocalhost = boolFlag(parsed.flags, 'allow-insecure-localhost');
  const inputFile = strFlag(parsed.flags, 'input');
  const eventPath = strFlag(parsed.flags, 'event-path');
  const prFlag = strFlag(parsed.flags, 'pr');
  const apiUrl = strFlag(parsed.flags, 'api-url');
  const apiKeyEnv = strFlag(parsed.flags, 'api-key-env') ?? 'MERGENOTARY_API_KEY';
  const apiKey = strFlag(parsed.flags, 'api-key') ?? io.env[apiKeyEnv];
  const outFile = strFlag(parsed.flags, 'out');

  let prInput: PullRequestEvidenceInput;

  if (inputFile) {
    const abs = resolveSafeInputFile(inputFile, io.cwd);
    const parsedJson = JSON.parse(readBoundedFile(abs)) as unknown;
    assertNoPrototypePollution(parsedJson);
    assertZeroCustomerPayload(parsedJson, 'notarize-input');
    prInput = parsedJson as PullRequestEvidenceInput;
  } else {
    let prNumber = prFlag ? Number.parseInt(prFlag, 10) : NaN;
    let repoSlug = strFlag(parsed.flags, 'repo') ?? io.env.GITHUB_REPOSITORY ?? detectRepoSlugFromGitDir(io.cwd) ?? '';

    if (eventPath && fs.existsSync(path.resolve(io.cwd, eventPath))) {
      const evJson = JSON.parse(readBoundedFile(resolveSafeInputFile(eventPath, io.cwd))) as {
        pull_request?: { number?: number };
        repository?: { full_name?: string };
      };
      assertNoPrototypePollution(evJson);
      if (!Number.isInteger(prNumber) && evJson.pull_request?.number) prNumber = evJson.pull_request.number;
      if (!repoSlug && evJson.repository?.full_name) repoSlug = evJson.repository.full_name;
    }

    if (!repoSlug || !Number.isInteger(prNumber) || prNumber < 1) {
      throw new CliError(EXIT_CODES.USAGE, 'MISSING_PR_TARGET', 'Provide --input <pr.json> or --repo <owner/repo> --pr <number>');
    }

    const ghApiUrl = strFlag(parsed.flags, 'github-api');
    const tokenRes = resolveGitHubToken(io.env, {
      tokenEnvName: strFlag(parsed.flags, 'token-env'),
      apiBaseUrl: ghApiUrl,
      ghAuthFallback: io.resolveGhToken,
    });
    if (!tokenRes.token) {
      throw new CliError(EXIT_CODES.AUTH, 'GITHUB_AUTH_REQUIRED', 'GitHub token required to fetch PR metadata for notarization.');
    }

    const gitRoot = findGitRoot(io.cwd);
    const localSessionDigests = gitRoot ? loadLocalSessionDigests(gitRoot) : [];
    const workflowRuns = await fetchRepoWorkflowRuns({
      repository: repoSlug,
      token: tokenRes.token,
      apiBaseUrl: ghApiUrl,
      fetchImpl: io.fetchImpl,
      allowInsecureLocalhost: allowLocalhost,
    });

    prInput = await fetchSinglePullRequestEvidence({
      repository: repoSlug,
      prNumber,
      token: tokenRes.token,
      apiBaseUrl: ghApiUrl,
      fetchImpl: io.fetchImpl,
      allowInsecureLocalhost: allowLocalhost,
      workflowRuns,
      localSessionDigests,
    });
  }

  assertZeroCustomerPayload(prInput, 'notarize-payload');
  const evaluation = await evaluatePullRequestSod(prInput, {
    strictBotAttribution: boolFlag(parsed.flags, 'strict-bot-attribution'),
  });

  if (dryRun) {
    const payload = { ok: true, dryRun: true, exitCode: EXIT_CODES.DRY_RUN, evaluation };
    if (format === 'json') emitJson(io, payload);
    else io.stdout(`Dry-run PR #${evaluation.prNumber}: verdict=${evaluation.verdict} findings=${evaluation.findings.length}\n`);
    return EXIT_CODES.DRY_RUN;
  }

  let remoteReceipt: NotaryReceipt | null = null;
  if (apiUrl) {
    if (!apiKey) {
      throw new CliError(EXIT_CODES.AUTH, 'API_KEY_REQUIRED', `Missing MergeNotary API key (--api-key or ${apiKeyEnv}).`);
    }
    const safeEndpoint = validateOutboundUrl(`${apiUrl.replace(/\/+$/, '')}/api/v1/notarize`, {
      allowInsecureLocalhost: allowLocalhost,
    });
    const bodyObj = { pr: prInput, evaluation };
    assertZeroCustomerPayload(bodyObj, 'notarize-upload');
    const fetchFn = io.fetchImpl ?? globalThis.fetch.bind(globalThis);
    const resp = await fetchFn(safeEndpoint.toString(), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey.trim()}`,
      },
      body: JSON.stringify(bodyObj),
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
    if (resp.status === 401 || resp.status === 403) {
      throw new CliError(EXIT_CODES.AUTH, 'NOTARY_AUTH_FAILED', `Notary API rejected credentials (${resp.status})`);
    }
    if (!resp.ok) {
      throw new CliError(EXIT_CODES.ERROR, 'NOTARY_UPLOAD_FAILED', `Notary API failed with HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as { receipt?: NotaryReceipt };
    remoteReceipt = data.receipt ?? null;
  }

  const outData = remoteReceipt ? { ok: evaluation.sodCompliant, evaluation, receipt: remoteReceipt } : { ok: evaluation.sodCompliant, evaluation };
  if (outFile) {
    writeContainedRegularFile(io.cwd, outFile, `${JSON.stringify(remoteReceipt ?? outData, null, 2)}\n`);
  }

  if (format === 'json') emitJson(io, outData);
  else io.stdout(`PR #${evaluation.prNumber} verdict=${evaluation.verdict.toUpperCase()} findings=${evaluation.findings.length}${remoteReceipt ? ` receipt=${remoteReceipt.receiptId}` : ''}\n`);

  if (evaluation.verdict === 'fail' && !noFail) {
    return EXIT_CODES.SOD_VIOLATION;
  }
  return EXIT_CODES.CLEAN;
}

async function handleBinder(parsed: ParsedArgs, io: CliIo, format: 'json' | 'terminal' | 'markdown'): Promise<number> {
  const dryRun = boolFlag(parsed.flags, 'dry-run');
  const demo = boolFlag(parsed.flags, 'demo');
  const inputFile = strFlag(parsed.flags, 'input');
  const outDir = strFlag(parsed.flags, 'out-dir') ?? 'mergenotary-binder';
  const sampleSizeRaw = strFlag(parsed.flags, 'sample-size');
  const sampleSize = sampleSizeRaw ? Number.parseInt(sampleSizeRaw, 10) : 25;
  const seed = strFlag(parsed.flags, 'seed');
  const frameworkRaw = strFlag(parsed.flags, 'framework');
  const frameworkMap: Readonly<Record<string, ComplianceFrameworkId>> = {
    soc2: 'SOC2_CC8_1',
    iso27001: 'ISO27001_A_8_32',
    iso42001: 'ISO42001',
    hipaa: 'HIPAA',
    dora: 'DORA',
  };
  const frameworks = frameworkRaw
    ? frameworkRaw
        .split(',')
        .map((s) => frameworkMap[s.trim().toLowerCase()])
        .filter((v): v is ComplianceFrameworkId => Boolean(v))
    : undefined;

  let report: RepositoryAuditReport;
  if (inputFile) {
    const raw = readBoundedFile(resolveSafeInputFile(inputFile, io.cwd));
    const parsedJson = JSON.parse(raw) as unknown;
    assertNoPrototypePollution(parsedJson);
    assertZeroCustomerPayload(parsedJson, 'binder-input');
    report = parsedJson as RepositoryAuditReport;
  } else if (demo) {
    const repo = strFlag(parsed.flags, 'repo') ?? 'acme-ai-eng/payments-api';
    const prs = await createDemoPullRequests(repo);
    report = await evaluateRepositoryAudit(repo, prs);
  } else {
    throw new CliError(EXIT_CODES.USAGE, 'BINDER_INPUT_REQUIRED', 'Pass --input <audit-report.json> or --demo');
  }

  const pkg = await buildEvidenceBinderPackage({
    binderId: `bnd_${sha256Hex(`${report.repository}:${report.generatedAt}`).slice(0, 16)}`,
    orgId: report.repository.split('/')[0] ?? 'local',
    report,
    sampleSize,
    seed,
    frameworks,
  });

  if (dryRun) {
    const out = {
      ok: true,
      dryRun: true,
      outDir,
      manifest: pkg.manifest,
      artifacts: pkg.artifacts.map((a) => ({ filename: a.filename, sha256: a.sha256, byteLength: a.byteLength })),
    };
    if (format === 'json') emitJson(io, out);
    else io.stdout(`[DRY-RUN] Would write ${pkg.artifacts.length} RFC-8785 artifacts to ${outDir}.\n`);
    return EXIT_CODES.DRY_RUN;
  }

  for (const art of pkg.artifacts) {
    writeContainedRegularFile(io.cwd, path.join(outDir, art.filename), art.content);
  }

  const res = {
    ok: true,
    outDir,
    binderId: pkg.manifest.binderId,
    binderChainSha256: pkg.manifest.binderChainSha256,
    exportBundleSha256: pkg.manifest.exportBundleSha256,
    sampleSeed: pkg.manifest.sampleSeed,
    artifacts: pkg.manifest.artifacts,
  };
  if (format === 'json') emitJson(io, res);
  else io.stdout(`Wrote 6-artifact RFC-8785 auditor binder to ${outDir} (chain=${pkg.manifest.binderChainSha256}).\n`);
  return EXIT_CODES.CLEAN;
}

export async function runCli(argv: readonly string[], ioOverrides?: Partial<CliIo>): Promise<number> {
  const base = defaultIo();
  const io: CliIo = {
    stdout: ioOverrides?.stdout ?? base.stdout,
    stderr: ioOverrides?.stderr ?? base.stderr,
    env: ioOverrides?.env ?? base.env,
    cwd: ioOverrides?.cwd ?? base.cwd,
    isTty: ioOverrides?.isTty ?? base.isTty,
    fetchImpl: ioOverrides?.fetchImpl,
    resolveGhToken: ioOverrides?.resolveGhToken,
    noColor: ioOverrides?.noColor,
    now: ioOverrides?.now,
  };

  let wantJson = argv.includes('--json') || !io.isTty;

  try {
    const parsed = parseArgv(argv);
    const format = resolveOutputFormat(parsed, io);
    wantJson = format === 'json';

    if (boolFlag(parsed.flags, 'version') && !parsed.command) {
      if (wantJson) emitJson(io, { name: '@mergenotary/cli', version: CLI_VERSION });
      else io.stdout(`${CLI_VERSION}\n`);
      return EXIT_CODES.CLEAN;
    }

    if (!parsed.command || parsed.command === 'help' || boolFlag(parsed.flags, 'help')) {
      if (wantJson && !boolFlag(parsed.flags, 'help') && !parsed.command) {
        emitJson(io, {
          name: '@mergenotary/cli',
          version: CLI_VERSION,
          commands: ['audit', 'verify', 'init-hooks', 'hook record', 'notarize', 'binder'],
          exitCodes: EXIT_CODES,
        });
      } else {
        io.stdout(renderHelpText());
      }
      return EXIT_CODES.CLEAN;
    }

    const fullCmd = parsed.subcommand ? `${parsed.command} ${parsed.subcommand}` : parsed.command;
    switch (fullCmd) {
      case 'audit':
        return await handleAudit(parsed, io, format);
      case 'verify':
        return await handleVerify(parsed, io, format);
      case 'init-hooks':
        return await handleInitHooks(parsed, io, format);
      case 'hook record':
        return await handleHookRecord(parsed, io, format);
      case 'notarize':
        return await handleNotarize(parsed, io, format);
      case 'binder':
        return await handleBinder(parsed, io, format);
      default:
        throw new CliError(
          EXIT_CODES.USAGE,
          'UNKNOWN_COMMAND',
          `Unknown command "${fullCmd}". Run "mergenotary --help" for valid commands.`,
          {
            summary: 'Check available commands.',
            commands: ['mergenotary audit . --json', 'mergenotary verify receipt.json --pubkey key.jwk', 'mergenotary init-hooks'],
          },
        );
    }
  } catch (err) {
    let exitCode: ExitCode = EXIT_CODES.ERROR;
    let code = 'RUNTIME_ERROR';
    let message = err instanceof Error ? err.message : String(err);
    let remediation = {
      summary: 'Review command arguments and diagnostics.',
      commands: ['mergenotary --help'],
      docsUrl: 'https://mergenotary.dev/docs',
    };

    if (err instanceof CliError) {
      exitCode = err.exitCode;
      code = err.code;
      message = err.message;
      remediation = err.remediation;
    } else if (err instanceof RawSecretDetectedError || err instanceof CustomerPayloadRejectedError) {
      exitCode = EXIT_CODES.USAGE;
      code = err.code;
      message = err.message;
      remediation = {
        summary: 'Remove raw credentials, git diffs, source code, prompts, and plaintext emails; submit metadata/SHA-256 digests only.',
        commands: ['mergenotary hook record --prompt-hash <sha256> --diff-hash <sha256>'],
        docsUrl: 'https://mergenotary.dev/security',
      };
    }

    const safeMessage = redactSecrets(sanitizeTerminalText(message));
    if (wantJson) {
      emitJson(io, {
        ok: false,
        exitCode,
        error: {
          code,
          message: safeMessage,
          remediation,
        },
      });
    }
    io.stderr(`Error [${code}]: ${safeMessage}\n`);
    return exitCode;
  }
}
