import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  AUDIT_GENESIS_HASH,
  evaluatePullRequestSod,
  EXIT_CODES,
  generateEd25519KeyPair,
  signNotaryReceipt,
} from '../../core/src/index.ts';
import { runCli } from '../src/index.ts';

function runCaptured(
  argv: readonly string[],
  opts: {
    cwd?: string;
    env?: Record<string, string | undefined>;
    isTty?: boolean;
    fetchImpl?: typeof fetch;
    resolveGhToken?: () => string | null;
  } = {},
) {
  let out = '';
  let err = '';
  return runCli(argv, {
    stdout: (chunk) => {
      out += chunk;
    },
    stderr: (chunk) => {
      err += chunk;
    },
    cwd: opts.cwd ?? process.cwd(),
    env: opts.env ?? {},
    isTty: opts.isTty ?? false,
    fetchImpl: opts.fetchImpl,
    resolveGhToken: opts.resolveGhToken ?? (() => null),
    noColor: true,
    now: new Date('2026-11-30T18:00:00Z'),
  }).then((code) => ({ code, stdout: out, stderr: err }));
}

test('CLI auto-JSON on non-TTY, strict stdout/stderr split & demo audit exit code 5', async () => {
  const res = await runCaptured(['audit', '--demo'], { isTty: false });
  assert.equal(res.code, EXIT_CODES.SOD_VIOLATION);
  // stdout must be pure parseable JSON
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.schemaVersion, 'mergenotary.audit.v1');
  assert.equal(parsed.totalPrsScanned, 4);
  assert.equal(parsed.deterministicBotFindings.length, 2); // PR #42 MN-SOD-001, PR #43 MN-SOD-004
  assert.equal(parsed.externalLocalAgentFindings.length, 1); // PR #45 MN-SOD-006
  assert.match(res.stderr, /\[mergenotary\]/);

  // With --no-fail, exit code is 0
  const cleanExit = await runCaptured(['audit', '--demo', '--no-fail', '--json'], { isTty: true });
  assert.equal(cleanExit.code, EXIT_CODES.CLEAN);
});

test('CLI semantic exit codes: 2=usage, 3=not-found, 4=auth, 10=dry-run', async () => {
  const usageRes = await runCaptured(['audit', '--bogus-flag', '--json']);
  assert.equal(usageRes.code, EXIT_CODES.USAGE);
  const usageJson = JSON.parse(usageRes.stdout);
  assert.equal(usageJson.ok, false);
  assert.equal(usageJson.exitCode, 2);
  assert.ok(Array.isArray(usageJson.error.remediation.commands));

  const notFoundRes = await runCaptured(['verify', '/nonexistent/receipt-999.json', '--pubkey', '{}', '--json']);
  assert.equal(notFoundRes.code, EXIT_CODES.NOT_FOUND);

  const tmpEmpty = fs.mkdtempSync(path.join(os.tmpdir(), 'mn-cli-auth-'));
  try {
    const authRes = await runCaptured(['audit', '--repo', 'acme/api', '--json'], {
      cwd: tmpEmpty,
      env: {},
      resolveGhToken: () => null,
    });
    assert.equal(authRes.code, EXIT_CODES.AUTH);
    const authJson = JSON.parse(authRes.stdout);
    assert.equal(authJson.error.code, 'GITHUB_AUTH_REQUIRED');
    assert.ok(authJson.error.remediation.commands.includes('gh auth login'));

    const dryRes = await runCaptured(['audit', '--repo', 'acme/api', '--dry-run', '--json'], {
      cwd: tmpEmpty,
      env: { GITHUB_TOKEN: 'ghp_testtoken1234567890abcdef' },
    });
    assert.equal(dryRes.code, EXIT_CODES.DRY_RUN);
    const dryJson = JSON.parse(dryRes.stdout);
    assert.equal(dryJson.dryRun, true);
  } finally {
    fs.rmSync(tmpEmpty, { recursive: true, force: true });
  }
});

test('CLI live audit detects .git/config remote, uses gh auth fallback & catches SoD violations', async () => {
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mn-cli-repo-'));
  try {
    fs.mkdirSync(path.join(repoDir, '.git'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, '.git', 'config'),
      '[remote "origin"]\n\turl = git@github.com:acme/checkout-svc.git\n',
      'utf8',
    );

    const mockFetch: typeof fetch = async (input) => {
      const url = new URL(String(input));
      const p = url.pathname;
      if (p.endsWith('/actions/runs')) {
        return new Response(
          JSON.stringify({
            workflow_runs: [
              {
                id: 77,
                event: 'issue_comment',
                triggering_actor: { login: 'alice' },
                head_branch: 'claude/patch-1',
                created_at: '2026-11-29T10:00:00Z',
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (p.endsWith('/pulls')) {
        return new Response(
          JSON.stringify([
            {
              number: 101,
              state: 'closed',
              user: { login: 'claude-code-action[bot]', type: 'Bot' },
              created_at: '2026-11-29T10:01:00Z',
              merged_at: '2026-11-29T10:15:00Z',
              updated_at: '2026-11-29T10:15:00Z',
              base: { ref: 'main' },
              head: { ref: 'claude/patch-1', sha: 'a'.repeat(40) },
            },
          ]),
          { status: 200 },
        );
      }
      if (p.endsWith('/pulls/101')) {
        return new Response(
          JSON.stringify({
            number: 101,
            state: 'closed',
            user: { login: 'claude-code-action[bot]', type: 'Bot' },
            created_at: '2026-11-29T10:01:00Z',
            merged_at: '2026-11-29T10:15:00Z',
            updated_at: '2026-11-29T10:15:00Z',
            merged_by: { login: 'alice', type: 'User' },
            base: { ref: 'main' },
            head: { ref: 'claude/patch-1', sha: 'a'.repeat(40) },
          }),
          { status: 200 },
        );
      }
      if (p.endsWith('/pulls/101/reviews')) {
        return new Response(
          JSON.stringify([
            {
              id: 1,
              user: { login: 'alice', type: 'User' },
              state: 'APPROVED',
              submitted_at: '2026-11-29T10:12:00Z',
              commit_id: 'a'.repeat(40),
            },
          ]),
          { status: 200 },
        );
      }
      if (p.endsWith('/pulls/101/commits')) {
        return new Response(JSON.stringify([{ sha: 'a'.repeat(40), author: { login: 'claude-code-action[bot]' } }]), { status: 200 });
      }
      if (p.endsWith('/issues/101/comments')) {
        return new Response(JSON.stringify([{ user: { login: 'alice', type: 'User' }, created_at: '2026-11-29T09:59:00Z', body: '@claude please fix' }]), { status: 200 });
      }
      if (p.endsWith('/issues/101/timeline')) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      return new Response('Not found', { status: 404 });
    };

    const res = await runCaptured(['audit', '.', '--json'], {
      cwd: repoDir,
      fetchImpl: mockFetch,
      resolveGhToken: () => 'gho_mocktoken1234567890abcdef',
    });
    assert.equal(res.code, EXIT_CODES.SOD_VIOLATION);
    const report = JSON.parse(res.stdout);
    assert.equal(report.repository, 'acme/checkout-svc');
    assert.equal(report.deterministicBotFindings[0].ruleId, 'MN-SOD-001');
    assert.equal(report.deterministicBotFindings[0].triggerActor, 'alice');
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('CLI init-hooks, hook record, binder export & offline verify round-trip', async () => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mn-cli-hooks-'));
  try {
    fs.mkdirSync(path.join(workDir, '.git'), { recursive: true });
    fs.writeFileSync(
      path.join(workDir, '.git', 'config'),
      '[remote "origin"]\n\turl = https://github.com/acme/repo-hooks.git\n',
      'utf8',
    );

    // 1. Dry-run init-hooks -> exit 10, nothing written
    const dryHooks = await runCaptured(['init-hooks', '.', '--dry-run', '--json'], { cwd: workDir });
    assert.equal(dryHooks.code, EXIT_CODES.DRY_RUN);
    assert.equal(fs.existsSync(path.join(workDir, '.git', 'mergenotary-key.jwk')), false);

    // 2. Real init-hooks -> exit 0, writes hooks, key, config
    const initRes = await runCaptured(['init-hooks', '.', '--yes', '--json'], { cwd: workDir });
    assert.equal(initRes.code, EXIT_CODES.CLEAN);
    assert.equal(fs.existsSync(path.join(workDir, '.git', 'hooks', 'prepare-commit-msg')), true);
    assert.equal(fs.existsSync(path.join(workDir, '.git', 'hooks', 'post-commit')), true);
    assert.equal(fs.existsSync(path.join(workDir, '.git', 'mergenotary-key.jwk')), true);

    // 3. Record local zero-code Session Digest
    const recRes = await runCaptured(
      [
        'hook',
        'record',
        '--agent',
        'claude-code',
        '--model',
        'claude-sonnet-4',
        '--operator',
        'alice',
        '--prompt-hash',
        'c'.repeat(64),
        '--diff-hash',
        'd'.repeat(64),
        '--commit',
        '1'.repeat(40),
        '--json',
      ],
      { cwd: workDir },
    );
    assert.equal(recRes.code, EXIT_CODES.CLEAN);
    const recJson = JSON.parse(recRes.stdout);
    assert.equal(recJson.digest.operatorId, 'alice');
    assert.equal(recJson.digest.promptSha256, 'c'.repeat(64));

    // 4. Export 6-artifact binder and verify it offline
    const binderRes = await runCaptured(['binder', '--demo', '--out-dir', 'out-binder', '--seed', 's1', '--json'], {
      cwd: workDir,
    });
    assert.equal(binderRes.code, EXIT_CODES.CLEAN);

    const verifyBinderRes = await runCaptured(['verify', 'out-binder', '--binder', '--json'], { cwd: workDir });
    assert.equal(verifyBinderRes.code, EXIT_CODES.CLEAN);
    assert.equal(JSON.parse(verifyBinderRes.stdout).ok, true);

    // 5. Offline receipt verification & tamper detection
    const kp = await generateEd25519KeyPair('verify-test');
    const ev = await evaluatePullRequestSod({
      repository: 'acme/repo-hooks',
      prNumber: 7,
      baseBranch: 'main',
      headBranch: 'bot/fix',
      headSha: 'e'.repeat(40),
      state: 'merged',
      prAuthor: 'codex-action[bot]',
      openedAt: '2026-11-30T09:00:00Z',
      mergedAt: '2026-11-30T09:30:00Z',
      mergedBy: 'carol',
      reviews: [{ reviewer: 'carol', state: 'APPROVED', submittedAt: '2026-11-30T09:20:00Z', commitId: 'e'.repeat(40) }],
      commits: [{ sha: 'e'.repeat(40) }],
      workflowRuns: [{ id: 2, triggeringActor: 'bob', headBranch: 'bot/fix', createdAt: '2026-11-30T08:59:00Z' }],
    });
    const receipt = await signNotaryReceipt({
      receiptId: 'rcpt_cli_01',
      orgId: 'org_acme',
      evaluation: ev,
      logIndex: 1,
      prevChainHash: AUDIT_GENESIS_HASH,
      privateKeyJwk: kp.privateKeyJwk,
      keyId: kp.keyId,
    });
    fs.writeFileSync(path.join(workDir, 'receipt.json'), JSON.stringify(receipt, null, 2));
    fs.writeFileSync(path.join(workDir, 'pubkey.jwk'), JSON.stringify({ ...kp.publicKeyJwk, kid: kp.keyId }, null, 2));

    const verOk = await runCaptured(['verify', 'receipt.json', '--pubkey', 'pubkey.jwk', '--json'], { cwd: workDir });
    assert.equal(verOk.code, EXIT_CODES.CLEAN);
    assert.equal(JSON.parse(verOk.stdout).ok, true);

    // Tamper receipt
    const tampered = { ...receipt, prNumber: 999 };
    fs.writeFileSync(path.join(workDir, 'receipt-bad.json'), JSON.stringify(tampered));
    const verBad = await runCaptured(['verify', 'receipt-bad.json', '--pubkey', 'pubkey.jwk', '--json'], { cwd: workDir });
    assert.equal(verBad.code, EXIT_CODES.ERROR);
    assert.equal(JSON.parse(verBad.stdout).ok, false);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});
