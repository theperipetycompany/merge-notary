import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  AUDIT_GENESIS_HASH,
  evaluatePullRequestSod,
  generateEd25519KeyPair,
  signNotaryReceipt,
} from '../../core/src/index.ts';
import { runAction, sanitizeLogLine } from '../src/index.ts';

test('Action fails closed on bot-proxy self-approval, writes outputs & notarizes via HTTPS endpoint', async () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'mn-action-'));
  const outputPath = path.join(ws, 'gh-output.txt');
  const summaryPath = path.join(ws, 'gh-summary.md');
  const kp = await generateEd25519KeyPair('action-test');

  try {
    const mockFetch: typeof fetch = async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname === '/api/v1/notarize') {
        const body = JSON.parse(String(init?.body)) as { pr: Parameters<typeof evaluatePullRequestSod>[0] };
        const ev = await evaluatePullRequestSod(body.pr);
        const receipt = await signNotaryReceipt({
          receiptId: 'rcpt_action_42',
          orgId: 'org_acme',
          evaluation: ev,
          logIndex: 1,
          prevChainHash: AUDIT_GENESIS_HASH,
          privateKeyJwk: kp.privateKeyJwk,
          keyId: kp.keyId,
        });
        return new Response(JSON.stringify({ ok: true, receipt }), { status: 201 });
      }
      if (url.pathname.endsWith('/pulls/42')) {
        return new Response(
          JSON.stringify({
            number: 42,
            state: 'open',
            user: { login: 'claude-code-action[bot]', type: 'Bot' },
            created_at: '2026-11-30T10:00:00Z',
            merged_at: null,
            updated_at: '2026-11-30T10:05:00Z',
            base: { ref: 'main' },
            head: { ref: 'claude/pr-42', sha: 'a'.repeat(40) },
          }),
          { status: 200 },
        );
      }
      if (url.pathname.endsWith('/pulls/42/reviews')) {
        return new Response(
          JSON.stringify([
            {
              id: 1,
              user: { login: 'alice', type: 'User' },
              state: 'APPROVED',
              submitted_at: '2026-11-30T10:04:00Z',
              commit_id: 'a'.repeat(40),
            },
          ]),
          { status: 200 },
        );
      }
      if (url.pathname.endsWith('/pulls/42/commits')) {
        return new Response(JSON.stringify([{ sha: 'a'.repeat(40), author: { login: 'claude-code-action[bot]' } }]), { status: 200 });
      }
      if (url.pathname.endsWith('/issues/42/comments')) {
        return new Response(JSON.stringify([{ user: { login: 'alice', type: 'User' }, created_at: '2026-11-30T09:59:00Z', body: '@claude fix' }]), { status: 200 });
      }
      if (url.pathname.endsWith('/issues/42/timeline')) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.pathname.endsWith('/actions/runs')) {
        return new Response(
          JSON.stringify({
            workflow_runs: [
              { id: 10, triggering_actor: { login: 'alice' }, head_branch: 'claude/pr-42', created_at: '2026-11-30T09:59:10Z' },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response('Not found', { status: 404 });
    };

    const res = await runAction({
      workspaceDir: ws,
      repository: 'acme/api',
      prNumber: 42,
      githubToken: 'ghs_secret_token_value',
      githubApiUrl: 'https://api.github.com',
      notaryUrl: 'https://mergenotary.dev',
      apiKey: 'mn_live_secret_api_key_value_1234',
      receiptOutput: 'mergenotary-receipt.json',
      githubOutputPath: outputPath,
      githubStepSummaryPath: summaryPath,
      fetchImpl: mockFetch,
      logger: () => {},
    });

    assert.equal(res.shouldFail, true);
    assert.equal(res.notarized, true);
    assert.equal(res.outputs['sod-status'], 'fail');
    assert.equal(res.outputs['trigger-actor'], 'alice');
    assert.equal(res.outputs['deterministic-bot-findings'], '1');
    assert.equal(res.outputs['receipt-id'], 'rcpt_action_42');
    assert.equal(fs.existsSync(path.join(ws, 'mergenotary-receipt.json')), true);
    assert.match(fs.readFileSync(summaryPath, 'utf8'), /MN-SOD-001/);

    const safeLine = sanitizeLogLine('error ::error::ghs_secret_token_value', ['ghs_secret_token_value']);
    assert.equal(safeLine.includes('ghs_secret_token_value'), false);
    assert.equal(safeLine.includes('::'), false);

    // Path traversal rejected
    await assert.rejects(() =>
      runAction({
        workspaceDir: ws,
        repository: 'acme/api',
        prNumber: 42,
        prInputOverride: {
          repository: 'acme/api',
          prNumber: 42,
          baseBranch: 'main',
          headBranch: 'b',
          headSha: 'a'.repeat(40),
          state: 'open',
          prAuthor: 'alice',
          openedAt: '2026-11-30T10:00:00Z',
          reviews: [],
          commits: [],
        },
        receiptOutput: '../escape.json',
        logger: () => {},
      }),
    );
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});
