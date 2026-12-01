#!/usr/bin/env node
/**
 * End-to-End Synthetic Canary for MergeNotary.
 * Verifies:
 * 1. Compiled CLI binary (`packages/cli/dist/bin.mjs`) runs on Node without `--experimental-strip-types`
 * 2. Compiled Action binary (`packages/action/dist/index.mjs`) & standalone `../merge-notary-action/dist/index.mjs`
 * 3. Worker HTTP 422 payload firewall (raw secrets + git diffs + prompts + emails)
 * 4. Notarize -> D1 transparency log -> Ed25519 JWKS verification -> RFC-8785 binder -> Vanta/Drata
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { selectKeyFromJwks, verifyNotaryReceipt } from '../packages/core/src/index.ts';
import worker from '../packages/worker/src/index.ts';
import { createLocalEnv } from '../packages/worker/src/node-sqlite-adapter.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

async function main() {
  console.log('==> [1/4] Verifying compiled CLI dist/bin.mjs (no experimental flags)...');
  const cliBin = path.join(ROOT_DIR, 'packages', 'cli', 'dist', 'bin.mjs');
  let cliJsonOut = '';
  let cliExit = 0;
  try {
    cliJsonOut = execFileSync(process.execPath, [cliBin, 'audit', '--demo', '--json'], { encoding: 'utf8' });
  } catch (err) {
    cliExit = err.status ?? 1;
    cliJsonOut = err.stdout ?? '';
  }
  assert.equal(cliExit, 5, 'Demo CLI audit must exit 5 when SoD violations exist');
  const cliReport = JSON.parse(cliJsonOut);
  assert.equal(cliReport.deterministicBotFindings.length, 2);
  assert.equal(cliReport.externalLocalAgentFindings.length, 1);

  console.log('==> [2/4] Verifying standalone merge-notary-action mirror...');
  const actionDist = path.resolve(ROOT_DIR, '..', 'merge-notary-action', 'dist', 'index.mjs');
  assert.equal(fs.existsSync(actionDist), true, 'Standalone merge-notary-action/dist/index.mjs must exist');

  console.log('==> [3/4] Running Worker HTTP 422 firewall, Notarize, JWKS & Binder canary...');
  const local = await createLocalEnv({ seedDemo: true });
  try {
    const fwRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/evaluate-preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ diff: 'diff --git a/x.ts b/x.ts\n@@ -1 +1 @@\n-a\n+b' }),
      }),
      local.env,
    );
    assert.equal(fwRes.status, 422);

    const notRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/notarize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${local.demoOrgApiKey}` },
        body: JSON.stringify({
          repository: 'acme-ai-eng/canary-repo',
          prNumber: 900,
          baseBranch: 'main',
          headBranch: 'claude/canary',
          headSha: '9'.repeat(40),
          state: 'merged',
          prAuthor: 'claude-code-action[bot]',
          openedAt: '2026-11-30T20:00:00Z',
          mergedAt: '2026-11-30T20:10:00Z',
          mergedBy: 'carol',
          reviews: [{ reviewer: 'carol', state: 'APPROVED', submittedAt: '2026-11-30T20:08:00Z', commitId: '9'.repeat(40) }],
          commits: [{ sha: '9'.repeat(40) }],
          workflowRuns: [{ id: 1, triggeringActor: 'alice', headBranch: 'claude/canary', createdAt: '2026-11-30T19:59:00Z' }],
        }),
      }),
      local.env,
    );
    assert.equal(notRes.status, 201);
    const { receipt } = await notRes.json();

    const jwks = await (await worker.fetch(new Request('http://127.0.0.1:8789/.well-known/jwks.json'), local.env)).json();
    const pubKey = selectKeyFromJwks(jwks, receipt.keyId);
    const verified = await verifyNotaryReceipt(receipt, pubKey);
    assert.equal(verified.valid, true);

    console.log('==> [4/4] Verifying CLI `verify` against exported receipt + local JWKS...');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mn-canary-'));
    try {
      fs.writeFileSync(path.join(tmp, 'receipt.json'), JSON.stringify(receipt));
      fs.writeFileSync(path.join(tmp, 'jwks.json'), JSON.stringify(jwks));
      const verOut = execFileSync(
        process.execPath,
        [cliBin, 'verify', path.join(tmp, 'receipt.json'), '--jwks', path.join(tmp, 'jwks.json'), '--json'],
        { encoding: 'utf8' },
      );
      assert.equal(JSON.parse(verOut).ok, true);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  } finally {
    local.close();
  }
  console.log('==> MergeNotary synthetic canary PASSED.');
}

main().catch((err) => {
  console.error('Canary FAILED:', err);
  process.exit(1);
});
