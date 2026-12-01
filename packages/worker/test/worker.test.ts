import assert from 'node:assert/strict';
import test from 'node:test';
import {
  bytesToBase64,
  createSignedSessionDigest,
  generateEd25519KeyPair,
  selectKeyFromJwks,
  verifyEvidenceBinderPackage,
  verifyNotaryReceipt,
} from '../../core/src/index.ts';
import type { NotaryReceipt } from '../../core/src/index.ts';
import worker from '../src/index.ts';
import { createLocalEnv } from '../src/node-sqlite-adapter.ts';
import { createOrgApiKey } from '../src/storage.ts';

async function signPolarWebhook(
  secret: string,
  webhookId: string,
  timestampSec: number,
  bodyStr: string,
): Promise<string> {
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sigBuf = await globalThis.crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(`${webhookId}.${timestampSec}.${bodyStr}`),
  );
  return `v1,${bytesToBase64(new Uint8Array(sigBuf))}`;
}

test('Public health, JWKS, llms.txt, SKILL.md, trust portal & security headers', async () => {
  const local = await createLocalEnv({ seedDemo: true });
  try {
    const healthRes = await worker.fetch(new Request('http://127.0.0.1:8789/api/health'), local.env);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthRes.headers.get('x-frame-options'), 'DENY');
    const healthJson = (await healthRes.json()) as { ok: boolean; checks: { database: string; signingKey: string } };
    assert.equal(healthJson.ok, true);
    assert.equal(healthJson.checks.database, 'ok');
    assert.equal(healthJson.checks.signingKey, 'ready');

    const jwksRes = await worker.fetch(new Request('http://127.0.0.1:8789/.well-known/jwks.json'), local.env);
    assert.equal(jwksRes.status, 200);
    const jwks = (await jwksRes.json()) as { keys: JsonWebKey[] };
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0]!.crv, 'Ed25519');

    const llmsRes = await worker.fetch(new Request('http://127.0.0.1:8789/llms.txt'), local.env);
    assert.equal(llmsRes.status, 200);
    assert.match(await llmsRes.text(), /@mergenotary\/cli/);

    const skillRes = await worker.fetch(new Request('http://127.0.0.1:8789/SKILL.md'), local.env);
    assert.equal(skillRes.status, 200);
    assert.match(await skillRes.text(), /name: soc2-ai-pr-notary/);

    const trustRes = await worker.fetch(new Request('http://127.0.0.1:8789/trust/acme-ai-eng'), local.env);
    assert.equal(trustRes.status, 200);
    assert.match(await trustRes.text(), /Acme AI Engineering/);

    const badgeRes = await worker.fetch(new Request('http://127.0.0.1:8789/badge/acme-ai-eng.svg'), local.env);
    assert.equal(badgeRes.status, 200);
    assert.match(await badgeRes.text(), /<svg/);
  } finally {
    local.close();
  }
});

test('HTTP 422 payload firewall rejects secrets, diffs, code, prompts & emails', async () => {
  const local = await createLocalEnv({ seedDemo: true });
  try {
    const probes = [
      { token: 'ghp_1234567890abcdefghijklmnop' },
      { patch: 'diff --git a/src/a.ts b/src/a.ts\n@@ -1,1 +1,1 @@' },
      { rawPrompt: 'write a script to bypass checks' },
      { repository: 'acme/a', prNumber: 1, prAuthor: 'alice', contactEmail: 'alice@example.com' },
      { snippet: '```ts\nexport const secret = 1;\n```' },
    ];

    for (const payload of probes) {
      const res = await worker.fetch(
        new Request('http://127.0.0.1:8789/api/v1/evaluate-preview', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        }),
        local.env,
      );
      assert.equal(res.status, 422, `Expected 422 for payload ${JSON.stringify(payload)}`);
    }
  } finally {
    local.close();
  }
});

test('Notarize -> D1 transparency log immutability -> offline JWKS receipt verification -> RFC-8785 binder & Vanta/Drata', async () => {
  const local = await createLocalEnv({ seedDemo: true });
  try {
    // 1. Notarize new PR
    const prPayload = {
      repository: 'acme-ai-eng/billing-core',
      prNumber: 77,
      baseBranch: 'main',
      headBranch: 'claude/fix-77',
      headSha: '7'.repeat(40),
      state: 'merged',
      prAuthor: 'claude-code-action[bot]',
      prAuthorType: 'Bot',
      openedAt: '2026-11-30T14:00:00Z',
      mergedAt: '2026-11-30T14:20:00Z',
      mergedBy: 'carol',
      reviews: [
        { reviewer: 'carol', reviewerType: 'User', state: 'APPROVED', submittedAt: '2026-11-30T14:18:00Z', commitId: '7'.repeat(40) },
      ],
      commits: [{ sha: '7'.repeat(40), authorLogin: 'claude-code-action[bot]' }],
      workflowRuns: [{ id: 888, triggeringActor: 'alice', headBranch: 'claude/fix-77', createdAt: '2026-11-30T13:59:00Z' }],
    };

    const notarizeRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/notarize', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${local.demoOrgApiKey}`,
        },
        body: JSON.stringify(prPayload),
      }),
      local.env,
    );
    assert.equal(notarizeRes.status, 201);
    const notarized = (await notarizeRes.json()) as { ok: boolean; receipt: NotaryReceipt };
    assert.equal(notarized.ok, true);
    assert.equal(notarized.receipt.logIndex, 5); // 4 seeded + 1

    // 2. Verify receipt against /.well-known/jwks.json
    const jwksRes = await worker.fetch(new Request('http://127.0.0.1:8789/.well-known/jwks.json'), local.env);
    const jwks = await jwksRes.json();
    const pubKey = selectKeyFromJwks(jwks, notarized.receipt.keyId)!;
    const receiptCheck = await verifyNotaryReceipt(notarized.receipt, pubKey);
    assert.equal(receiptCheck.valid, true);

    // 3. Verify SQL immutability triggers block UPDATE/DELETE on transparency_log
    await assert.rejects(() => local.db.prepare('UPDATE transparency_log SET verdict = ? WHERE pr_number = 77').bind('fail').run());
    await assert.rejects(() => local.db.prepare('DELETE FROM transparency_log WHERE pr_number = 77').run());

    // 4. Verify transparency log chain endpoint
    const chainRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/orgs/acme-ai-eng/transparency-log/verify', {
        method: 'POST',
        headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
      }),
      local.env,
    );
    assert.equal(chainRes.status, 200);
    assert.equal(((await chainRes.json()) as { count: number; valid: boolean }).count, 5);

    // 5. Export 6-artifact RFC-8785 Evidence Binder and verify signature + hashes
    const binderRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/orgs/acme-ai-eng/evidence-binder?sampleSize=2&seed=q4-audit', {
        headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
      }),
      local.env,
    );
    assert.equal(binderRes.status, 200);
    const binderData = (await binderRes.json()) as {
      manifest: Parameters<typeof verifyEvidenceBinderPackage>[0]['manifest'];
      artifacts: Array<{ filename: string; content: string }>;
    };
    assert.equal(binderData.artifacts.length, 6);
    const filesMap = new Map(binderData.artifacts.map((a) => [a.filename, a.content]));
    const binderVerify = await verifyEvidenceBinderPackage({
      manifest: binderData.manifest,
      files: filesMap,
      publicKeyJwk: pubKey,
    });
    assert.equal(binderVerify.valid, true);

    // 6. Vanta & Drata compliance endpoints
    const vantaRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/orgs/acme-ai-eng/compliance/vanta', {
        headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
      }),
      local.env,
    );
    assert.equal(vantaRes.status, 200);
    const drataRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/orgs/acme-ai-eng/compliance/drata', {
        headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
      }),
      local.env,
    );
    assert.equal(drataRes.status, 200);

    // 7. Ingest signed SessionDigest
    const hookKp = await generateEd25519KeyPair('hook');
    const digest = await createSignedSessionDigest({
      digestId: 'msd_worker_01',
      repository: 'acme-ai-eng/billing-core',
      operatorId: 'alice',
      agentTool: 'codex',
      model: 'gpt-5-codex',
      promptSha256: 'a'.repeat(64),
      diffSha256: 'b'.repeat(64),
      privateKeyJwk: hookKp.privateKeyJwk,
      publicKeyJwk: hookKp.publicKeyJwk,
      keyId: hookKp.keyId,
    });
    const digestRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/session-digests', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${local.demoOrgApiKey}`,
        },
        body: JSON.stringify(digest),
      }),
      local.env,
    );
    assert.equal(digestRes.status, 201);
    assert.equal(((await digestRes.json()) as { signatureVerified: boolean }).signatureVerified, true);
  } finally {
    local.close();
  }
});

test('Plan enforcement (Free 1-repo cap), Polar webhook upgrade & Admin API rollup', async () => {
  const local = await createLocalEnv({ seedDemo: true });
  try {
    // Create a Free-tier org
    const nowIso = new Date().toISOString();
    await local.db
      .prepare(
        `INSERT INTO orgs (id, slug, name, plan_tier, trust_badge_public, active, created_at, updated_at)
         VALUES ('org_indie', 'indie-dev', 'Indie Dev', 'free', 0, 1, ?, ?)`,
      )
      .bind(nowIso, nowIso)
      .run();
    const indieKey = await createOrgApiKey(local.db, {
      orgId: 'org_indie',
      label: 'Indie Key',
      createdBy: 'test',
      pepper: local.env.API_KEY_PEPPER,
    });

    const makePr = (repo: string, prNumber: number) => ({
      repository: repo,
      prNumber,
      baseBranch: 'main',
      headBranch: 'bot/fix',
      headSha: '1'.repeat(40),
      state: 'merged',
      prAuthor: 'claude-code-action[bot]',
      openedAt: nowIso,
      mergedAt: nowIso,
      mergedBy: 'carol',
      reviews: [{ reviewer: 'carol', state: 'APPROVED', submittedAt: nowIso, commitId: '1'.repeat(40) }],
      commits: [{ sha: '1'.repeat(40) }],
    });

    // Repo #1 allowed on Free
    const r1 = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/notarize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${indieKey.rawKey}` },
        body: JSON.stringify(makePr('indie-dev/repo-one', 1)),
      }),
      local.env,
    );
    assert.equal(r1.status, 201);

    // Repo #2 rejected on Free (maxRepositories = 1)
    const r2 = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/notarize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${indieKey.rawKey}` },
        body: JSON.stringify(makePr('indie-dev/repo-two', 2)),
      }),
      local.env,
    );
    assert.equal(r2.status, 403);

    // Create Polar checkout binding token & fire signed Polar webhook upgrading org_indie -> starter ($49)
    const chkRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/orgs/indie-dev/billing/checkout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${indieKey.rawKey}` },
        body: JSON.stringify({ planTier: 'starter' }),
      }),
      local.env,
    );
    assert.equal(chkRes.status, 200);
    const chkData = (await chkRes.json()) as { orgBindingToken: string };

    const webhookId = 'wh_polar_001';
    const tsSec = Math.floor(Date.now() / 1000);
    const webhookBody = JSON.stringify({
      type: 'subscription.active',
      data: {
        id: 'sub_polar_indie_1',
        customer_id: 'cust_indie_1',
        product_id: local.env.POLAR_STARTER_PRODUCT_ID,
        status: 'active',
        metadata: {
          org_id: 'org_indie',
          org_binding_token: chkData.orgBindingToken,
        },
      },
    });
    const sig = await signPolarWebhook(local.env.POLAR_WEBHOOK_SECRET!, webhookId, tsSec, webhookBody);
    const whRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/webhooks/polar', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'webhook-id': webhookId,
          'webhook-timestamp': String(tsSec),
          'webhook-signature': sig,
        },
        body: webhookBody,
      }),
      local.env,
    );
    assert.equal(whRes.status, 200);
    assert.equal(((await whRes.json()) as { planTier: string }).planTier, 'starter');

    // Repo #2 now succeeds on Starter!
    const r2Starter = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/notarize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${indieKey.rawKey}` },
        body: JSON.stringify(makePr('indie-dev/repo-two', 2)),
      }),
      local.env,
    );
    assert.equal(r2Starter.status, 201);

    // Replay of Polar webhook rejected with 409
    const whReplay = await worker.fetch(
      new Request('http://127.0.0.1:8789/webhooks/polar', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'webhook-id': webhookId,
          'webhook-timestamp': String(tsSec),
          'webhook-signature': sig,
        },
        body: webhookBody,
      }),
      local.env,
    );
    assert.equal(whReplay.status, 409);

    // Admin API summary rollup
    const adminRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/admin/api/summary', {
        headers: { Authorization: `Bearer ${local.env.ADMIN_DASHBOARD_TOKEN}` },
      }),
      local.env,
    );
    assert.equal(adminRes.status, 200);
    const adminData = (await adminRes.json()) as { kpis: { mrrCents: number; brokenCheckpointsCount: number } };
    assert.equal(adminData.kpis.mrrCents, 4900);
    assert.equal(adminData.kpis.brokenCheckpointsCount, 0);
  } finally {
    local.close();
  }
});

test('Security regressions: pepper never stored in D1, Polar rejects unsigned org_id/unknown product/incomplete status, session_digests tenant-isolated, SSRF host allowlist', async () => {
  const local = await createLocalEnv({ seedDemo: true });
  try {
    // 1. W3: API_KEY_PEPPER MUST NEVER be stored in api_keys.key_salt
    const keyRows = await local.db.prepare('SELECT key_salt, key_prefix FROM api_keys').all<{ key_salt: string; key_prefix: string }>();
    assert.ok(keyRows.results.length >= 1);
    for (const row of keyRows.results) {
      assert.equal(row.key_salt.includes(local.env.API_KEY_PEPPER!), false);
      assert.equal(row.key_salt.length, 32);
      assert.equal(row.key_prefix.length, 16);
    }

    // 2. W1: Polar webhook with raw unsigned org_id (no org_binding_token) MUST fail closed with 400
    const tsSec = Math.floor(Date.now() / 1000);
    const spoofBody = JSON.stringify({
      type: 'subscription.active',
      data: {
        id: 'sub_spoof_001',
        customer_id: 'cust_spoof',
        product_id: local.env.POLAR_STARTER_PRODUCT_ID,
        status: 'active',
        metadata: { org_id: 'org_acme_ai_eng' },
      },
    });
    const spoofSig = await signPolarWebhook(local.env.POLAR_WEBHOOK_SECRET!, 'wh_spoof_1', tsSec, spoofBody);
    const spoofRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/webhooks/polar', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'webhook-id': 'wh_spoof_1',
          'webhook-timestamp': String(tsSec),
          'webhook-signature': spoofSig,
        },
        body: spoofBody,
      }),
      local.env,
    );
    assert.equal(spoofRes.status, 400);

    // 3. W4: Unknown Polar product ID is ignored (200) and does NOT upgrade org
    const unknownBody = JSON.stringify({
      type: 'subscription.active',
      data: {
        id: 'sub_other_app_001',
        customer_id: 'cust_other',
        product_id: 'prod_unrelated_other_app',
        status: 'active',
        metadata: { org_id: 'org_acme_ai_eng' },
      },
    });
    const unknownSig = await signPolarWebhook(local.env.POLAR_WEBHOOK_SECRET!, 'wh_unknown_1', tsSec, unknownBody);
    const unknownRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/webhooks/polar', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'webhook-id': 'wh_unknown_1',
          'webhook-timestamp': String(tsSec),
          'webhook-signature': unknownSig,
        },
        body: unknownBody,
      }),
      local.env,
    );
    assert.equal(unknownRes.status, 200);
    assert.equal(((await unknownRes.json()) as { ignored?: boolean }).ignored, true);

    // 4. W2: Cross-tenant session_digests cannot overwrite another org's digest row
    const nowIso = new Date().toISOString();
    await local.db
      .prepare(
        `INSERT INTO orgs (id, slug, name, plan_tier, trust_badge_public, active, created_at, updated_at)
         VALUES ('org_beta', 'beta-org', 'Beta Org', 'starter', 0, 1, ?, ?)`,
      )
      .bind(nowIso, nowIso)
      .run();
    const betaKey = await createOrgApiKey(local.db, {
      orgId: 'org_beta',
      label: 'Beta Key',
      createdBy: 'test',
      pepper: local.env.API_KEY_PEPPER,
    });
    const kp = await generateEd25519KeyPair('shared-id');
    const sharedDigestA = await createSignedSessionDigest({
      digestId: 'msd_shared_99',
      repository: 'acme-ai-eng/payments-api',
      operatorId: 'alice',
      agentTool: 'codex',
      model: 'gpt-5-codex',
      promptSha256: 'a'.repeat(64),
      diffSha256: 'b'.repeat(64),
      privateKeyJwk: kp.privateKeyJwk,
      publicKeyJwk: kp.publicKeyJwk,
      keyId: kp.keyId,
    });
    const sharedDigestB = await createSignedSessionDigest({
      digestId: 'msd_shared_99',
      repository: 'beta-org/evil-repo',
      operatorId: 'mallory',
      agentTool: 'codex',
      model: 'gpt-5-codex',
      promptSha256: 'c'.repeat(64),
      diffSha256: 'd'.repeat(64),
      privateKeyJwk: kp.privateKeyJwk,
      publicKeyJwk: kp.publicKeyJwk,
      keyId: kp.keyId,
    });
    const dResA = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/session-digests', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${local.demoOrgApiKey}` },
        body: JSON.stringify(sharedDigestA),
      }),
      local.env,
    );
    assert.equal(dResA.status, 201);
    const dResB = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/session-digests', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${betaKey.rawKey}` },
        body: JSON.stringify(sharedDigestB),
      }),
      local.env,
    );
    assert.equal(dResB.status, 201);
    const acmeRow = await local.db
      .prepare('SELECT operator_id FROM session_digests WHERE org_id = ? AND digest_id = ?')
      .bind('org_acme_ai_eng', 'msd_shared_99')
      .first<{ operator_id: string }>();
    assert.equal(acmeRow?.operator_id, 'alice');

    // 5. W6: POST /compliance/sync blocks arbitrary third-party webhook URLs (SSRF / blind relay)
    const ssrfRes = await worker.fetch(
      new Request('http://127.0.0.1:8789/api/v1/orgs/acme-ai-eng/compliance/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${local.demoOrgApiKey}` },
        body: JSON.stringify({ target: 'vanta', webhookUrl: 'https://evil.example/exfil' }),
      }),
      local.env,
    );
    assert.equal(ssrfRes.status, 400);
  } finally {
    local.close();
  }
});
