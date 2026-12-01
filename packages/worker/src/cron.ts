/**
 * Scheduled Housekeeping & Synthetic Security/Functional Canary (6-hourly & daily 03:00 UTC).
 */

import {
  assertZeroCustomerPayload,
  AUDIT_GENESIS_HASH,
  buildRfc3161RequestDer,
  CustomerPayloadRejectedError,
  evaluatePullRequestSod,
  parseRfc3161ResponseDer,
  randomHex,
  RawSecretDetectedError,
  signNotaryReceipt,
  verifyNotaryReceipt,
} from '../../core/src/index.ts';
import { resolveSigningKeys, verifyOrgTransparencyLog } from './storage.ts';
import type { ScheduledRunResult, ScheduledStepResult, WorkerEnv } from './types.ts';

export async function runScheduled(cron: string, env: WorkerEnv): Promise<ScheduledRunResult> {
  const startedAt = new Date().toISOString();
  const steps: ScheduledStepResult[] = [];

  // 1. Prune expired rate limits, webhook replay records & expired admin sessions
  try {
    const nowIso = new Date().toISOString();
    const oldRateWindow = Math.floor(Date.now() / 1000) - 3600;
    await env.DB.batch([
      env.DB.prepare('DELETE FROM rate_limits WHERE window_start < ?').bind(oldRateWindow),
      env.DB.prepare('DELETE FROM webhook_deliveries WHERE expires_at < ?').bind(nowIso),
      env.DB.prepare('DELETE FROM admin_sessions WHERE expires_at < ?').bind(nowIso),
    ]);
    steps.push({ name: 'housekeeping_prune', ok: true, detail: 'Pruned expired rate limits, webhooks & sessions' });
  } catch (err) {
    steps.push({ name: 'housekeeping_prune', ok: false, detail: String(err) });
  }

  // 2. Ed25519 signing + offline verification round-trip
  try {
    const signing = resolveSigningKeys(env);
    if (!signing) throw new Error('Signing keys unconfigured');
    const ev = await evaluatePullRequestSod({
      repository: 'mergenotary/canary',
      prNumber: 1,
      baseBranch: 'main',
      headBranch: 'bot/canary',
      headSha: 'a'.repeat(40),
      state: 'merged',
      prAuthor: 'claude-code-action[bot]',
      openedAt: startedAt,
      mergedAt: startedAt,
      mergedBy: 'carol',
      reviews: [{ reviewer: 'carol', state: 'APPROVED', submittedAt: startedAt, commitId: 'a'.repeat(40) }],
      commits: [{ sha: 'a'.repeat(40) }],
      workflowRuns: [{ id: 1, triggeringActor: 'alice', headBranch: 'bot/canary', createdAt: startedAt }],
    });
    const receipt = await signNotaryReceipt({
      receiptId: `rcpt_canary_${randomHex(4)}`,
      orgId: 'org_canary',
      evaluation: ev,
      logIndex: 1,
      prevChainHash: AUDIT_GENESIS_HASH,
      issuedAt: startedAt,
      privateKeyJwk: signing.privateKeyJwk,
      keyId: signing.keyId,
    });
    const check = await verifyNotaryReceipt(receipt, { ...signing.publicKeyJwk, kid: signing.keyId });
    steps.push({ name: 'ed25519_receipt_roundtrip', ok: check.valid, detail: check.valid ? 'Ed25519 verified' : check.reason ?? 'failed' });
  } catch (err) {
    steps.push({ name: 'ed25519_receipt_roundtrip', ok: false, detail: String(err) });
  }

  // 3. HTTP 422 payload firewall check (blocks secrets & diffs/prompts)
  try {
    let blockedSecret = false;
    let blockedDiff = false;
    try {
      assertZeroCustomerPayload({ token: 'ghp_1234567890abcdefghijklmnop' }, 'canary');
    } catch (err) {
      if (err instanceof RawSecretDetectedError) blockedSecret = true;
    }
    try {
      assertZeroCustomerPayload({ patch: 'diff --git a/x.ts b/x.ts\n@@ -1,1 +1,1 @@' }, 'canary');
    } catch (err) {
      if (err instanceof CustomerPayloadRejectedError) blockedDiff = true;
    }
    const ok = blockedSecret && blockedDiff;
    steps.push({ name: 'zero_code_secret_firewall', ok, detail: ok ? 'Blocked secret + diff' : 'Firewall missed probe' });
  } catch (err) {
    steps.push({ name: 'zero_code_secret_firewall', ok: false, detail: String(err) });
  }

  // 4. RFC-3161 DER generation & parser sanity
  try {
    const reqDer = buildRfc3161RequestDer('a'.repeat(64));
    const parsedInvalid = parseRfc3161ResponseDer('invalid==');
    const ok = reqDer.byteLength === 59 && parsedInvalid.validDer === false;
    steps.push({ name: 'rfc3161_der_sanity', ok, detail: ok ? '59-byte DER TimeStampReq valid' : 'DER check failed' });
  } catch (err) {
    steps.push({ name: 'rfc3161_der_sanity', ok: false, detail: String(err) });
  }

  // 5. Verify transparency log hash chain across active orgs
  try {
    const orgs = await env.DB.prepare('SELECT id FROM orgs WHERE active = 1 LIMIT 100').all<{ id: string }>();
    let broken = 0;
    for (const o of orgs.results) {
      const check = await verifyOrgTransparencyLog(env.DB, o.id);
      if (!check.valid) broken += 1;
    }
    steps.push({
      name: 'transparency_log_chains',
      ok: broken === 0,
      detail: broken === 0 ? `Verified ${orgs.results.length} org chain(s)` : `${broken} broken chain(s)`,
    });
  } catch (err) {
    steps.push({ name: 'transparency_log_chains', ok: false, detail: String(err) });
  }

  const finishedAt = new Date().toISOString();
  const checksPassed = steps.filter((s) => s.ok).length;
  const checksFailed = steps.length - checksPassed;
  const ok = checksFailed === 0;

  try {
    await env.DB.prepare(
      `INSERT INTO canary_runs (id, started_at, finished_at, ok, checks_passed, checks_failed, steps_json)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(`can_${randomHex(8)}`, startedAt, finishedAt, ok ? 1 : 0, checksPassed, checksFailed, JSON.stringify(steps))
      .run();
  } catch {
    // non-fatal
  }

  return { cron, startedAt, finishedAt, ok, steps };
}
