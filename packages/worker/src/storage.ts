/**
 * Parameterized D1/SQLite Storage, R2 Receipt Persistence, Ed25519 Key Resolution,
 * RFC-3161 TSA Anchoring, Transparency Log Append & Verification, and API Key Auth.
 */

import {
  assertZeroCustomerPayload,
  AUDIT_GENESIS_HASH,
  buildRfc3161RequestDer,
  bytesToBase64,
  computeTransparencyChainHash,
  constantTimeEqual,
  hashApiKey,
  parseRfc3161ResponseDer,
  PLAN_LIMITS,
  randomHex,
  signNotaryReceipt,
  verifyApiKey,
  verifyTransparencyChain,
} from '../../core/src/index.ts';
import type {
  AgentSessionDigest,
  NotaryReceipt,
  PlanTier,
  PullRequestEvaluation,
  RepositoryAuditReport,
} from '../../core/src/index.ts';
import { safeFetch } from './ssrf.ts';
import type {
  AuthenticatedKeyContext,
  D1LikeDatabase,
  D1PreparedStatementLike,
  ExecutionContextLike,
  OrgRow,
  TransparencyLogRow,
  WorkerEnv,
} from './types.ts';

export class PlanQuotaExceededError extends Error {
  readonly statusCode = 403;
  readonly code = 'PLAN_LIMIT_EXCEEDED';

  constructor(message: string) {
    super(message);
    this.name = 'PlanQuotaExceededError';
  }
}

export interface ResolvedSigningKeys {
  readonly keyId: string;
  readonly privateKeyJwk: JsonWebKey;
  readonly publicKeyJwk: JsonWebKey;
}

export function resolveSigningKeys(env: WorkerEnv): ResolvedSigningKeys | null {
  if (!env.ED25519_PRIVATE_KEY_JWK) return null;
  try {
    const priv = JSON.parse(env.ED25519_PRIVATE_KEY_JWK) as JsonWebKey;
    if (priv.kty !== 'OKP' || priv.crv !== 'Ed25519' || typeof priv.d !== 'string' || typeof priv.x !== 'string') {
      return null;
    }
    let pub: JsonWebKey;
    if (env.ED25519_PUBLIC_KEY_JWK) {
      const parsedPub = JSON.parse(env.ED25519_PUBLIC_KEY_JWK) as JsonWebKey;
      if (parsedPub.kty !== 'OKP' || parsedPub.crv !== 'Ed25519' || typeof parsedPub.x !== 'string') return null;
      if (!constantTimeEqual(parsedPub.x, priv.x)) return null;
      pub = { kty: 'OKP', crv: 'Ed25519', x: parsedPub.x };
    } else {
      pub = { kty: 'OKP', crv: 'Ed25519', x: priv.x };
    }
    const keyId = (env.ED25519_KEY_ID ?? '').trim() || 'mergenotary-v1';
    return {
      keyId,
      privateKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: priv.x, d: priv.d },
      publicKeyJwk: pub,
    };
  } catch {
    return null;
  }
}

export function resolveFingerprintSalt(env: Pick<WorkerEnv, 'FINGERPRINT_HMAC_SALT' | 'APP_BASE_URL'>): string {
  const configured = env.FINGERPRINT_HMAC_SALT;
  if (configured && configured.length >= 16) return configured;
  if ((env.APP_BASE_URL || '').trim().toLowerCase().startsWith('https://')) {
    throw new Error('FINGERPRINT_HMAC_SALT (>= 16 chars) is required in HTTPS production');
  }
  return 'mergenotary-dev-salt-32-chars-min';
}

export async function getOrgBySlug(db: D1LikeDatabase, slug: string): Promise<OrgRow | null> {
  return db
    .prepare('SELECT * FROM orgs WHERE slug = ? AND active = 1 LIMIT 1')
    .bind(slug.trim().toLowerCase())
    .first<OrgRow>();
}

export async function getOrgById(db: D1LikeDatabase, orgId: string): Promise<OrgRow | null> {
  return db.prepare('SELECT * FROM orgs WHERE id = ? AND active = 1 LIMIT 1').bind(orgId).first<OrgRow>();
}

export async function createOrgApiKey(
  db: D1LikeDatabase,
  params: {
    readonly orgId: string;
    readonly label: string;
    readonly createdBy: string;
    readonly scopes?: readonly string[];
    readonly pepper?: string;
  },
): Promise<{ readonly keyId: string; readonly rawKey: string; readonly keyPrefix: string }> {
  const keyId = `key_${randomHex(8)}`;
  const rawKey = `mn_live_${randomHex(24)}`;
  const effectiveSalt = params.pepper && params.pepper.length >= 16 ? `${params.pepper}:${randomHex(8)}` : randomHex(16);
  const hashed = await hashApiKey(rawKey, effectiveSalt);
  const nowIso = new Date().toISOString();

  await db
    .prepare(
      `INSERT INTO api_keys (
         id, org_id, label, key_prefix, key_salt, key_hash_sha256,
         scopes_json, created_by, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      keyId,
      params.orgId,
      params.label,
      hashed.prefix,
      hashed.salt,
      hashed.hashHex,
      JSON.stringify(params.scopes ?? ['notarize:write', 'evidence:read', 'billing:write']),
      params.createdBy,
      nowIso,
    )
    .run();

  return { keyId, rawKey, keyPrefix: hashed.prefix };
}

export async function authenticateBearerKey(
  request: Request,
  db: D1LikeDatabase,
  _pepper?: string,
  ctx?: ExecutionContextLike,
): Promise<AuthenticatedKeyContext | null> {
  const authHeader = request.headers.get('authorization')?.trim() ?? '';
  if (!authHeader.toLowerCase().startsWith('bearer ')) return null;
  const rawKey = authHeader.slice(7).trim();
  if (rawKey.length < 16 || rawKey.length > 256) return null;

  const prefix = rawKey.slice(0, Math.min(12, rawKey.length));
  const candidates = await db
    .prepare(
      `SELECT k.id, k.org_id, k.label, k.key_salt, k.key_hash_sha256, k.scopes_json, k.expires_at,
              o.slug AS org_slug, o.name AS org_name, o.plan_tier
       FROM api_keys k
       JOIN orgs o ON o.id = k.org_id
       WHERE k.key_prefix = ? AND k.revoked_at IS NULL AND o.active = 1
       LIMIT 10`,
    )
    .bind(prefix)
    .all<Record<string, unknown>>();

  for (const row of candidates.results) {
    const exp = typeof row.expires_at === 'string' ? row.expires_at : null;
    if (exp && Date.parse(exp) <= Date.now()) continue;
    const valid = await verifyApiKey(rawKey, String(row.key_salt), String(row.key_hash_sha256));
    if (!valid) continue;

    const updateLastUsed = db
      .prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?')
      .bind(new Date().toISOString(), String(row.id))
      .run()
      .catch(() => undefined);
    if (ctx) ctx.waitUntil(updateLastUsed);
    else await updateLastUsed;

    return {
      apiKeyId: String(row.id),
      orgId: String(row.org_id),
      orgSlug: String(row.org_slug),
      orgName: String(row.org_name),
      planTier: row.plan_tier as PlanTier,
      scopes: JSON.parse(String(row.scopes_json ?? '[]')) as string[],
      label: String(row.label),
    };
  }
  return null;
}

export async function fetchRfc3161TimestampToken(
  tsaUrl: string,
  chainHashHex: string,
  fetchImpl?: typeof fetch,
): Promise<string | undefined> {
  if (!tsaUrl || !tsaUrl.trim().startsWith('https://')) return undefined;
  try {
    const reqDer = buildRfc3161RequestDer(chainHashHex);
    const resp = fetchImpl
      ? await fetchImpl(tsaUrl.trim(), {
          method: 'POST',
          headers: {
            'Content-Type': 'application/timestamp-query',
            Accept: 'application/timestamp-reply',
          },
          body: reqDer as BodyInit,
          redirect: 'error',
          signal: AbortSignal.timeout(6_000),
        })
      : await safeFetch(
          tsaUrl.trim(),
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/timestamp-query',
              Accept: 'application/timestamp-reply',
            },
            body: reqDer as BodyInit,
          },
          { timeoutMs: 6_000 },
        );
    if (!resp.ok) return undefined;
    const bytes = new Uint8Array(await resp.arrayBuffer());
    if (bytes.byteLength === 0 || bytes.byteLength > 65_536) return undefined;
    const b64 = bytesToBase64(bytes);
    const parsed = parseRfc3161ResponseDer(b64);
    return parsed.validDer && parsed.granted && parsed.hasTimeStampToken ? b64 : undefined;
  } catch {
    return undefined;
  }
}

export async function appendNotaryReceipt(
  env: WorkerEnv,
  params: {
    readonly org: OrgRow;
    readonly evaluation: PullRequestEvaluation;
    readonly sessionDigests?: readonly AgentSessionDigest[];
    readonly fetchImpl?: typeof fetch;
    readonly now?: string;
    readonly skipTsa?: boolean;
  },
): Promise<NotaryReceipt> {
  assertZeroCustomerPayload(params.evaluation, 'appendNotaryReceipt');
  const signing = resolveSigningKeys(env);
  if (!signing) throw new Error('Ed25519 signing keys are not configured');

  const plan = PLAN_LIMITS[params.org.plan_tier];
  const repoName = params.evaluation.repository;
  const nowIso = params.now ?? new Date().toISOString();

  // Check repository quota
  const existingRepo = await env.DB.prepare(
    'SELECT id FROM monitored_repos WHERE org_id = ? AND repo_full_name = ? LIMIT 1',
  )
    .bind(params.org.id, repoName)
    .first<{ id: string }>();

  if (!existingRepo && plan.maxRepositories !== -1) {
    const countRow = await env.DB.prepare(
      'SELECT COUNT(*) AS cnt FROM monitored_repos WHERE org_id = ?',
    )
      .bind(params.org.id)
      .first<{ cnt: number }>();
    const currentRepos = Number(countRow?.cnt ?? 0);
    if (currentRepos >= plan.maxRepositories) {
      throw new PlanQuotaExceededError(
        `${plan.displayName} plan allows up to ${plan.maxRepositories} monitored repository (current: ${currentRepos}). Upgrade at https://mergenotary.dev/#pricing.`,
      );
    }
  }

  // Get current head of org's transparency log
  const headRow = await env.DB.prepare(
    'SELECT head_hash, row_count FROM transparency_log_heads WHERE org_id = ? LIMIT 1',
  )
    .bind(params.org.id)
    .first<{ head_hash: string; row_count: number }>();

  const prevChainHash = headRow?.head_hash ?? AUDIT_GENESIS_HASH;
  const logIndex = Number(headRow?.row_count ?? 0) + 1;
  const receiptId = `rcpt_${randomHex(10)}`;

  // Sign first without TSA to get deterministic `chainHash`
  let receipt = await signNotaryReceipt({
    receiptId,
    orgId: params.org.id,
    evaluation: params.evaluation,
    logIndex,
    prevChainHash,
    issuedAt: nowIso,
    privateKeyJwk: signing.privateKeyJwk,
    keyId: signing.keyId,
  });

  // Anchor `chainHash` with RFC-3161 TSA if enabled and configured
  if (!params.skipTsa && plan.rfc3161Anchor && env.TSA_URL && env.TSA_URL.trim().startsWith('https://')) {
    const tsaToken = await fetchRfc3161TimestampToken(env.TSA_URL, receipt.chainHash, params.fetchImpl);
    if (tsaToken) {
      receipt = await signNotaryReceipt({
        receiptId,
        orgId: params.org.id,
        evaluation: params.evaluation,
        logIndex,
        prevChainHash,
        issuedAt: nowIso,
        privateKeyJwk: signing.privateKeyJwk,
        keyId: signing.keyId,
        tsaUrl: env.TSA_URL.trim(),
        rfc3161TokenBase64: tsaToken,
      });
    }
  }

  const r2Key = `orgs/${params.org.id}/receipts/${receiptId}.json`;
  await env.ARTIFACTS.put(r2Key, JSON.stringify(receipt), {
    httpMetadata: { contentType: 'application/json; charset=utf-8' },
  });

  const batch: D1PreparedStatementLike[] = [];
  if (existingRepo) {
    batch.push(
      env.DB.prepare('UPDATE monitored_repos SET last_notarized_at = ? WHERE id = ?').bind(nowIso, existingRepo.id),
    );
  } else {
    batch.push(
      env.DB.prepare(
        'INSERT INTO monitored_repos (id, org_id, repo_full_name, first_seen_at, last_notarized_at) VALUES (?, ?, ?, ?, ?)',
      ).bind(`repo_${randomHex(8)}`, params.org.id, repoName, nowIso, nowIso),
    );
  }

  batch.push(
    env.DB.prepare(
      `INSERT INTO transparency_log (
         receipt_id, org_id, repository, pr_number, head_sha, track, confidence,
         verdict, sod_compliant, trigger_actor, approvers_json, findings_count, findings_json,
         log_index, prev_chain_hash, leaf_digest_sha256, chain_hash, ed25519_signature,
         key_id, tsa_url, rfc3161_timestamped, r2_receipt_key, issued_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      receipt.receiptId,
      params.org.id,
      receipt.repository,
      receipt.prNumber,
      receipt.headSha,
      params.evaluation.track,
      params.evaluation.confidence,
      params.evaluation.verdict,
      params.evaluation.sodCompliant ? 1 : 0,
      params.evaluation.triggerActor,
      JSON.stringify(params.evaluation.independentApprovers),
      params.evaluation.findings.length,
      JSON.stringify(params.evaluation.findings),
      receipt.logIndex,
      receipt.prevChainHash,
      receipt.leafDigestSha256,
      receipt.chainHash,
      receipt.signatureB64Url,
      receipt.keyId,
      receipt.tsaUrl ?? null,
      receipt.rfc3161Timestamped ? 1 : 0,
      r2Key,
      receipt.issuedAt,
    ),
  );

  for (const d of params.sessionDigests ?? []) {
    batch.push(
      env.DB.prepare(
        `INSERT OR IGNORE INTO session_digests (
           digest_id, org_id, repository, operator_id, agent_tool, model,
           prompt_sha256, diff_sha256, commit_sha, signature_b64url, key_id,
           signature_verified, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        d.digestId,
        params.org.id,
        d.repository ?? repoName,
        d.operatorId,
        d.agentTool,
        d.model,
        d.promptSha256,
        d.diffSha256,
        d.commitSha ?? null,
        d.signatureB64Url,
        d.keyId,
        params.evaluation.sessionDigestVerifiedCount > 0 ? 1 : 0,
        d.createdAt,
      ),
    );
  }

  await env.DB.batch(batch);
  return receipt;
}

export async function listOrgReceipts(
  db: D1LikeDatabase,
  orgId: string,
  limit = 50,
  retentionDays?: number,
): Promise<TransparencyLogRow[]> {
  const boundedLimit = Math.max(1, Math.min(limit, 500));
  if (retentionDays && retentionDays > 0) {
    const cutoffIso = new Date(Date.now() - retentionDays * 86_400_000).toISOString();
    const res = await db
      .prepare(
        `SELECT * FROM transparency_log
         WHERE org_id = ? AND issued_at >= ?
         ORDER BY log_index DESC LIMIT ?`,
      )
      .bind(orgId, cutoffIso, boundedLimit)
      .all<TransparencyLogRow>();
    return res.results;
  }
  const res = await db
    .prepare('SELECT * FROM transparency_log WHERE org_id = ? ORDER BY log_index DESC LIMIT ?')
    .bind(orgId, boundedLimit)
    .all<TransparencyLogRow>();
  return res.results;
}

export async function getReceiptFromStorage(
  env: WorkerEnv,
  orgId: string,
  receiptId: string,
): Promise<{ readonly row: TransparencyLogRow; readonly receipt: NotaryReceipt | null } | null> {
  const row = await env.DB.prepare(
    'SELECT * FROM transparency_log WHERE org_id = ? AND receipt_id = ? LIMIT 1',
  )
    .bind(orgId, receiptId)
    .first<TransparencyLogRow>();
  if (!row) return null;
  const obj = await env.ARTIFACTS.get(row.r2_receipt_key);
  const receipt = obj ? await obj.json<NotaryReceipt>().catch(() => null) : null;
  return { row, receipt };
}

export async function verifyOrgTransparencyLog(
  db: D1LikeDatabase,
  orgId: string,
): Promise<{ readonly valid: boolean; readonly count: number; readonly headHash: string }> {
  const res = await db
    .prepare(
      `SELECT prev_chain_hash, leaf_digest_sha256, chain_hash
       FROM transparency_log WHERE org_id = ? ORDER BY log_index ASC`,
    )
    .bind(orgId)
    .all<{ prev_chain_hash: string; leaf_digest_sha256: string; chain_hash: string }>();

  const entries = res.results.map((r) => ({
    prevHash: r.prev_chain_hash,
    leafDigestSha256: r.leaf_digest_sha256,
    chainHash: r.chain_hash,
  }));
  const valid = verifyTransparencyChain(entries, AUDIT_GENESIS_HASH);
  const headHash = entries.length > 0 ? entries[entries.length - 1]!.chainHash : AUDIT_GENESIS_HASH;
  return { valid, count: entries.length, headHash };
}

export async function buildOrgAuditReportFromLog(
  env: WorkerEnv,
  org: OrgRow,
  repositoryFilter?: string,
): Promise<RepositoryAuditReport> {
  const plan = PLAN_LIMITS[org.plan_tier];
  const rows = await listOrgReceipts(env.DB, org.id, 500, plan.retentionDays);
  const filtered = repositoryFilter
    ? rows.filter((r) => r.repository.toLowerCase() === repositoryFilter.toLowerCase())
    : rows;

  const evaluations: PullRequestEvaluation[] = [];
  for (const r of filtered) {
    const obj = await env.ARTIFACTS.get(r.r2_receipt_key);
    if (obj) {
      const rec = await obj.json<NotaryReceipt>().catch(() => null);
      if (rec?.payload?.evaluation) {
        evaluations.push(rec.payload.evaluation);
        continue;
      }
    }
    const findings = JSON.parse(r.findings_json || '[]') as PullRequestEvaluation['findings'];
    const approvers = JSON.parse(r.approvers_json || '[]') as string[];
    evaluations.push({
      schemaVersion: 'mergenotary.pr-evaluation.v1',
      repository: r.repository,
      prNumber: r.pr_number,
      baseBranch: 'main',
      headBranch: `pr-${r.pr_number}`,
      headSha: r.head_sha,
      state: 'merged',
      openedAt: r.issued_at,
      mergedAt: r.issued_at,
      prAuthor: 'unknown',
      isBotAuthor: r.track === 'deterministic_github_bot',
      agentKind: 'unknown_bot',
      track: r.track,
      confidence: r.confidence,
      triggerActor: r.trigger_actor,
      triggerAttributionSource: 'unresolved',
      independentApprovers: approvers,
      allApprovers: approvers,
      mergedBy: null,
      postApprovalForcePushDetected: false,
      sessionDigestCount: 0,
      sessionDigestVerifiedCount: 0,
      verdict: r.verdict,
      sodCompliant: r.sod_compliant === 1,
      findings,
    });
  }

  const allFindings = evaluations.flatMap((e) => e.findings);
  const deterministicBotFindings = allFindings.filter((f) => f.track === 'deterministic_github_bot');
  const externalLocalAgentFindings = allFindings.filter((f) => f.track === 'external_or_local_agent');
  const humanGovernanceFindings = allFindings.filter((f) => f.track === 'human_governance');

  const passedCount = evaluations.filter((e) => e.verdict === 'pass').length;
  const failedCount = evaluations.filter((e) => e.verdict === 'fail').length;
  const warningCount = evaluations.filter((e) => e.verdict === 'warning').length;
  const total = evaluations.length;
  const complianceScore = total === 0 ? 100 : Math.max(0, Math.round((passedCount / total) * 100));
  const grade: RepositoryAuditReport['grade'] =
    allFindings.some((f) => f.severity === 'critical')
      ? 'critical'
      : allFindings.some((f) => f.severity === 'high')
        ? 'high'
        : allFindings.length > 0
          ? 'medium'
          : 'low';

  return {
    schemaVersion: 'mergenotary.audit.v1',
    repository: repositoryFilter || `${org.slug}/*`,
    generatedAt: new Date().toISOString(),
    windowDays: plan.retentionDays,
    totalPrsScanned: total,
    botPrCount: evaluations.filter((e) => e.isBotAuthor).length,
    externalLocalAgentPrCount: evaluations.filter((e) => e.track === 'external_or_local_agent').length,
    passedCount,
    failedCount,
    warningCount,
    complianceScore,
    grade,
    deterministicBotFindings,
    externalLocalAgentFindings,
    humanGovernanceFindings,
    findings: allFindings,
    evaluations,
  };
}

export async function claimWebhookDelivery(
  db: D1LikeDatabase,
  provider: 'github' | 'polar' | 'custom',
  deliveryId: string,
  payloadSha256: string,
): Promise<boolean> {
  const now = new Date();
  const expires = new Date(now.getTime() + 7 * 86_400_000);
  try {
    await db
      .prepare(
        `INSERT INTO webhook_deliveries (provider, delivery_id, payload_sha256, received_at, expires_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .bind(provider, deliveryId.slice(0, 128), payloadSha256, now.toISOString(), expires.toISOString())
      .run();
    return true;
  } catch {
    return false;
  }
}

export async function appendAdminAuditEvent(
  db: D1LikeDatabase,
  actorType: string,
  actorId: string,
  action: string,
  details: Record<string, unknown>,
  targetOrgId?: string,
): Promise<void> {
  try {
    await db
      .prepare(
        `INSERT INTO admin_audit_log (id, actor_type, actor_id, action, target_org_id, details_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(`adm_${randomHex(8)}`, actorType, actorId, action, targetOrgId ?? null, JSON.stringify(details), new Date().toISOString())
      .run();
  } catch {
    // non-fatal
  }
}

export { computeTransparencyChainHash };
