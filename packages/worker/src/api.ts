/**
 * MergeNotary Public, Tenant-Isolated API, JWKS, RFC-8785 Binder, Vanta/Drata Sync & Billing Routes.
 *
 * SECURITY INVARIANTS:
 * - Zero-Code / Zero-Secret HTTP 422 Payload Firewall on ALL ingestion/evaluation routes.
 * - Strict tenant isolation (`auth.orgId` / `auth.orgSlug`) -> HTTP 403 on cross-tenant access.
 * - Plan enforcement: Free (1 repo, 30d), Starter ($49/mo, 10 repos, 1yr, SOC 2 binder),
 *   Growth ($199/mo, unlimited repos, 7yr, ISO 42001/HIPAA/DORA + Vanta/Drata sync).
 */

import {
  assertZeroCustomerPayload,
  buildDrataCustomEvidencePayload,
  buildEvidenceBinderPackage,
  buildVantaCustomTestPayload,
  CustomerPayloadRejectedError,
  evaluatePullRequestSod,
  PLAN_LIMITS,
  randomHex,
  RawSecretDetectedError,
  redactSecrets,
  renderSodBadgeSvg,
  SecretScanLimitError,
  verifySingleSessionDigest,
} from '../../core/src/index.ts';
import type {
  AgentSessionDigest,
  ComplianceFrameworkId,
  PullRequestEvidenceInput,
} from '../../core/src/index.ts';
import {
  BODY_LIMITS,
  InvalidBodyError,
  PayloadTooLargeError,
  readBoundedJsonObject,
  resolveNotarizeMaxBytes,
} from './body.ts';
import { buildClientRateLimitKey, buildRateLimitHeaders, checkRateLimit, resolveRouteRateLimit } from './rate-limit.ts';
import { errorResponse, jsonResponse, safeUrl, svgResponse, textResponse } from './security.ts';
import { safeFetch, SsrfBlockedError } from './ssrf.ts';
import {
  appendAdminAuditEvent,
  appendNotaryReceipt,
  authenticateBearerKey,
  buildOrgAuditReportFromLog,
  computeOrgBadgeSummaryFromDb,
  getOrgById,
  getOrgBySlug,
  getReceiptFromStorage,
  listOrgReceipts,
  PlanQuotaExceededError,
  resolveSigningKeys,
  verifyOrgTransparencyLog,
} from './storage.ts';
import type { AuthenticatedKeyContext, ExecutionContextLike, WorkerEnv } from './types.ts';
import { createPolarOrgBindingToken, resolvePolarCheckoutSigningSecret } from './webhooks.ts';

function assertTenantMatch(auth: AuthenticatedKeyContext, orgParam: string): boolean {
  const norm = orgParam.trim().toLowerCase();
  return norm === auth.orgSlug.toLowerCase() || orgParam.trim() === auth.orgId;
}

function handleFirewallOrBodyError(err: unknown, rlHeaders?: Record<string, string>): Response {
  if (err instanceof RawSecretDetectedError || err instanceof CustomerPayloadRejectedError) {
    return errorResponse(422, err.code, err.message, { detections: err.detections }, rlHeaders);
  }
  if (err instanceof SecretScanLimitError || err instanceof PayloadTooLargeError) {
    return errorResponse(413, err.code, err.message, undefined, rlHeaders);
  }
  if (err instanceof InvalidBodyError) {
    return errorResponse(400, err.code, err.message, undefined, rlHeaders);
  }
  if (err instanceof PlanQuotaExceededError) {
    return errorResponse(403, err.code, err.message, undefined, rlHeaders);
  }
  throw err;
}

export async function handleHealth(env: WorkerEnv): Promise<Response> {
  let dbOk = false;
  try {
    const row = await env.DB.prepare('SELECT 1 AS ok').first<{ ok: number }>();
    dbOk = Number(row?.ok) === 1;
  } catch {
    dbOk = false;
  }
  const signing = resolveSigningKeys(env);
  let latestCanary: Record<string, unknown> | null = null;
  if (dbOk) {
    latestCanary = await env.DB.prepare(
      'SELECT id, ok, checks_passed, checks_failed, finished_at FROM canary_runs ORDER BY finished_at DESC LIMIT 1',
    )
      .first<Record<string, unknown>>()
      .catch(() => null);
  }
  const healthy = dbOk && Boolean(signing);
  return jsonResponse(
    {
      ok: healthy,
      service: 'merge-notary',
      version: '0.1.0',
      timestamp: new Date().toISOString(),
      checks: {
        database: dbOk ? 'ok' : 'error',
        signingKey: signing ? 'ready' : 'unconfigured',
        keyId: signing?.keyId ?? null,
        tsaConfigured: Boolean(env.TSA_URL && env.TSA_URL.startsWith('https://')),
      },
      latestCanary: latestCanary
        ? {
            id: latestCanary.id,
            ok: Number(latestCanary.ok) === 1,
            checksPassed: latestCanary.checks_passed,
            checksFailed: latestCanary.checks_failed,
            finishedAt: latestCanary.finished_at,
          }
        : null,
    },
    healthy ? 200 : 503,
  );
}

export function handleJwks(env: WorkerEnv): Response {
  const signing = resolveSigningKeys(env);
  if (!signing) {
    return errorResponse(503, 'SIGNING_KEY_UNAVAILABLE', 'Ed25519 signing key is not configured');
  }
  return jsonResponse(
    {
      keys: [
        {
          kty: 'OKP',
          crv: 'Ed25519',
          x: signing.publicKeyJwk.x,
          kid: signing.keyId,
          use: 'sig',
          alg: 'EdDSA',
        },
      ],
    },
    200,
    undefined,
    'public, max-age=300',
  );
}

export function handleSecurityTxt(env: WorkerEnv): Response {
  const baseUrl = (env.APP_BASE_URL || 'https://mergenotary.dev').replace(/\/+$/, '');
  const contact = env.OWNER_ALERT_EMAIL?.trim() || 'security@mergenotary.dev';
  const expires = env.SECURITY_TXT_EXPIRES?.trim() || '2027-11-30T00:00:00Z';
  const body = [
    `Contact: mailto:${contact}`,
    `Expires: ${expires}`,
    'Preferred-Languages: en',
    `Canonical: ${baseUrl}/.well-known/security.txt`,
    `Policy: ${baseUrl}/security`,
    '',
  ].join('\n');
  return textResponse(body, 200, 'text/plain; charset=utf-8', 'public, max-age=3600');
}

const COMPLIANCE_ALLOWED_HOSTS: Readonly<Record<'vanta' | 'drata', readonly string[]>> = {
  vanta: ['api.vanta.com', 'app.vanta.com'],
  drata: ['public-api.drata.com', 'api.drata.com'],
};

function validatePrEvidenceShape(prInput: PullRequestEvidenceInput, requireHeadSha: boolean): string | null {
  if (typeof prInput.repository !== 'string' || prInput.repository.trim().length < 3 || prInput.repository.trim().length > 160) {
    return 'repository must be a string of 3..160 characters';
  }
  if (!Number.isInteger(prInput.prNumber) || prInput.prNumber < 1 || prInput.prNumber > 100_000_000) {
    return 'prNumber must be a positive integer';
  }
  if (typeof prInput.prAuthor !== 'string' || prInput.prAuthor.trim().length < 1 || prInput.prAuthor.trim().length > 120) {
    return 'prAuthor must be a non-empty string';
  }
  if (requireHeadSha) {
    if (typeof prInput.headSha !== 'string' || prInput.headSha.trim().length < 7 || prInput.headSha.trim().length > 64) {
      return 'headSha must be 7..64 characters';
    }
  }
  if (prInput.reviews !== undefined && !Array.isArray(prInput.reviews)) {
    return 'reviews must be an array';
  }
  if (prInput.commits !== undefined && !Array.isArray(prInput.commits)) {
    return 'commits must be an array';
  }
  if (prInput.workflowRuns !== undefined && !Array.isArray(prInput.workflowRuns)) {
    return 'workflowRuns must be an array';
  }
  if (prInput.timelineEvents !== undefined && !Array.isArray(prInput.timelineEvents)) {
    return 'timelineEvents must be an array';
  }
  if (prInput.sessionDigests !== undefined && !Array.isArray(prInput.sessionDigests)) {
    return 'sessionDigests must be an array';
  }
  return null;
}

async function enforcePreAuthRateLimit(
  request: Request,
  env: WorkerEnv,
  scope: string,
  routeDefault: number,
): Promise<Response | null> {
  const rlKey = await buildClientRateLimitKey(request, env, scope);
  const rl = await checkRateLimit(env.DB, rlKey, { limit: resolveRouteRateLimit(env, routeDefault) });
  if (!rl.allowed) {
    return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded', undefined, buildRateLimitHeaders(rl));
  }
  return null;
}

export async function handleEvaluatePreview(request: Request, env: WorkerEnv): Promise<Response> {
  const rlKey = await buildClientRateLimitKey(request, env, 'eval_preview');
  const rl = await checkRateLimit(env.DB, rlKey, { limit: resolveRouteRateLimit(env, 60) });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded', undefined, rlHeaders);

  try {
    const body = await readBoundedJsonObject<{ pr?: PullRequestEvidenceInput } & PullRequestEvidenceInput>(
      request,
      BODY_LIMITS.previewBytes,
    );
    assertZeroCustomerPayload(body, 'evaluate-preview');
    const prInput = (body.pr && typeof body.pr === 'object' ? body.pr : body) as PullRequestEvidenceInput;
    const shapeErr = validatePrEvidenceShape(prInput, false);
    if (shapeErr) {
      return errorResponse(400, 'VALIDATION_ERROR', shapeErr, undefined, rlHeaders);
    }
    const normalized: PullRequestEvidenceInput = {
      ...prInput,
      headSha: typeof prInput.headSha === 'string' ? prInput.headSha : '0000000',
      reviews: prInput.reviews ?? [],
      commits: prInput.commits ?? [],
    };
    const evaluation = await evaluatePullRequestSod(normalized);
    return jsonResponse({ ok: true, evaluation }, 200, rlHeaders);
  } catch (err) {
    return handleFirewallOrBodyError(err, rlHeaders);
  }
}

export async function handleNotarize(
  request: Request,
  env: WorkerEnv,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const blocked = await enforcePreAuthRateLimit(request, env, 'preauth_notarize', 120);
  if (blocked) return blocked;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  if (!auth.scopes.includes('notarize:write')) {
    return errorResponse(403, 'INSUFFICIENT_SCOPE', 'API key lacks notarize:write scope');
  }

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found');

  try {
    const body = await readBoundedJsonObject<{ pr?: PullRequestEvidenceInput } & PullRequestEvidenceInput>(
      request,
      resolveNotarizeMaxBytes(env),
    );
    assertZeroCustomerPayload(body, 'api.v1.notarize');
    const prInput = (body.pr && typeof body.pr === 'object' ? body.pr : body) as PullRequestEvidenceInput;
    const shapeErr = validatePrEvidenceShape(prInput, true);
    if (shapeErr) {
      return errorResponse(400, 'VALIDATION_ERROR', shapeErr);
    }
    const normalized: PullRequestEvidenceInput = {
      ...prInput,
      reviews: prInput.reviews ?? [],
      commits: prInput.commits ?? [],
    };

    const evaluation = await evaluatePullRequestSod(normalized);
    const receipt = await appendNotaryReceipt(env, {
      org,
      evaluation,
      sessionDigests: normalized.sessionDigests,
    });

    return jsonResponse(
      {
        ok: true,
        evaluation,
        receipt,
      },
      201,
    );
  } catch (err) {
    return handleFirewallOrBodyError(err);
  }
}

export async function handleIngestSessionDigest(
  request: Request,
  env: WorkerEnv,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const blocked = await enforcePreAuthRateLimit(request, env, 'preauth_digests', 120);
  if (blocked) return blocked;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  if (!auth.scopes.includes('notarize:write')) {
    return errorResponse(403, 'INSUFFICIENT_SCOPE', 'API key lacks notarize:write scope');
  }

  try {
    const digest = await readBoundedJsonObject<AgentSessionDigest>(request, BODY_LIMITS.apiActionBytes);
    assertZeroCustomerPayload(digest, 'api.v1.session-digests');

    if (
      digest.schemaVersion !== 'mergenotary.session-digest.v1' ||
      typeof digest.digestId !== 'string' ||
      digest.digestId.length < 6 ||
      digest.digestId.length > 128 ||
      typeof digest.operatorId !== 'string' ||
      digest.operatorId.length < 1 ||
      digest.operatorId.length > 120 ||
      typeof digest.agentTool !== 'string' ||
      digest.agentTool.length < 1 ||
      digest.agentTool.length > 64 ||
      typeof digest.model !== 'string' ||
      digest.model.length < 1 ||
      digest.model.length > 120 ||
      typeof digest.signatureB64Url !== 'string' ||
      digest.signatureB64Url.length < 40 ||
      digest.signatureB64Url.length > 256 ||
      typeof digest.keyId !== 'string' ||
      digest.keyId.length < 1 ||
      digest.keyId.length > 80 ||
      typeof digest.createdAt !== 'string' ||
      !Number.isFinite(Date.parse(digest.createdAt)) ||
      typeof digest.promptSha256 !== 'string' ||
      !/^[0-9a-f]{64}$/i.test(digest.promptSha256) ||
      typeof digest.diffSha256 !== 'string' ||
      !/^[0-9a-f]{64}$/i.test(digest.diffSha256) ||
      (digest.commitSha !== undefined && (typeof digest.commitSha !== 'string' || digest.commitSha.length < 7 || digest.commitSha.length > 64))
    ) {
      return errorResponse(400, 'VALIDATION_ERROR', 'Invalid AgentSessionDigest payload');
    }

    const sigCheck = await verifySingleSessionDigest(digest);

    await env.DB.prepare(
      `INSERT INTO session_digests (
         org_id, digest_id, repository, operator_id, agent_tool, model,
         prompt_sha256, diff_sha256, commit_sha, signature_b64url, key_id,
         signature_verified, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(org_id, digest_id) DO UPDATE SET
         repository = excluded.repository,
         operator_id = excluded.operator_id,
         agent_tool = excluded.agent_tool,
         model = excluded.model,
         prompt_sha256 = excluded.prompt_sha256,
         diff_sha256 = excluded.diff_sha256,
         commit_sha = excluded.commit_sha,
         signature_b64url = excluded.signature_b64url,
         key_id = excluded.key_id,
         signature_verified = excluded.signature_verified,
         created_at = excluded.created_at`,
    )
      .bind(
        auth.orgId,
        digest.digestId,
        digest.repository ?? `${auth.orgSlug}/unknown`,
        digest.operatorId,
        digest.agentTool,
        digest.model,
        digest.promptSha256.toLowerCase(),
        digest.diffSha256.toLowerCase(),
        digest.commitSha ?? null,
        digest.signatureB64Url,
        digest.keyId,
        sigCheck.valid ? 1 : 0,
        digest.createdAt,
      )
      .run();

    return jsonResponse({ ok: true, digestId: digest.digestId, signatureVerified: sigCheck.valid }, 201);
  } catch (err) {
    return handleFirewallOrBodyError(err);
  }
}

export async function handleListOrgReceipts(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const blocked = await enforcePreAuthRateLimit(request, env, 'preauth_read', 120);
  if (blocked) return blocked;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  if (!assertTenantMatch(auth, orgParam)) return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  if (!auth.scopes.includes('evidence:read')) return errorResponse(403, 'INSUFFICIENT_SCOPE', 'Missing evidence:read scope');

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found');
  const plan = PLAN_LIMITS[org.plan_tier];
  const rows = await listOrgReceipts(env.DB, org.id, 100, plan.retentionDays);

  return jsonResponse({
    ok: true,
    org: { id: org.id, slug: org.slug, planTier: org.plan_tier, retentionDays: plan.retentionDays },
    receipts: rows,
  });
}

export async function handleGetOrgReceipt(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  receiptId: string,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const blocked = await enforcePreAuthRateLimit(request, env, 'preauth_read', 120);
  if (blocked) return blocked;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  if (!assertTenantMatch(auth, orgParam)) return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  if (!auth.scopes.includes('evidence:read')) return errorResponse(403, 'INSUFFICIENT_SCOPE', 'Missing evidence:read scope');

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found');
  const plan = PLAN_LIMITS[org.plan_tier];
  const found = await getReceiptFromStorage(env, auth.orgId, receiptId, plan.retentionDays);
  if (!found) return errorResponse(404, 'RECEIPT_NOT_FOUND', 'Receipt not found or outside plan retention window');
  return jsonResponse({ ok: true, logEntry: found.row, receipt: found.receipt });
}

export async function handleVerifyOrgTransparencyLog(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const blocked = await enforcePreAuthRateLimit(request, env, 'preauth_verify', 30);
  if (blocked) return blocked;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  if (!assertTenantMatch(auth, orgParam)) return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  if (!auth.scopes.includes('evidence:read')) return errorResponse(403, 'INSUFFICIENT_SCOPE', 'Missing evidence:read scope');

  const verify = await verifyOrgTransparencyLog(env.DB, auth.orgId);
  return jsonResponse({ ok: verify.valid, ...verify }, verify.valid ? 200 : 503);
}

export async function handleOrgEvidenceBinder(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const blocked = await enforcePreAuthRateLimit(request, env, 'preauth_binder', 20);
  if (blocked) return blocked;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  if (!assertTenantMatch(auth, orgParam)) return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  if (!auth.scopes.includes('evidence:read')) return errorResponse(403, 'INSUFFICIENT_SCOPE', 'Missing evidence:read scope');

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found');
  const plan = PLAN_LIMITS[org.plan_tier];
  if (!plan.soc2Binder) {
    return errorResponse(
      403,
      'PLAN_LIMIT_EXCEEDED',
      `Auditor Evidence Binders require Starter ($49/mo) or Growth ($199/mo) plan (current: ${org.plan_tier}).`,
    );
  }

  const url = new URL(request.url);
  const sampleSize = Number.parseInt(url.searchParams.get('sampleSize') ?? '25', 10);
  const seed = url.searchParams.get('seed');
  const repoFilter = url.searchParams.get('repo') ?? undefined;
  const signing = resolveSigningKeys(env);
  if (!signing) return errorResponse(503, 'SIGNING_KEY_UNAVAILABLE', 'Ed25519 signing key unavailable');

  const report = await buildOrgAuditReportFromLog(env, org, repoFilter);
  const frameworks: ComplianceFrameworkId[] = plan.extendedFrameworks
    ? ['SOC2_CC8_1', 'ISO27001_A_8_32', 'ISO42001', 'HIPAA', 'DORA']
    : ['SOC2_CC8_1'];

  const binder = await buildEvidenceBinderPackage({
    binderId: `bnd_${org.slug}_${Date.now()}`,
    orgId: org.id,
    report,
    sampleSize: Number.isFinite(sampleSize) ? sampleSize : 25,
    seed,
    frameworks,
    privateKeyJwk: signing.privateKeyJwk,
    keyId: signing.keyId,
  });

  return jsonResponse({
    ok: true,
    planTier: org.plan_tier,
    manifest: binder.manifest,
    controls: binder.controls,
    artifacts: binder.artifacts.map((a) => ({
      key: a.key,
      filename: a.filename,
      mimeType: a.mimeType,
      sha256: a.sha256,
      byteLength: a.byteLength,
      rowCount: a.rowCount,
      content: a.content,
    })),
  });
}

export async function handleOrgComplianceIntegration(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  target: 'vanta' | 'drata' | 'sync',
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const blocked = await enforcePreAuthRateLimit(request, env, 'preauth_compliance', 20);
  if (blocked) return blocked;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  if (!assertTenantMatch(auth, orgParam)) return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  if (target === 'sync') {
    if (!auth.scopes.includes('notarize:write') && !auth.scopes.includes('compliance:write')) {
      return errorResponse(403, 'INSUFFICIENT_SCOPE', 'Missing compliance:write or notarize:write scope');
    }
  } else if (!auth.scopes.includes('evidence:read')) {
    return errorResponse(403, 'INSUFFICIENT_SCOPE', 'Missing evidence:read scope');
  }

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found');
  const plan = PLAN_LIMITS[org.plan_tier];
  if (!plan.vantaDrataSync) {
    return errorResponse(
      403,
      'PLAN_LIMIT_EXCEEDED',
      `Vanta & Drata Custom Test/Evidence sync requires the Growth ($199/mo) plan (current: ${org.plan_tier}).`,
    );
  }

  const signing = resolveSigningKeys(env);
  if (!signing) return errorResponse(503, 'SIGNING_KEY_UNAVAILABLE', 'Ed25519 signing key unavailable');

  const report = await buildOrgAuditReportFromLog(env, org);
  const binder = await buildEvidenceBinderPackage({
    binderId: `bnd_${org.slug}_sync`,
    orgId: org.id,
    report,
    frameworks: ['SOC2_CC8_1', 'ISO27001_A_8_32', 'ISO42001', 'HIPAA', 'DORA'],
    privateKeyJwk: signing.privateKeyJwk,
    keyId: signing.keyId,
  });

  const vantaPayload = buildVantaCustomTestPayload({
    externalId: binder.manifest.binderId,
    orgId: org.id,
    report,
    binderChainSha256: binder.manifest.binderChainSha256,
    signatureB64Url: binder.manifest.signatureB64Url!,
    keyId: signing.keyId,
  });

  const drataPayload = buildDrataCustomEvidencePayload({
    evidenceId: binder.manifest.binderId,
    tenantOrgId: org.id,
    report,
    attestationDigestSha256: binder.manifest.binderChainSha256,
    signatureB64Url: binder.manifest.signatureB64Url!,
    keyId: signing.keyId,
  });

  if (target === 'vanta') return jsonResponse({ ok: true, vanta: vantaPayload });
  if (target === 'drata') return jsonResponse({ ok: true, drata: drataPayload });

  // POST /compliance/sync — strictly enforce official Vanta/Drata HTTPS hosts (prevents SSRF/outbound relay)
  let body: { target?: 'vanta' | 'drata' | 'both'; webhookUrl?: string } = { target: 'both' };
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader !== '0') {
    try {
      const text = await request.text();
      if (text.trim().length > 0) {
        const cloneReq = new Request(request.url, { method: 'POST', body: text, headers: request.headers });
        body = await readBoundedJsonObject<{ target?: 'vanta' | 'drata' | 'both'; webhookUrl?: string }>(
          cloneReq,
          BODY_LIMITS.apiActionBytes,
        );
      }
    } catch (err) {
      return handleFirewallOrBodyError(err);
    }
  }

  const syncResults: Array<{ target: 'vanta' | 'drata'; ok: boolean; status: number; detail: string }> = [];
  const targetsToSync: Array<'vanta' | 'drata'> =
    body.target === 'vanta' ? ['vanta'] : body.target === 'drata' ? ['drata'] : ['vanta', 'drata'];

  for (const t of targetsToSync) {
    const destUrl = typeof body.webhookUrl === 'string' && body.webhookUrl.trim().length > 0 ? body.webhookUrl.trim() : null;
    if (!destUrl) {
      syncResults.push({ target: t, ok: true, status: 0, detail: 'payload_prepared_no_webhook_url' });
      continue;
    }
    const allowedHosts = COMPLIANCE_ALLOWED_HOSTS[t];
    try {
      const resp = await safeFetch(
        destUrl,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(t === 'vanta' ? vantaPayload : drataPayload),
        },
        { allowedHosts },
      );
      await resp.body?.cancel().catch(() => undefined);
      const statusStr = resp.ok ? 'delivered' : `http_${resp.status}`;
      syncResults.push({ target: t, ok: resp.ok, status: resp.status, detail: statusStr });
      await env.DB.prepare(
        `INSERT INTO compliance_sync_events (id, org_id, target, external_id, status, http_status, synced_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(`sync_${randomHex(8)}`, org.id, t, binder.manifest.binderId, resp.ok ? 'delivered' : 'failed', resp.status, new Date().toISOString())
        .run()
        .catch(() => undefined);
    } catch (err) {
      if (err instanceof SsrfBlockedError) return errorResponse(400, err.code, err.message);
      syncResults.push({
        target: t,
        ok: false,
        status: 0,
        detail: redactSecrets(err instanceof Error ? err.message : 'sync_error'),
      });
    }
  }

  return jsonResponse({ ok: true, binderId: binder.manifest.binderId, syncResults, vanta: vantaPayload, drata: drataPayload });
}

export async function handleCreateBillingCheckout(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const blocked = await enforcePreAuthRateLimit(request, env, 'preauth_billing', 30);
  if (blocked) return blocked;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  if (!assertTenantMatch(auth, orgParam)) return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  if (!auth.scopes.includes('billing:write')) return errorResponse(403, 'INSUFFICIENT_SCOPE', 'Missing billing:write scope');

  if (!resolvePolarCheckoutSigningSecret(env)) {
    return errorResponse(503, 'BILLING_NOT_CONFIGURED', 'POLAR_CHECKOUT_SIGNING_SECRET not configured');
  }

  let body: { planTier?: string; successUrl?: string };
  try {
    body = await readBoundedJsonObject(request, BODY_LIMITS.apiActionBytes);
  } catch (err) {
    return handleFirewallOrBodyError(err);
  }

  const tier = typeof body.planTier === 'string' ? body.planTier.trim().toLowerCase() : '';
  if (tier !== 'starter' && tier !== 'growth') {
    return errorResponse(400, 'INVALID_PLAN_TIER', 'planTier must be "starter" ($49/mo) or "growth" ($199/mo)');
  }

  const productId = (tier === 'growth' ? env.POLAR_GROWTH_PRODUCT_ID : env.POLAR_STARTER_PRODUCT_ID)?.trim() ?? '';
  const { token: orgBindingToken, expiresAt } = await createPolarOrgBindingToken(env, auth.orgId, 3600);

  let checkoutUrl: string | null = null;
  const staticUrl = tier === 'growth' ? env.POLAR_GROWTH_CHECKOUT_URL : env.POLAR_STARTER_CHECKOUT_URL;
  if (staticUrl && !staticUrl.includes('placeholder-')) {
    const clean = safeUrl(staticUrl, '');
    if (clean) {
      const u = new URL(clean);
      u.searchParams.set('metadata[org_id]', auth.orgId);
      u.searchParams.set('metadata[org_slug]', auth.orgSlug);
      u.searchParams.set('metadata[org_binding_token]', orgBindingToken);
      checkoutUrl = u.toString();
    }
  }

  await appendAdminAuditEvent(env.DB, 'api_key', auth.apiKeyId, 'billing.checkout_created', { tier, productId }, auth.orgId);
  return jsonResponse({
    ok: true,
    orgId: auth.orgId,
    planTier: tier,
    productId: productId || null,
    orgBindingToken,
    expiresAt,
    checkoutUrl,
  });
}

export async function handlePublicBadgeSvg(request: Request, env: WorkerEnv, slug: string): Promise<Response> {
  const blocked = await enforcePreAuthRateLimit(request, env, 'public_badge', 120);
  if (blocked) return blocked;

  const org = await getOrgBySlug(env.DB, slug);
  if (!org || org.trust_badge_public !== 1) {
    return svgResponse(renderSodBadgeSvg({ grade: 'unmonitored', rightLabel: 'Private / Unverified' }), 404, 'no-store');
  }
  const summary = await computeOrgBadgeSummaryFromDb(env.DB, org);
  if (summary.totalPrs === 0) {
    return svgResponse(renderSodBadgeSvg({ grade: 'unmonitored', rightLabel: 'Awaiting PRs' }), 200);
  }
  return svgResponse(renderSodBadgeSvg({ score: summary.score, grade: summary.grade }), 200);
}
