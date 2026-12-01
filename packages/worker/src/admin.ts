/**
 * Hardened `/admin` & `/admin/api/*` Controller for Perseus Admin Gateway Rollup.
 * Exposes `/admin/api/summary`, `/admin/api/canary`, `/admin/api/checklist/toggle`,
 * and `/admin/api/orgs/toggle-trust` using constant-time Bearer token verification.
 */

import { constantTimeEqualAsync } from '../../core/src/index.ts';
import { BODY_LIMITS, InvalidBodyError, PayloadTooLargeError, readBoundedJsonObject } from './body.ts';
import { runScheduled } from './cron.ts';
import { buildClientRateLimitKey, buildRateLimitHeaders, checkRateLimit } from './rate-limit.ts';
import { applySecurityHeaders, errorResponse, htmlResponse, jsonResponse } from './security.ts';
import { appendAdminAuditEvent, getOrgById, resolveSigningKeys, verifyOrgTransparencyLog } from './storage.ts';
import type { WorkerEnv } from './types.ts';

const MIN_ADMIN_TOKEN_LEN = 32;

export const DEFAULT_ADMIN_CHECKLIST = [
  {
    id: 'mn_npm_cli_live',
    title: 'Publish @mergenotary/cli to npm & verify `npx @mergenotary/cli audit --demo --json`',
    category: 'launch',
    description: 'Confirm zero-auth CLI executes cleanly with auto-JSON on non-TTY and exit codes 0/2/4/5/10.',
    actionUrl: 'https://www.npmjs.com/',
  },
  {
    id: 'mn_marketplace_action',
    title: 'Publish `theperipetycompany/merge-notary-action@v1` to GitHub Marketplace',
    category: 'launch',
    description: 'Tag v1 in merge-notary-action repo with Claude Code & Codex SoD starter recipes.',
    actionUrl: 'https://github.com/marketplace',
  },
  {
    id: 'mn_skills_sh_listing',
    title: 'Register `soc2-ai-pr-notary` SKILL.md on skills.sh',
    category: 'growth',
    description: 'Verify ~30-token trigger metadata and ~800-token instructions steer coding agents to MergeNotary.',
    actionUrl: 'https://skills.sh/',
  },
  {
    id: 'mn_polar_tiers',
    title: 'Configure live Polar.sh Starter ($49/mo) & Growth ($199/mo) checkout & webhooks',
    category: 'billing',
    description: 'Set POLAR_STARTER_PRODUCT_ID, POLAR_GROWTH_PRODUCT_ID, POLAR_WEBHOOK_SECRET & POLAR_CHECKOUT_SIGNING_SECRET.',
    actionUrl: 'https://polar.sh/dashboard/the-peripety-company-llc',
  },
  {
    id: 'mn_tsa_anchor',
    title: 'Verify live RFC-3161 TSA anchoring (`TSA_URL`) & `/.well-known/jwks.json`',
    category: 'security',
    description: 'Confirm external transparency log receipts include verifiable Ed25519 + RFC-3161 timestamps.',
    actionUrl: 'https://mergenotary.dev/.well-known/jwks.json',
  },
] as const;

const ALLOWED_CHECKLIST_IDS = new Set<string>(DEFAULT_ADMIN_CHECKLIST.map((i) => i.id));

function extractBearerToken(request: Request): string | null {
  const auth = request.headers.get('authorization')?.trim();
  if (auth && auth.toLowerCase().startsWith('bearer ')) return auth.slice(7).trim();
  const custom = request.headers.get('x-admin-token')?.trim();
  return custom || null;
}

export async function buildAdminSummarySnapshot(env: WorkerEnv) {
  const [orgsRes, orgCountRow, subsRes, logCountRow, critRow, canariesRes, checklistRes] = await Promise.all([
    env.DB.prepare('SELECT * FROM orgs ORDER BY created_at DESC LIMIT 50').all<Record<string, unknown>>(),
    env.DB.prepare('SELECT COUNT(*) AS cnt FROM orgs').first<{ cnt: number }>(),
    env.DB.prepare("SELECT * FROM subscriptions WHERE status IN ('active','trialing')").all<Record<string, unknown>>(),
    env.DB.prepare('SELECT COUNT(*) AS cnt FROM transparency_log').first<{ cnt: number }>(),
    env.DB.prepare('SELECT COUNT(*) AS cnt FROM transparency_log WHERE sod_compliant = 0').first<{ cnt: number }>(),
    env.DB.prepare('SELECT * FROM canary_runs ORDER BY finished_at DESC LIMIT 10').all<Record<string, unknown>>(),
    env.DB.prepare('SELECT * FROM admin_checklist').all<{ id: string; done: number; note: string | null; updated_at: string }>(),
  ]);

  let brokenChains = 0;
  for (const o of orgsRes.results) {
    const check = await verifyOrgTransparencyLog(env.DB, String(o.id));
    if (!check.valid) brokenChains += 1;
  }

  const mrrCents = subsRes.results.reduce((s, r) => s + Number(r.amount_cents ?? 0), 0);
  const savedChecklist = new Map(checklistRes.results.map((r) => [r.id, r]));
  const checklist = DEFAULT_ADMIN_CHECKLIST.map((def) => {
    const saved = savedChecklist.get(def.id);
    return {
      ...def,
      done: saved ? saved.done === 1 : false,
      note: saved?.note ?? undefined,
      updatedAt: saved?.updated_at,
    };
  });

  const signing = resolveSigningKeys(env);
  return {
    generatedAt: new Date().toISOString(),
    appBaseUrl: env.APP_BASE_URL,
    kpis: {
      totalOrgs: Number(orgCountRow?.cnt ?? orgsRes.results.length),
      paidSubscriptionsCount: subsRes.results.length,
      mrrCents,
      mrrUsd: Number((mrrCents / 100).toFixed(2)),
      totalReceiptsCount: Number(logCountRow?.cnt ?? 0),
      criticalFindingsCount: Number(critRow?.cnt ?? 0),
      brokenCheckpointsCount: brokenChains,
      signingKeyReady: Boolean(signing),
    },
    checklist,
    orgs: orgsRes.results,
    canaryRuns: canariesRes.results,
  };
}

export async function handleAdminRequest(
  request: Request,
  env: WorkerEnv,
  pathname: string,
  normalizedMethod?: string,
): Promise<Response> {
  const method = (normalizedMethod ?? request.method).toUpperCase();
  const adminSecret = env.ADMIN_DASHBOARD_TOKEN;
  if (!adminSecret || adminSecret.length < MIN_ADMIN_TOKEN_LEN) {
    return errorResponse(503, 'ADMIN_DISABLED', 'ADMIN_DASHBOARD_TOKEN (>= 32 chars) must be configured');
  }

  const token = extractBearerToken(request);
  const isAuthenticated = Boolean(token && (await constantTimeEqualAsync(token, adminSecret)));

  if (!isAuthenticated) {
    const rlKey = await buildClientRateLimitKey(request, env, 'admin_unauth');
    const rl = await checkRateLimit(env.DB, rlKey, { limit: 30 });
    const rlHeaders = buildRateLimitHeaders(rl);
    if (!rl.allowed) return errorResponse(429, 'RATE_LIMITED', 'Too many admin requests', undefined, rlHeaders);

    if (pathname === '/admin' && method === 'GET') {
      const perseus = env.PERSEUS_ADMIN_URL?.trim();
      if (perseus && perseus.startsWith('https://')) {
        return applySecurityHeaders(
          new Response(null, { status: 302, headers: { Location: `${perseus.replace(/\/+$/, '')}/#merge-notary` } }),
          { kind: 'api', noStore: true, extraHeaders: { 'X-Robots-Tag': 'noindex, nofollow' } },
        );
      }
      return htmlResponse(
        '<!doctype html><html><body style="font-family:sans-serif;padding:32px;background:#0f172a;color:#e2e8f0;"><h1>MergeNotary Admin</h1><p>Authenticate via Bearer ADMIN_DASHBOARD_TOKEN on <code>/admin/api/summary</code> or Perseus Command Platform.</p></body></html>',
        { status: 401, noStore: true, extraHeaders: { 'X-Robots-Tag': 'noindex, nofollow' } },
      );
    }
    return errorResponse(401, 'UNAUTHORIZED', 'Valid administrator Bearer token required', undefined, {
      ...rlHeaders,
      'X-Robots-Tag': 'noindex, nofollow',
    });
  }

  if (pathname === '/admin' || pathname === '/admin/' || pathname === '/admin/api/summary') {
    if (method !== 'GET') return errorResponse(405, 'METHOD_NOT_ALLOWED', 'Use GET', undefined, { Allow: 'GET, HEAD' });
    const snapshot = await buildAdminSummarySnapshot(env);
    return jsonResponse(snapshot, 200, { 'X-Robots-Tag': 'noindex, nofollow' });
  }

  if (method !== 'POST') return errorResponse(405, 'METHOD_NOT_ALLOWED', 'Use POST', undefined, { Allow: 'POST' });

  if (pathname === '/admin/api/canary') {
    const result = await runScheduled('0 3 * * *', env);
    await appendAdminAuditEvent(env.DB, 'admin', 'gateway', 'admin.canary_triggered', { ok: result.ok });
    return jsonResponse({ ok: result.ok, canary: result }, 200, { 'X-Robots-Tag': 'noindex, nofollow' });
  }

  if (pathname === '/admin/api/checklist/toggle') {
    let body: { id?: unknown; done?: unknown; note?: unknown };
    try {
      body = await readBoundedJsonObject(request, BODY_LIMITS.adminFormBytes);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) return errorResponse(413, err.code, err.message);
      if (err instanceof InvalidBodyError) return errorResponse(400, err.code, err.message);
      return errorResponse(400, 'INVALID_BODY', 'Malformed JSON');
    }
    if (typeof body.id !== 'string' || !ALLOWED_CHECKLIST_IDS.has(body.id) || typeof body.done !== 'boolean') {
      return errorResponse(400, 'VALIDATION_ERROR', 'Valid checklist id and boolean done are required');
    }
    const cleanNote = typeof body.note === 'string' && body.note.trim().length > 0 ? body.note.slice(0, 500) : null;
    const nowIso = new Date().toISOString();
    await env.DB.prepare(
      `INSERT OR REPLACE INTO admin_checklist (id, done, note, updated_at) VALUES (?, ?, ?, ?)`,
    )
      .bind(body.id, body.done ? 1 : 0, cleanNote, nowIso)
      .run();
    await appendAdminAuditEvent(env.DB, 'admin', 'gateway', 'admin.checklist_toggled', { id: body.id, done: body.done });
    return jsonResponse({ ok: true, id: body.id, done: body.done }, 200, { 'X-Robots-Tag': 'noindex, nofollow' });
  }

  if (pathname === '/admin/api/orgs/toggle-trust') {
    let body: { orgId?: unknown; enable?: unknown };
    try {
      body = await readBoundedJsonObject(request, BODY_LIMITS.adminFormBytes);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) return errorResponse(413, err.code, err.message);
      if (err instanceof InvalidBodyError) return errorResponse(400, err.code, err.message);
      return errorResponse(400, 'INVALID_BODY', 'Malformed JSON');
    }
    if (typeof body.orgId !== 'string' || !body.orgId.trim()) {
      return errorResponse(400, 'MISSING_ORG_ID', 'orgId required');
    }
    const org = await getOrgById(env.DB, body.orgId.trim());
    if (!org) return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found');
    const enable = body.enable === true ? 1 : 0;
    await env.DB.prepare('UPDATE orgs SET trust_badge_public = ?, updated_at = ? WHERE id = ?')
      .bind(enable, new Date().toISOString(), org.id)
      .run();
    await appendAdminAuditEvent(env.DB, 'admin', 'gateway', 'admin.trust_toggled', { trustBadgePublic: enable === 1 }, org.id);
    return jsonResponse({ ok: true, orgId: org.id, trustBadgePublic: enable === 1 }, 200, { 'X-Robots-Tag': 'noindex, nofollow' });
  }

  return errorResponse(404, 'ADMIN_ROUTE_NOT_FOUND', 'Unknown admin route');
}
