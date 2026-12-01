/**
 * @mergenotary/worker — Cloudflare Workers Control Plane & External Transparency Log.
 */

import { handleAdminRequest } from './admin.ts';
import {
  handleCreateBillingCheckout,
  handleEvaluatePreview,
  handleGetOrgReceipt,
  handleHealth,
  handleIngestSessionDigest,
  handleJwks,
  handleListOrgReceipts,
  handleNotarize,
  handleOrgComplianceIntegration,
  handleOrgEvidenceBinder,
  handlePublicBadgeSvg,
  handleSecurityTxt,
  handleVerifyOrgTransparencyLog,
} from './api.ts';
import { PLAN_LIMITS, redactSecrets } from '../../core/src/index.ts';
import { runScheduled } from './cron.ts';
import { buildClientRateLimitKey, buildRateLimitHeaders, checkRateLimit, resolveRouteRateLimit } from './rate-limit.ts';
import { errorResponse, generateCspNonce, htmlResponse, textResponse } from './security.ts';
import { getOrgBySlug, getOrgLogHead, listOrgReceipts } from './storage.ts';
import type {
  D1LikeDatabase,
  D1PreparedStatementLike,
  D1ResultLike,
  ExecutionContextLike,
  R2LikeBucket,
  ScheduledRunResult,
  WorkerEnv,
} from './types.ts';
import { LLMS_TXT_CONTENT, SKILL_MD_CONTENT } from './web/llms.ts';
import { renderDocsHtml, renderLandingHtml, renderSecurityHtml, renderTrustPortalHtml } from './web/pages.ts';
import { handleGitHubWebhook, handlePolarWebhook } from './webhooks.ts';

export type {
  D1LikeDatabase,
  D1PreparedStatementLike,
  D1ResultLike,
  ExecutionContextLike,
  R2LikeBucket,
  ScheduledRunResult,
  WorkerEnv,
};
export { runScheduled };

function methodNotAllowed(method: string, pathname: string, allow: string): Response {
  return errorResponse(405, 'METHOD_NOT_ALLOWED', `Method ${method} not allowed for ${pathname}`, undefined, {
    Allow: allow,
  });
}

async function stripBodyForHead(res: Response): Promise<Response> {
  await res.body?.cancel().catch(() => undefined);
  return new Response(null, { status: res.status, statusText: res.statusText, headers: res.headers });
}

function safeDecodeParam(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

async function routeRequest(request: Request, env: WorkerEnv, ctx?: ExecutionContextLike): Promise<Response> {
  const url = new URL(request.url);
  const pathname = url.pathname.replace(/\/+$/, '') || '/';
  const origMethod = request.method.toUpperCase();
  const isHead = origMethod === 'HEAD';
  const method = isHead ? 'GET' : origMethod;
  const showcaseSlug = (env.PUBLIC_SHOWCASE_ORG_SLUG ?? '').trim().toLowerCase();

  // Well-known, Health & Agent Discovery
  if (pathname === '/api/health') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return handleHealth(env);
  }
  if (pathname === '/.well-known/jwks.json' || pathname === '/.well-known/mergenotary-jwks.json') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return handleJwks(env);
  }
  if (pathname === '/.well-known/security.txt') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return handleSecurityTxt(env);
  }
  if (pathname === '/llms.txt') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return textResponse(LLMS_TXT_CONTENT, 200, 'text/plain; charset=utf-8', 'public, max-age=300');
  }
  if (pathname === '/SKILL.md' || pathname === '/skills/soc2-ai-pr-notary/SKILL.md') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return textResponse(SKILL_MD_CONTENT, 200, 'text/markdown; charset=utf-8', 'public, max-age=300');
  }

  // Web UI Routes
  if (pathname === '/') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    const nonce = generateCspNonce();
    return htmlResponse(renderLandingHtml(env, nonce), { status: 200, nonce });
  }
  if (pathname === '/docs') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return htmlResponse(renderDocsHtml(showcaseSlug), { status: 200 });
  }
  if (pathname === '/security') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return htmlResponse(renderSecurityHtml(showcaseSlug), { status: 200 });
  }

  const trustMatch = /^\/trust\/([a-z0-9-]+)$/.exec(pathname);
  if (trustMatch) {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    const rlKey = await buildClientRateLimitKey(request, env, 'public_trust');
    const rl = await checkRateLimit(env.DB, rlKey, { limit: resolveRouteRateLimit(env, 60) });
    if (!rl.allowed) return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded', undefined, buildRateLimitHeaders(rl));
    const org = await getOrgBySlug(env.DB, trustMatch[1]!);
    if (!org || org.trust_badge_public !== 1) {
      return errorResponse(404, 'TRUST_PORTAL_NOT_FOUND', 'Public trust portal not enabled for this organization');
    }
    const plan = PLAN_LIMITS[org.plan_tier];
    const [receipts, head] = await Promise.all([
      listOrgReceipts(env.DB, org.id, 25, plan.retentionDays),
      getOrgLogHead(env.DB, org.id),
    ]);
    return htmlResponse(
      renderTrustPortalHtml({
        org,
        receipts,
        chainHeadHash: head.headHash,
        chainValid: true,
        showcaseSlug,
      }),
      { status: 200 },
    );
  }

  const badgeMatch = /^\/badge\/([a-z0-9-]+)\.svg$/.exec(pathname);
  if (badgeMatch) {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return handlePublicBadgeSvg(request, env, badgeMatch[1]!);
  }

  // Public & Authenticated API v1
  if (pathname === '/api/v1/evaluate-preview') {
    if (method !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    return handleEvaluatePreview(request, env);
  }
  if (pathname === '/api/v1/notarize') {
    if (method !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    return handleNotarize(request, env, ctx);
  }
  if (pathname === '/api/v1/session-digests') {
    if (method !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    return handleIngestSessionDigest(request, env, ctx);
  }

  const receiptsMatch = /^\/api\/v1\/orgs\/([^/]+)\/receipts$/.exec(pathname);
  if (receiptsMatch) {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    const orgParam = safeDecodeParam(receiptsMatch[1]!);
    if (!orgParam) return errorResponse(400, 'INVALID_PATH_ENCODING', 'Malformed URL path encoding');
    return handleListOrgReceipts(request, env, orgParam, ctx);
  }

  const receiptDetailMatch = /^\/api\/v1\/orgs\/([^/]+)\/receipts\/([^/]+)$/.exec(pathname);
  if (receiptDetailMatch) {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    const orgParam = safeDecodeParam(receiptDetailMatch[1]!);
    const receiptParam = safeDecodeParam(receiptDetailMatch[2]!);
    if (!orgParam || !receiptParam) return errorResponse(400, 'INVALID_PATH_ENCODING', 'Malformed URL path encoding');
    return handleGetOrgReceipt(request, env, orgParam, receiptParam, ctx);
  }

  const verifyLogMatch = /^\/api\/v1\/orgs\/([^/]+)\/transparency-log\/verify$/.exec(pathname);
  if (verifyLogMatch) {
    if (method !== 'POST' && method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, POST');
    const orgParam = safeDecodeParam(verifyLogMatch[1]!);
    if (!orgParam) return errorResponse(400, 'INVALID_PATH_ENCODING', 'Malformed URL path encoding');
    return handleVerifyOrgTransparencyLog(request, env, orgParam, ctx);
  }

  const binderMatch = /^\/api\/v1\/orgs\/([^/]+)\/evidence-binder$/.exec(pathname);
  if (binderMatch) {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    const orgParam = safeDecodeParam(binderMatch[1]!);
    if (!orgParam) return errorResponse(400, 'INVALID_PATH_ENCODING', 'Malformed URL path encoding');
    return handleOrgEvidenceBinder(request, env, orgParam, ctx);
  }

  const complianceMatch = /^\/api\/v1\/orgs\/([^/]+)\/compliance\/(vanta|drata|sync)$/.exec(pathname);
  if (complianceMatch) {
    const target = complianceMatch[2] as 'vanta' | 'drata' | 'sync';
    if (target === 'sync' && method !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    if (target !== 'sync' && method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    const orgParam = safeDecodeParam(complianceMatch[1]!);
    if (!orgParam) return errorResponse(400, 'INVALID_PATH_ENCODING', 'Malformed URL path encoding');
    return handleOrgComplianceIntegration(request, env, orgParam, target, ctx);
  }

  const checkoutMatch = /^\/api\/v1\/orgs\/([^/]+)\/billing\/checkout$/.exec(pathname);
  if (checkoutMatch) {
    if (method !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    const orgParam = safeDecodeParam(checkoutMatch[1]!);
    if (!orgParam) return errorResponse(400, 'INVALID_PATH_ENCODING', 'Malformed URL path encoding');
    return handleCreateBillingCheckout(request, env, orgParam, ctx);
  }

  // Webhooks & Admin
  if (pathname === '/webhooks/polar') {
    if (method !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    return handlePolarWebhook(request, env);
  }
  if (pathname === '/webhooks/github') {
    if (method !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    return handleGitHubWebhook(request, env);
  }
  if (pathname === '/admin' || pathname.startsWith('/admin/')) {
    return handleAdminRequest(request, env, pathname, method);
  }

  return errorResponse(404, 'ROUTE_NOT_FOUND', `No route matches ${pathname}`);
}

export default {
  async fetch(request: Request, env: WorkerEnv, ctx?: ExecutionContextLike): Promise<Response> {
    try {
      const response = await routeRequest(request, env, ctx);
      if (request.method.toUpperCase() === 'HEAD') {
        return stripBodyForHead(response);
      }
      return response;
    } catch (err) {
      console.error(
        JSON.stringify({
          level: 'error',
          event: 'mergenotary_unhandled_error',
          message: redactSecrets(err instanceof Error ? err.message.slice(0, 200) : 'Unhandled error'),
          timestamp: new Date().toISOString(),
        }),
      );
      return errorResponse(500, 'INTERNAL_SERVER_ERROR', 'Internal server error');
    }
  },
  async scheduled(controller: { readonly cron?: string }, env: WorkerEnv): Promise<void> {
    await runScheduled(controller.cron ?? '0 3 * * *', env);
  },
};
