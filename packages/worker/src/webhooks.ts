/**
 * Hardened Inbound Webhook Handlers: Polar.sh Billing & GitHub App Events.
 */

import {
  assertZeroCustomerPayload,
  base64ToBytes,
  bytesToUtf8,
  constantTimeEqualAsync,
  CustomerPayloadRejectedError,
  hexToBytes,
  hmacSha256Hex,
  randomHex,
  RawSecretDetectedError,
  sha256Hex,
  utf8ToBytes,
  verifyHmacSha256,
} from '../../core/src/index.ts';
import type { PlanTier } from '../../core/src/index.ts';
import { BODY_LIMITS, InvalidBodyError, PayloadTooLargeError, readBoundedBytes } from './body.ts';
import { buildClientRateLimitKey, buildRateLimitHeaders, checkRateLimit, resolveRouteRateLimit } from './rate-limit.ts';
import { errorResponse, jsonResponse } from './security.ts';
import { appendAdminAuditEvent, claimWebhookDelivery, getOrgById } from './storage.ts';
import type { WorkerEnv } from './types.ts';

const ALLOWED_POLAR_EVENTS = new Set([
  'subscription.created',
  'subscription.updated',
  'subscription.active',
  'subscription.canceled',
  'subscription.uncanceled',
  'subscription.revoked',
]);

function toBuf(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

export function resolvePolarCheckoutSigningSecret(env: WorkerEnv): string | null {
  const s = (env.POLAR_CHECKOUT_SIGNING_SECRET ?? '').trim();
  return s.length >= 16 ? s : null;
}

export async function createPolarOrgBindingToken(
  env: WorkerEnv,
  orgId: string,
  ttlSeconds = 3600,
): Promise<{ readonly token: string; readonly expiresAt: string }> {
  const secret = resolvePolarCheckoutSigningSecret(env);
  if (!secret) throw new Error('POLAR_CHECKOUT_SIGNING_SECRET is not configured');
  const expSec = Math.floor(Date.now() / 1000) + ttlSeconds;
  const nonce = randomHex(8);
  const sig = await hmacSha256Hex(secret, `mn-polar-bind|${orgId}|${expSec}|${nonce}`);
  return {
    token: `${orgId}.${expSec}.${nonce}.${sig}`,
    expiresAt: new Date(expSec * 1000).toISOString(),
  };
}

export async function verifyPolarOrgBindingToken(
  env: WorkerEnv,
  token: string,
  expectedOrgId?: string,
): Promise<string | null> {
  const secret = resolvePolarCheckoutSigningSecret(env);
  if (!secret) return null;
  const parts = token.split('.');
  if (parts.length !== 4) return null;
  const [orgId, expStr, nonce, sig] = parts as [string, string, string, string];
  if (!orgId || !/^\d{9,12}$/.test(expStr) || !/^[0-9a-f]{16}$/.test(nonce) || !/^[0-9a-f]{64}$/.test(sig)) {
    return null;
  }
  if (expectedOrgId && orgId !== expectedOrgId) return null;
  const expSec = Number.parseInt(expStr, 10);
  if (!Number.isFinite(expSec) || expSec < Math.floor(Date.now() / 1000)) return null;
  const expectedSig = await hmacSha256Hex(secret, `mn-polar-bind|${orgId}|${expSec}|${nonce}`);
  const ok = await constantTimeEqualAsync(sig, expectedSig);
  return ok ? orgId : null;
}

async function verifyPolarSignature(
  secret: string,
  webhookId: string,
  webhookTimestamp: string,
  rawBytes: Uint8Array,
  signatureHeader: string,
): Promise<boolean> {
  const trimmed = secret.trim();
  if (!trimmed) return false;
  const secretBytes = trimmed.startsWith('whsec_')
    ? (() => {
        try {
          return base64ToBytes(trimmed.slice('whsec_'.length));
        } catch {
          return utf8ToBytes(trimmed);
        }
      })()
    : utf8ToBytes(trimmed);

  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    toBuf(secretBytes),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify'],
  );

  const signedBuf = toBuf(utf8ToBytes(`${webhookId}.${webhookTimestamp}.${bytesToUtf8(rawBytes)}`));
  for (const token of signatureHeader.trim().split(/\s+/).filter(Boolean)) {
    if (token.startsWith('v1,')) {
      try {
        const sigBytes = base64ToBytes(token.slice(3));
        if (sigBytes.byteLength === 32 && (await globalThis.crypto.subtle.verify('HMAC', key, toBuf(sigBytes), signedBuf))) {
          return true;
        }
      } catch {
        continue;
      }
    } else if (/^(?:sha256=)?[0-9a-fA-F]{64}$/.test(token)) {
      try {
        const sigBytes = hexToBytes(token.replace(/^sha256=/i, ''));
        if (sigBytes.byteLength === 32 && (await globalThis.crypto.subtle.verify('HMAC', key, toBuf(sigBytes), signedBuf))) {
          return true;
        }
      } catch {
        continue;
      }
    }
  }
  return false;
}

function mapPolarProductToTier(env: WorkerEnv, productId: string): PlanTier | null {
  if (env.POLAR_GROWTH_PRODUCT_ID && productId === env.POLAR_GROWTH_PRODUCT_ID.trim()) return 'growth';
  if (env.POLAR_STARTER_PRODUCT_ID && productId === env.POLAR_STARTER_PRODUCT_ID.trim()) return 'starter';
  return null;
}

export async function handlePolarWebhook(request: Request, env: WorkerEnv): Promise<Response> {
  if (!env.POLAR_WEBHOOK_SECRET || env.POLAR_WEBHOOK_SECRET.trim().length < 16) {
    return errorResponse(503, 'WEBHOOK_NOT_CONFIGURED', 'Polar webhook secret is not configured');
  }
  const rlKey = await buildClientRateLimitKey(request, env, 'webhook_polar');
  const rl = await checkRateLimit(env.DB, rlKey, { limit: resolveRouteRateLimit(env, 120) });
  if (!rl.allowed) return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded', undefined, buildRateLimitHeaders(rl));

  let rawBytes: Uint8Array;
  try {
    rawBytes = await readBoundedBytes(request, BODY_LIMITS.webhookBytes);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) return errorResponse(413, err.code, err.message);
    return errorResponse(400, 'BODY_READ_ERROR', 'Failed to read Polar webhook body');
  }

  const webhookId = request.headers.get('webhook-id')?.trim() ?? '';
  const webhookTs = request.headers.get('webhook-timestamp')?.trim() ?? '';
  const webhookSig = request.headers.get('webhook-signature')?.trim() ?? '';
  if (!webhookId || !webhookTs || !webhookSig) {
    return errorResponse(401, 'INVALID_SIGNATURE', 'Missing Standard Webhooks headers');
  }
  const tsNum = Number.parseInt(webhookTs, 10);
  if (!Number.isFinite(tsNum) || Math.abs(Math.floor(Date.now() / 1000) - tsNum) > 300) {
    return errorResponse(401, 'STALE_WEBHOOK_TIMESTAMP', 'Webhook timestamp outside 300s window');
  }

  const sigOk = await verifyPolarSignature(env.POLAR_WEBHOOK_SECRET, webhookId, webhookTs, rawBytes, webhookSig);
  if (!sigOk) return errorResponse(401, 'INVALID_SIGNATURE', 'Polar webhook HMAC verification failed');

  let event: Record<string, unknown>;
  try {
    event = JSON.parse(bytesToUtf8(rawBytes)) as Record<string, unknown>;
  } catch {
    return errorResponse(400, 'INVALID_JSON', 'Malformed Polar JSON body');
  }

  const deliveryClaimed = await claimWebhookDelivery(env.DB, 'polar', webhookId, sha256Hex(rawBytes));
  if (!deliveryClaimed) return errorResponse(409, 'WEBHOOK_REPLAY_DETECTED', 'Duplicate webhook delivery');

  const eventType = typeof event.type === 'string' ? event.type : '';
  if (!ALLOWED_POLAR_EVENTS.has(eventType)) {
    return jsonResponse({ ok: true, ignored: true, eventType }, 200);
  }

  const data = (event.data && typeof event.data === 'object' ? event.data : {}) as Record<string, unknown>;
  const metadata = (data.metadata && typeof data.metadata === 'object' ? data.metadata : {}) as Record<string, unknown>;
  const bindingToken = typeof metadata.org_binding_token === 'string' ? metadata.org_binding_token : '';
  const rawOrgId = typeof metadata.org_id === 'string' ? metadata.org_id : '';
  const boundOrgId = bindingToken ? await verifyPolarOrgBindingToken(env, bindingToken, rawOrgId || undefined) : rawOrgId || null;

  if (!boundOrgId) {
    return errorResponse(400, 'MISSING_ORG_BINDING', 'Valid org_binding_token or org_id required in Polar metadata');
  }

  const org = await getOrgById(env.DB, boundOrgId);
  if (!org) return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found');

  const productId = String(data.product_id ?? '');
  const mappedTier = mapPolarProductToTier(env, productId) ?? 'starter';
  const subStatus = String(data.status ?? 'active').toLowerCase();
  const isRevoked = eventType === 'subscription.revoked' || subStatus === 'revoked';
  const nextPlanTier: PlanTier = isRevoked ? 'free' : mappedTier;
  const amountCents = nextPlanTier === 'growth' ? 19900 : nextPlanTier === 'starter' ? 4900 : 0;
  const nowIso = new Date().toISOString();
  const extSubId = String(data.id ?? `sub_${webhookId}`);
  const extCustId = String(data.customer_id ?? 'cust_unknown');

  await env.DB.batch([
    env.DB.prepare('UPDATE orgs SET plan_tier = ?, updated_at = ? WHERE id = ?').bind(nextPlanTier, nowIso, org.id),
    env.DB.prepare(
      `INSERT INTO subscriptions (
         id, org_id, billing_provider, external_subscription_id, external_customer_id,
         plan_tier, status, amount_cents, currency, cancel_at_period_end, created_at, updated_at
       ) VALUES (?, ?, 'polar', ?, ?, ?, ?, ?, 'USD', ?, ?, ?)
       ON CONFLICT(external_subscription_id) DO UPDATE SET
         plan_tier = excluded.plan_tier,
         status = excluded.status,
         amount_cents = excluded.amount_cents,
         cancel_at_period_end = excluded.cancel_at_period_end,
         updated_at = excluded.updated_at`,
    ).bind(
      `sub_${randomHex(8)}`,
      org.id,
      extSubId,
      extCustId,
      nextPlanTier,
      isRevoked ? 'revoked' : eventType === 'subscription.canceled' ? 'canceled' : 'active',
      amountCents,
      eventType === 'subscription.canceled' ? 1 : 0,
      nowIso,
      nowIso,
    ),
  ]);

  await appendAdminAuditEvent(env.DB, 'webhook', 'polar', `polar.${eventType}`, { planTier: nextPlanTier, extSubId }, org.id);
  return jsonResponse({ ok: true, orgId: org.id, planTier: nextPlanTier, eventType }, 200);
}

export async function handleGitHubWebhook(request: Request, env: WorkerEnv): Promise<Response> {
  if (!env.GITHUB_WEBHOOK_SECRET || env.GITHUB_WEBHOOK_SECRET.trim().length < 16) {
    return errorResponse(503, 'WEBHOOK_NOT_CONFIGURED', 'GitHub webhook secret is not configured');
  }
  const rlKey = await buildClientRateLimitKey(request, env, 'webhook_github');
  const rl = await checkRateLimit(env.DB, rlKey, { limit: resolveRouteRateLimit(env, 120) });
  if (!rl.allowed) return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded', undefined, buildRateLimitHeaders(rl));

  let rawBytes: Uint8Array;
  try {
    rawBytes = await readBoundedBytes(request, BODY_LIMITS.webhookBytes);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) return errorResponse(413, err.code, err.message);
    return errorResponse(400, 'BODY_READ_ERROR', 'Failed to read GitHub webhook body');
  }

  const sig = request.headers.get('x-hub-signature-256');
  const deliveryId = request.headers.get('x-github-delivery')?.trim() ?? '';
  const eventType = request.headers.get('x-github-event')?.trim() ?? 'unknown';

  if (!sig || !sig.startsWith('sha256=') || !(await verifyHmacSha256(env.GITHUB_WEBHOOK_SECRET, rawBytes, sig))) {
    return errorResponse(401, 'INVALID_SIGNATURE', 'GitHub webhook signature verification failed');
  }
  if (deliveryId.length < 4 || deliveryId.length > 128) {
    return errorResponse(400, 'MISSING_DELIVERY_ID', 'Valid X-GitHub-Delivery header required');
  }

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(bytesToUtf8(rawBytes)) as Record<string, unknown>;
    assertZeroCustomerPayload(
      { action: payload.action, eventType, deliveryId },
      'webhooks.github',
    );
  } catch (err) {
    if (err instanceof RawSecretDetectedError || err instanceof CustomerPayloadRejectedError) {
      return errorResponse(422, err.code, err.message);
    }
    if (err instanceof InvalidBodyError) return errorResponse(400, err.code, err.message);
    return errorResponse(400, 'INVALID_BODY', 'Malformed webhook JSON');
  }

  const claimed = await claimWebhookDelivery(env.DB, 'github', deliveryId, sha256Hex(rawBytes));
  if (!claimed) return errorResponse(409, 'WEBHOOK_REPLAY_DETECTED', 'Duplicate GitHub delivery rejected');

  return jsonResponse({ ok: true, eventType, deliveryId, acknowledged: true }, 200);
}
