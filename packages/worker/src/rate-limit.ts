/**
 * D1-Backed Atomic Fixed-Window Rate Limiter using salted SHA-256 IP hashes.
 */

import { sha256HexAsync } from '../../core/src/index.ts';
import { resolveFingerprintSalt } from './storage.ts';
import type { D1LikeDatabase, WorkerEnv } from './types.ts';

export interface RateLimitResult {
  readonly allowed: boolean;
  readonly limit: number;
  readonly remaining: number;
  readonly count: number;
  readonly resetAt: number;
  readonly retryAfterSeconds: number;
}

export function resolveRouteRateLimit(env: Pick<WorkerEnv, 'RATE_LIMIT_MAX_PER_MIN'>, routeDefault: number): number {
  const base = Number.parseInt(env.RATE_LIMIT_MAX_PER_MIN ?? '60', 10);
  if (!Number.isFinite(base) || base < 1 || base === 60) return routeDefault;
  if (base <= 5) return Math.min(base, routeDefault);
  return Math.max(1, Math.min(10_000, Math.round((routeDefault * base) / 60)));
}

export async function buildClientRateLimitKey(
  request: Request,
  env: WorkerEnv,
  scope: string,
): Promise<string> {
  const ip = request.headers.get('cf-connecting-ip')?.trim().toLowerCase() || 'unknown';
  const salt = resolveFingerprintSalt(env);
  const digest = await sha256HexAsync(`${salt}|${ip}`);
  return `${scope}:${digest.slice(0, 32)}`;
}

export async function checkRateLimit(
  db: D1LikeDatabase,
  bucketKey: string,
  options: { readonly limit?: number; readonly windowSeconds?: number; readonly nowMs?: number } = {},
): Promise<RateLimitResult> {
  const limit = Math.max(1, Math.min(options.limit ?? 60, 10_000));
  const windowSeconds = Math.max(1, options.windowSeconds ?? 60);
  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const windowStart = Math.floor(nowSec / windowSeconds) * windowSeconds;
  const resetAt = windowStart + windowSeconds;
  const retryAfterSeconds = Math.max(1, resetAt - nowSec);

  const row = await db
    .prepare(
      `INSERT INTO rate_limits (bucket_key, window_start, count)
       VALUES (?, ?, 1)
       ON CONFLICT(bucket_key) DO UPDATE SET
         count = CASE
           WHEN rate_limits.window_start = excluded.window_start THEN rate_limits.count + 1
           ELSE 1
         END,
         window_start = MAX(rate_limits.window_start, excluded.window_start)
       RETURNING count`,
    )
    .bind(bucketKey.slice(0, 256), windowStart)
    .first<{ count: number }>();

  const count = Number(row?.count ?? 1);
  return {
    allowed: count <= limit,
    limit,
    remaining: Math.max(0, limit - count),
    count,
    resetAt,
    retryAfterSeconds,
  };
}

export function buildRateLimitHeaders(rl: RateLimitResult): Record<string, string> {
  return {
    'X-RateLimit-Limit': String(rl.limit),
    'X-RateLimit-Remaining': String(rl.remaining),
    'X-RateLimit-Reset': String(rl.resetAt),
    ...(rl.allowed ? {} : { 'Retry-After': String(rl.retryAfterSeconds) }),
  };
}
