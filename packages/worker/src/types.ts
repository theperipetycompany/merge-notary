/**
 * @mergenotary/worker — Runtime environment bindings, D1/R2 abstractions, and domain rows.
 */

import type { AttributionConfidence, AttributionTrack, PlanTier } from '../../core/src/types.ts';

export interface D1MetaLike {
  readonly changes?: number;
  readonly last_row_id?: number;
  readonly duration?: number;
}

export interface D1ResultLike<T = Record<string, unknown>> {
  readonly results: T[];
  readonly success: boolean;
  readonly meta?: D1MetaLike;
}

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<D1ResultLike<T>>;
  run(): Promise<D1ResultLike<never>>;
}

export interface D1LikeDatabase {
  prepare(query: string): D1PreparedStatementLike;
  batch<T = Record<string, unknown>>(
    statements: D1PreparedStatementLike[],
  ): Promise<Array<D1ResultLike<T>>>;
  exec(query: string): Promise<unknown>;
}

export interface R2ObjectBodyLike {
  readonly key: string;
  readonly size: number;
  readonly etag: string;
  readonly httpMetadata?: Readonly<Record<string, string>>;
  text(): Promise<string>;
  json<T = unknown>(): Promise<T>;
  arrayBuffer(): Promise<ArrayBuffer>;
}

export interface R2PutOptionsLike {
  readonly httpMetadata?: Readonly<Record<string, string>>;
  readonly customMetadata?: Readonly<Record<string, string>>;
}

export interface R2ListResultLike {
  readonly objects: ReadonlyArray<{ readonly key: string; readonly size: number }>;
  readonly truncated: boolean;
}

export interface R2LikeBucket {
  put(
    key: string,
    value: string | ArrayBuffer | Uint8Array,
    options?: R2PutOptionsLike,
  ): Promise<unknown>;
  get(key: string): Promise<R2ObjectBodyLike | null>;
  delete(key: string | string[]): Promise<void>;
  list?(options?: { readonly prefix?: string; readonly limit?: number }): Promise<R2ListResultLike>;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException?(): void;
}

export interface WorkerEnv {
  readonly DB: D1LikeDatabase;
  readonly ARTIFACTS: R2LikeBucket;
  readonly APP_BASE_URL: string;
  readonly PERSEUS_ADMIN_URL?: string;
  readonly PUBLIC_SHOWCASE_ORG_SLUG?: string;
  readonly GITHUB_APP_INSTALL_URL?: string;
  readonly ED25519_KEY_ID?: string;
  readonly ED25519_PRIVATE_KEY_JWK?: string;
  readonly ED25519_PUBLIC_KEY_JWK?: string;
  readonly SECURITY_TXT_EXPIRES?: string;
  readonly TSA_URL?: string;
  readonly RATE_LIMIT_MAX_PER_MIN?: string;
  readonly MAX_PAYLOAD_BYTES?: string;
  readonly FINGERPRINT_HMAC_SALT?: string;
  readonly API_KEY_PEPPER?: string;
  readonly ADMIN_DASHBOARD_TOKEN?: string;
  readonly GITHUB_APP_ID?: string;
  readonly GITHUB_PRIVATE_KEY_PEM?: string;
  readonly GITHUB_WEBHOOK_SECRET?: string;
  readonly GITHUB_OAUTH_CLIENT_ID?: string;
  readonly GITHUB_OAUTH_CLIENT_SECRET?: string;
  readonly POLAR_WEBHOOK_SECRET?: string;
  readonly POLAR_CHECKOUT_SIGNING_SECRET?: string;
  readonly POLAR_API_TOKEN?: string;
  readonly POLAR_STARTER_PRODUCT_ID?: string;
  readonly POLAR_GROWTH_PRODUCT_ID?: string;
  readonly POLAR_STARTER_CHECKOUT_URL?: string;
  readonly POLAR_GROWTH_CHECKOUT_URL?: string;
  readonly VANTA_WEBHOOK_URL?: string;
  readonly DRATA_WEBHOOK_URL?: string;
  readonly CANARY_WEBHOOK_URL?: string;
  readonly OWNER_ALERT_EMAIL?: string;
}

export interface OrgRow {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly plan_tier: PlanTier;
  readonly policy_json: string;
  readonly trust_badge_public: number;
  readonly security_email: string | null;
  readonly active: number;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface AuthenticatedKeyContext {
  readonly apiKeyId: string;
  readonly orgId: string;
  readonly orgSlug: string;
  readonly orgName: string;
  readonly planTier: PlanTier;
  readonly scopes: readonly string[];
  readonly label: string;
}

export interface TransparencyLogRow {
  readonly seq: number;
  readonly receipt_id: string;
  readonly org_id: string;
  readonly repository: string;
  readonly pr_number: number;
  readonly head_sha: string;
  readonly track: AttributionTrack;
  readonly confidence: AttributionConfidence;
  readonly verdict: 'pass' | 'warning' | 'fail';
  readonly sod_compliant: number;
  readonly trigger_actor: string | null;
  readonly approvers_json: string;
  readonly findings_count: number;
  readonly findings_json: string;
  readonly log_index: number;
  readonly prev_chain_hash: string;
  readonly leaf_digest_sha256: string;
  readonly chain_hash: string;
  readonly ed25519_signature: string;
  readonly key_id: string;
  readonly tsa_url: string | null;
  readonly rfc3161_timestamped: number;
  readonly r2_receipt_key: string;
  readonly issued_at: string;
}

export interface ScheduledStepResult {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
}

export interface ScheduledRunResult {
  readonly cron: string;
  readonly startedAt: string;
  readonly finishedAt: string;
  readonly ok: boolean;
  readonly steps: readonly ScheduledStepResult[];
}
