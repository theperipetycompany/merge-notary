/**
 * Node 22 Built-in `node:sqlite` D1 Adapter, In-Memory R2 Bucket, and Seeded Local Env.
 * Strictly Node-only (never imported by `packages/worker/src/index.ts`).
 */

import { evaluateRepositoryAudit, generateEd25519KeyPair, randomHex, sha256Hex } from '../../core/src/index.ts';
import { createDemoPullRequests } from '../../cli/src/demo-data.ts';
import { runScheduled } from './cron.ts';
import { appendNotaryReceipt, createOrgApiKey, getOrgById } from './storage.ts';
import type {
  D1LikeDatabase,
  D1PreparedStatementLike,
  D1ResultLike,
  R2LikeBucket,
  R2ListResultLike,
  R2ObjectBodyLike,
  R2PutOptionsLike,
  WorkerEnv,
} from './types.ts';

function normalizeSqlParam(value: unknown): string | number | bigint | Uint8Array | null {
  if (value === undefined || value === null) return null;
  if (typeof value === 'boolean') return value ? 1 : 0;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'bigint' || value instanceof Uint8Array) {
    return value;
  }
  return String(value);
}

interface SqliteStmt {
  get(...p: unknown[]): Record<string, unknown> | undefined;
  all(...p: unknown[]): Array<Record<string, unknown>>;
  run(...p: unknown[]): { changes: number | bigint; lastInsertRowid: number | bigint };
}

interface SqliteDb {
  exec(sql: string): void;
  prepare(sql: string): SqliteStmt;
  close(): void;
}

class NodeSqliteStmt implements D1PreparedStatementLike {
  readonly #db: SqliteDb;
  readonly #query: string;
  readonly #params: Array<string | number | bigint | Uint8Array | null>;

  constructor(db: SqliteDb, query: string, params: Array<string | number | bigint | Uint8Array | null> = []) {
    this.#db = db;
    this.#query = query;
    this.#params = params;
  }

  bind(...values: unknown[]): D1PreparedStatementLike {
    return new NodeSqliteStmt(this.#db, this.#query, values.map(normalizeSqlParam));
  }

  async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
    const row = this.#db.prepare(this.#query).get(...this.#params);
    if (!row) return null;
    if (colName !== undefined) return (row[colName] ?? null) as T | null;
    return { ...row } as T;
  }

  async all<T = Record<string, unknown>>(): Promise<D1ResultLike<T>> {
    const rows = this.#db.prepare(this.#query).all(...this.#params).map((r) => ({ ...r }) as T);
    return { results: rows, success: true };
  }

  runSync<T = Record<string, unknown>>(): D1ResultLike<T> {
    const stmt = this.#db.prepare(this.#query);
    const trimmed = this.#query.trim().toUpperCase();
    if (trimmed.startsWith('SELECT') || trimmed.startsWith('WITH') || /\bRETURNING\b/.test(trimmed)) {
      const rows = stmt.all(...this.#params).map((r) => ({ ...r }) as T);
      return { results: rows, success: true, meta: { changes: rows.length } };
    }
    const info = stmt.run(...this.#params);
    return { results: [], success: true, meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) } };
  }

  async run(): Promise<D1ResultLike<never>> {
    return this.runSync<never>();
  }
}

export class NodeSqliteD1Database implements D1LikeDatabase {
  readonly #db: SqliteDb;

  constructor(db: SqliteDb) {
    this.#db = db;
    this.#db.exec('PRAGMA foreign_keys = ON;');
  }

  static async open(dbPath = ':memory:'): Promise<NodeSqliteD1Database> {
    const mod = (await import('node:sqlite')) as unknown as { DatabaseSync: new (p: string) => SqliteDb };
    return new NodeSqliteD1Database(new mod.DatabaseSync(dbPath));
  }

  prepare(query: string): D1PreparedStatementLike {
    return new NodeSqliteStmt(this.#db, query);
  }

  async batch<T = Record<string, unknown>>(statements: D1PreparedStatementLike[]): Promise<Array<D1ResultLike<T>>> {
    this.#db.exec('BEGIN');
    try {
      const out: Array<D1ResultLike<T>> = [];
      for (const s of statements) {
        out.push(s instanceof NodeSqliteStmt ? s.runSync<T>() : ((await s.run()) as unknown as D1ResultLike<T>));
      }
      this.#db.exec('COMMIT');
      return out;
    } catch (err) {
      try {
        this.#db.exec('ROLLBACK');
      } catch {
        // ignore
      }
      throw err;
    }
  }

  async exec(query: string): Promise<unknown> {
    this.#db.exec(query);
    return { count: 1 };
  }

  close(): void {
    this.#db.close();
  }
}

export class MemoryR2Bucket implements R2LikeBucket {
  readonly #store = new Map<string, { readonly bytes: Uint8Array; readonly etag: string; readonly httpMetadata?: Readonly<Record<string, string>> }>();

  async put(key: string, value: string | ArrayBuffer | Uint8Array, options?: R2PutOptionsLike): Promise<unknown> {
    const bytes =
      typeof value === 'string'
        ? new TextEncoder().encode(value)
        : value instanceof Uint8Array
          ? new Uint8Array(value)
          : new Uint8Array(value);
    const etag = sha256Hex(bytes).slice(0, 32);
    this.#store.set(key, { bytes, etag, httpMetadata: options?.httpMetadata });
    return { key, size: bytes.byteLength, etag };
  }

  async get(key: string): Promise<R2ObjectBodyLike | null> {
    const entry = this.#store.get(key);
    if (!entry) return null;
    return {
      key,
      size: entry.bytes.byteLength,
      etag: entry.etag,
      httpMetadata: entry.httpMetadata,
      async text() {
        return new TextDecoder().decode(entry.bytes);
      },
      async json<T = unknown>() {
        return JSON.parse(new TextDecoder().decode(entry.bytes)) as T;
      },
      async arrayBuffer() {
        const copy = new Uint8Array(new ArrayBuffer(entry.bytes.byteLength));
        copy.set(entry.bytes);
        return copy.buffer;
      },
    };
  }

  async delete(key: string | string[]): Promise<void> {
    for (const k of Array.isArray(key) ? key : [key]) this.#store.delete(k);
  }

  async list(options?: { readonly prefix?: string; readonly limit?: number }): Promise<R2ListResultLike> {
    const prefix = options?.prefix ?? '';
    const limit = options?.limit ?? 1000;
    const objects: Array<{ readonly key: string; readonly size: number }> = [];
    for (const [k, v] of this.#store.entries()) {
      if (prefix && !k.startsWith(prefix)) continue;
      objects.push({ key: k, size: v.bytes.byteLength });
      if (objects.length >= limit) break;
    }
    return { objects, truncated: false };
  }
}

export async function createLocalEnv(options: {
  readonly dbPath?: string;
  readonly seedDemo?: boolean;
  readonly adminToken?: string;
  readonly baseUrl?: string;
  readonly polarWebhookSecret?: string;
  readonly polarCheckoutSecret?: string;
} = {}) {
  const db = await NodeSqliteD1Database.open(options.dbPath ?? ':memory:');
  const fsMod = await import('node:fs/promises');
  const pathMod = await import('node:path');
  const urlMod = await import('node:url');

  const migrationsDir = pathMod.resolve(pathMod.dirname(urlMod.fileURLToPath(import.meta.url)), '../../../migrations');
  const files = (await fsMod.readdir(migrationsDir)).filter((f) => f.endsWith('.sql')).sort();
  for (const f of files) {
    await db.exec(await fsMod.readFile(pathMod.join(migrationsDir, f), 'utf8'));
  }

  const artifacts = new MemoryR2Bucket();
  const keyPair = await generateEd25519KeyPair('mn-local');
  const adminToken = options.adminToken ?? `mn_admin_local_${randomHex(20)}`;
  const env: WorkerEnv = {
    DB: db,
    ARTIFACTS: artifacts,
    APP_BASE_URL: options.baseUrl ?? 'http://127.0.0.1:8789',
    PUBLIC_SHOWCASE_ORG_SLUG: options.seedDemo !== false ? 'acme-ai-eng' : '',
    ED25519_KEY_ID: keyPair.keyId,
    ED25519_PRIVATE_KEY_JWK: JSON.stringify(keyPair.privateKeyJwk),
    ED25519_PUBLIC_KEY_JWK: JSON.stringify(keyPair.publicKeyJwk),
    FINGERPRINT_HMAC_SALT: `local_salt_${randomHex(16)}`,
    API_KEY_PEPPER: `local_pepper_${randomHex(16)}`,
    ADMIN_DASHBOARD_TOKEN: adminToken,
    GITHUB_WEBHOOK_SECRET: `gh_whsec_${randomHex(16)}`,
    POLAR_WEBHOOK_SECRET: options.polarWebhookSecret ?? `polar_whsec_${randomHex(16)}`,
    POLAR_CHECKOUT_SIGNING_SECRET: options.polarCheckoutSecret ?? `polar_bind_${randomHex(16)}`,
    POLAR_STARTER_PRODUCT_ID: 'prod_mn_starter_49',
    POLAR_GROWTH_PRODUCT_ID: 'prod_mn_growth_199',
    POLAR_STARTER_CHECKOUT_URL: 'https://buy.polar.sh/placeholder-starter-49',
    POLAR_GROWTH_CHECKOUT_URL: 'https://buy.polar.sh/placeholder-growth-199',
    RATE_LIMIT_MAX_PER_MIN: '120',
  };

  let demoOrgApiKey = '';
  if (options.seedDemo !== false) {
    const nowIso = new Date().toISOString();
    await db
      .prepare(
        `INSERT INTO orgs (id, slug, name, plan_tier, trust_badge_public, active, created_at, updated_at)
         VALUES (?, ?, ?, 'growth', 1, 1, ?, ?)`,
      )
      .bind('org_acme_ai_eng', 'acme-ai-eng', 'Acme AI Engineering', nowIso, nowIso)
      .run();

    const key = await createOrgApiKey(db, {
      orgId: 'org_acme_ai_eng',
      label: 'Demo Production Key',
      createdBy: 'seed',
      pepper: env.API_KEY_PEPPER,
    });
    demoOrgApiKey = key.rawKey;

    const org = (await getOrgById(db, 'org_acme_ai_eng'))!;
    const demoPrs = await createDemoPullRequests('acme-ai-eng/payments-api');
    const report = await evaluateRepositoryAudit('acme-ai-eng/payments-api', demoPrs);
    for (const ev of report.evaluations) {
      await appendNotaryReceipt(env, { org, evaluation: ev, skipTsa: true });
    }
    await runScheduled('0 3 * * *', env);
  }

  return {
    env,
    db,
    keyPair,
    demoOrgApiKey,
    close: () => db.close(),
  };
}
