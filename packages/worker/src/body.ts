/**
 * Bounded Streaming Body Reader & Prototype-Pollution-Safe JSON Parser.
 */

import { assertNoPrototypePollution as coreAssertNoProto } from '../../core/src/index.ts';
import type { WorkerEnv } from './types.ts';

export const BODY_LIMITS = Object.freeze({
  previewBytes: 131_072,
  notarizeBytes: 524_288,
  maxNotarizeBytes: 1_048_576,
  webhookBytes: 262_144,
  adminFormBytes: 65_536,
  apiActionBytes: 131_072,
});

export function resolveNotarizeMaxBytes(env: Pick<WorkerEnv, 'MAX_PAYLOAD_BYTES'>): number {
  if (!env.MAX_PAYLOAD_BYTES) return BODY_LIMITS.notarizeBytes;
  const parsed = Number.parseInt(env.MAX_PAYLOAD_BYTES, 10);
  if (!Number.isFinite(parsed) || parsed < BODY_LIMITS.previewBytes) return BODY_LIMITS.notarizeBytes;
  return Math.min(parsed, BODY_LIMITS.maxNotarizeBytes);
}

export class PayloadTooLargeError extends Error {
  readonly statusCode = 413;
  readonly code = 'PAYLOAD_TOO_LARGE';
  readonly maxBytes: number;

  constructor(maxBytes: number) {
    super(`Request payload exceeds maximum allowed size of ${maxBytes} bytes`);
    this.name = 'PayloadTooLargeError';
    this.maxBytes = maxBytes;
  }
}

export class InvalidBodyError extends Error {
  readonly statusCode = 400;
  readonly code: string;

  constructor(message: string, code = 'INVALID_BODY') {
    super(message);
    this.name = 'InvalidBodyError';
    this.code = code;
  }
}

const FORBIDDEN_PROTO_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

export function assertNoPrototypePollution(value: unknown, maxDepth = 32): void {
  try {
    coreAssertNoProto(value, { maxDepth, maxNodes: 50_000 });
  } catch (err) {
    throw new InvalidBodyError(
      err instanceof Error ? err.message : 'Prototype pollution key rejected',
      'PROTOTYPE_POLLUTION_REJECTED',
    );
  }
}

export async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array> {
  const cl = request.headers.get('content-length');
  if (cl !== null) {
    const declared = Number.parseInt(cl, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await request.body?.cancel().catch(() => undefined);
      throw new PayloadTooLargeError(maxBytes);
    }
  }
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('Payload exceeded byte limit').catch(() => undefined);
        throw new PayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

export async function readBoundedText(request: Request, maxBytes: number): Promise<string> {
  return new TextDecoder('utf-8', { fatal: false }).decode(await readBoundedBytes(request, maxBytes));
}

export async function readBoundedJson<T = unknown>(request: Request, maxBytes: number): Promise<T> {
  const raw = await readBoundedText(request, maxBytes);
  if (raw.trim().length === 0) throw new InvalidBodyError('Request body must not be empty', 'EMPTY_BODY');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw, (key, value) => {
      if (FORBIDDEN_PROTO_KEYS.has(key)) {
        throw new InvalidBodyError(`Forbidden JSON key "${key}" rejected`, 'PROTOTYPE_POLLUTION_REJECTED');
      }
      return value;
    });
  } catch (err) {
    if (err instanceof InvalidBodyError) throw err;
    throw new InvalidBodyError('Malformed JSON payload', 'MALFORMED_JSON');
  }
  assertNoPrototypePollution(parsed);
  return parsed as T;
}

export async function readBoundedJsonObject<T extends object = Record<string, unknown>>(
  request: Request,
  maxBytes: number,
): Promise<T> {
  const parsed = await readBoundedJson<unknown>(request, maxBytes);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new InvalidBodyError('Request body must be a JSON object', 'INVALID_BODY');
  }
  return parsed as T;
}

export async function readBoundedForm(request: Request, maxBytes: number): Promise<URLSearchParams> {
  return new URLSearchParams(await readBoundedText(request, maxBytes));
}
