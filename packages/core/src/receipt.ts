/**
 * Signed Notary Receipts, Local Zero-Code Session Digests, and Offline Verification.
 *
 * SECURITY INVARIANTS:
 * 1. Runs `assertZeroCustomerPayload` BEFORE signing any SessionDigest or NotaryReceipt.
 * 2. Binds `chainHash = sha256(prevChainHash + "\n" + leafDigestSha256)` over RFC-8785 canonical JSON.
 * 3. Verifies Ed25519 signature, envelope consistency, RFC-8785 digest, AND optional RFC-3161 TSA token.
 */

import {
  AUDIT_GENESIS_HASH,
  canonicalJson,
  computeTransparencyChainHash,
  constantTimeEqual,
  sha256Hex,
  signCanonicalPayload,
  verifyCanonicalPayload,
  verifyRfc3161ResponseAgainstDigest,
} from './crypto.ts';
import { assertZeroCustomerPayload } from './payload-firewall.ts';
import { SCHEMA_VERSIONS } from './types.ts';
import type {
  AgentSessionDigest,
  AgentSessionDigestPayload,
  NotaryReceipt,
  NotaryReceiptPayload,
  PullRequestEvaluation,
} from './types.ts';

export interface CreateSessionDigestInput {
  readonly digestId: string;
  readonly repository?: string;
  readonly operatorId: string;
  readonly agentTool: AgentSessionDigestPayload['agentTool'];
  readonly model: string;
  readonly promptSha256: string;
  readonly diffSha256: string;
  readonly commitSha?: string;
  readonly createdAt?: string;
  readonly privateKeyJwk: JsonWebKey;
  readonly publicKeyJwk?: JsonWebKey;
  readonly keyId: string;
}

export async function createSignedSessionDigest(
  input: CreateSessionDigestInput,
): Promise<AgentSessionDigest> {
  if (!/^[0-9a-f]{64}$/i.test(input.promptSha256) || !/^[0-9a-f]{64}$/i.test(input.diffSha256)) {
    throw new TypeError('promptSha256 and diffSha256 must be 64-character SHA-256 hex digests');
  }
  const payload: AgentSessionDigestPayload = {
    schemaVersion: SCHEMA_VERSIONS.sessionDigest,
    digestId: input.digestId,
    ...(input.repository ? { repository: input.repository } : {}),
    operatorId: input.operatorId,
    agentTool: input.agentTool,
    model: input.model,
    promptSha256: input.promptSha256.toLowerCase(),
    diffSha256: input.diffSha256.toLowerCase(),
    ...(input.commitSha ? { commitSha: input.commitSha.toLowerCase() } : {}),
    createdAt: input.createdAt ?? new Date().toISOString(),
    keyId: input.keyId,
  };

  assertZeroCustomerPayload(payload, 'createSignedSessionDigest');
  const signed = await signCanonicalPayload(payload, input.privateKeyJwk, input.keyId);

  const pubJwk = input.publicKeyJwk
    ? { kty: 'OKP', crv: 'Ed25519', x: input.publicKeyJwk.x }
    : typeof input.privateKeyJwk.x === 'string'
      ? { kty: 'OKP', crv: 'Ed25519', x: input.privateKeyJwk.x }
      : undefined;

  return {
    ...payload,
    digestSha256: signed.digestSha256,
    signatureB64Url: signed.signatureB64Url,
    ...(pubJwk ? { publicKeyJwk: pubJwk } : {}),
  };
}

export interface SignNotaryReceiptInput {
  readonly receiptId: string;
  readonly orgId: string;
  readonly evaluation: PullRequestEvaluation;
  readonly logIndex: number;
  readonly prevChainHash?: string;
  readonly issuedAt?: string;
  readonly privateKeyJwk: JsonWebKey;
  readonly keyId: string;
  readonly tsaUrl?: string;
  readonly rfc3161TokenBase64?: string;
}

export async function signNotaryReceipt(input: SignNotaryReceiptInput): Promise<NotaryReceipt> {
  const prevChainHash = input.prevChainHash ?? AUDIT_GENESIS_HASH;
  const issuedAt = input.issuedAt ?? new Date().toISOString();

  const payload: NotaryReceiptPayload = {
    schemaVersion: SCHEMA_VERSIONS.notaryReceipt,
    receiptId: input.receiptId,
    orgId: input.orgId,
    repository: input.evaluation.repository,
    prNumber: input.evaluation.prNumber,
    headSha: input.evaluation.headSha,
    logIndex: input.logIndex,
    prevChainHash,
    issuedAt,
    keyId: input.keyId,
    evaluation: input.evaluation,
    zeroCodeInvariant: {
      sourceCodeStored: false,
      rawDiffsStored: false,
      rawPromptsStored: false,
      canonicalization: 'RFC-8785-JCS',
      signatureAlgorithm: 'Ed25519',
    },
  };

  assertZeroCustomerPayload(payload, 'signNotaryReceipt');
  const signed = await signCanonicalPayload(payload, input.privateKeyJwk, input.keyId);
  const chainHash = computeTransparencyChainHash(prevChainHash, signed.digestSha256);

  const rfc3161TokenBase64 =
    input.rfc3161TokenBase64 && input.rfc3161TokenBase64.trim().length > 0
      ? input.rfc3161TokenBase64.trim()
      : undefined;
  const rfc3161Timestamped = Boolean(input.tsaUrl && rfc3161TokenBase64);

  return {
    schemaVersion: SCHEMA_VERSIONS.notaryReceipt,
    receiptId: input.receiptId,
    orgId: input.orgId,
    repository: input.evaluation.repository,
    prNumber: input.evaluation.prNumber,
    headSha: input.evaluation.headSha,
    logIndex: input.logIndex,
    prevChainHash,
    chainHash,
    leafDigestSha256: signed.digestSha256,
    signatureB64Url: signed.signatureB64Url,
    keyId: input.keyId,
    issuedAt,
    ...(input.tsaUrl ? { tsaUrl: input.tsaUrl } : {}),
    ...(rfc3161TokenBase64 ? { rfc3161TokenBase64 } : {}),
    rfc3161Timestamped,
    payload,
  };
}

export interface ReceiptVerificationResult {
  readonly valid: boolean;
  readonly reason?: string;
  readonly signatureValid: boolean;
  readonly chainHashValid: boolean;
  readonly rfc3161Checked: boolean;
  readonly rfc3161Valid: boolean | null;
  readonly rfc3161GenTime?: string;
}

export async function verifyNotaryReceipt(
  receipt: NotaryReceipt,
  publicKeyJwk: JsonWebKey,
): Promise<ReceiptVerificationResult> {
  try {
    if (!receipt || typeof receipt !== 'object' || !receipt.payload || typeof receipt.payload !== 'object') {
      return {
        valid: false,
        reason: 'Invalid receipt structure',
        signatureValid: false,
        chainHashValid: false,
        rfc3161Checked: false,
        rfc3161Valid: null,
      };
    }

    const p = receipt.payload;
    if (p.schemaVersion !== SCHEMA_VERSIONS.notaryReceipt || receipt.schemaVersion !== SCHEMA_VERSIONS.notaryReceipt) {
      return {
        valid: false,
        reason: 'Invalid receipt schemaVersion',
        signatureValid: false,
        chainHashValid: false,
        rfc3161Checked: false,
        rfc3161Valid: null,
      };
    }

    if (
      receipt.receiptId !== p.receiptId ||
      receipt.orgId !== p.orgId ||
      receipt.repository !== p.repository ||
      receipt.prNumber !== p.prNumber ||
      receipt.headSha !== p.headSha ||
      receipt.logIndex !== p.logIndex ||
      receipt.prevChainHash !== p.prevChainHash ||
      receipt.keyId !== p.keyId ||
      receipt.issuedAt !== p.issuedAt
    ) {
      return {
        valid: false,
        reason: 'Receipt envelope metadata mismatch against signed payload',
        signatureValid: false,
        chainHashValid: false,
        rfc3161Checked: false,
        rfc3161Valid: null,
      };
    }

    const recomputedLeaf = sha256Hex(canonicalJson(p));
    if (!constantTimeEqual(recomputedLeaf, receipt.leafDigestSha256)) {
      return {
        valid: false,
        reason: 'Leaf SHA-256 digest mismatch (payload modified)',
        signatureValid: false,
        chainHashValid: false,
        rfc3161Checked: false,
        rfc3161Valid: null,
      };
    }

    const recomputedChain = computeTransparencyChainHash(receipt.prevChainHash, recomputedLeaf);
    const chainHashValid = constantTimeEqual(recomputedChain, receipt.chainHash);
    if (!chainHashValid) {
      return {
        valid: false,
        reason: 'Transparency log chainHash mismatch',
        signatureValid: false,
        chainHashValid: false,
        rfc3161Checked: false,
        rfc3161Valid: null,
      };
    }

    if (publicKeyJwk.kid && publicKeyJwk.kid !== receipt.keyId) {
      return {
        valid: false,
        reason: `JWKS keyId "${publicKeyJwk.kid}" does not match receipt keyId "${receipt.keyId}"`,
        signatureValid: false,
        chainHashValid: true,
        rfc3161Checked: false,
        rfc3161Valid: null,
      };
    }

    const signatureValid = await verifyCanonicalPayload(p, receipt.signatureB64Url, publicKeyJwk);
    if (!signatureValid) {
      return {
        valid: false,
        reason: 'Ed25519 signature verification failed',
        signatureValid: false,
        chainHashValid: true,
        rfc3161Checked: false,
        rfc3161Valid: null,
      };
    }

    let rfc3161Checked = false;
    let rfc3161Valid: boolean | null = null;
    let rfc3161GenTime: string | undefined;

    if (receipt.rfc3161Timestamped && !receipt.rfc3161TokenBase64) {
      return {
        valid: false,
        reason: 'Receipt claims rfc3161Timestamped=true but omits rfc3161TokenBase64',
        signatureValid: true,
        chainHashValid: true,
        rfc3161Checked: true,
        rfc3161Valid: false,
      };
    }

    if (receipt.rfc3161TokenBase64) {
      rfc3161Checked = true;
      const tsaCheck = verifyRfc3161ResponseAgainstDigest(receipt.rfc3161TokenBase64, receipt.chainHash);
      rfc3161Valid = tsaCheck.valid;
      rfc3161GenTime = tsaCheck.parsed.genTime;
      if (!tsaCheck.valid) {
        return {
          valid: false,
          reason: tsaCheck.reason ?? 'RFC-3161 timestamp verification failed',
          signatureValid: true,
          chainHashValid: true,
          rfc3161Checked: true,
          rfc3161Valid: false,
        };
      }
    }

    return {
      valid: true,
      signatureValid: true,
      chainHashValid: true,
      rfc3161Checked,
      rfc3161Valid,
      ...(rfc3161GenTime ? { rfc3161GenTime } : {}),
    };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : 'Verification error',
      signatureValid: false,
      chainHashValid: false,
      rfc3161Checked: false,
      rfc3161Valid: null,
    };
  }
}

export function selectKeyFromJwks(jwks: unknown, keyId: string): JsonWebKey | null {
  if (!jwks || typeof jwks !== 'object' || !Array.isArray((jwks as { keys?: unknown[] }).keys)) {
    return null;
  }
  const keys = (jwks as { keys: JsonWebKey[] }).keys;
  if (keyId && keyId.trim().length > 0) {
    const exact = keys.find((k) => k && k.kid === keyId && k.kty === 'OKP' && k.crv === 'Ed25519');
    return exact ?? null;
  }
  const fallback = keys.find((k) => k && k.kty === 'OKP' && k.crv === 'Ed25519');
  return fallback ?? null;
}
