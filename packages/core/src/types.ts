/**
 * @mergenotary/core — Canonical domain types, plan limits, semantic exit codes, and schemas.
 * Zero external dependencies. Runs identically on Node 22+ and Cloudflare Workers.
 *
 * SECURITY INVARIANT:
 * Every structure in this file is STRICTLY METADATA-ONLY.
 * Source code, raw git diffs, raw prompts, raw PR bodies, and raw credentials are NEVER
 * modeled or persisted in PR evaluations, receipts, session digests, or evidence binders.
 */

export const SCHEMA_VERSIONS = {
  auditReport: 'mergenotary.audit.v1',
  prEvaluation: 'mergenotary.pr-evaluation.v1',
  sessionDigest: 'mergenotary.session-digest.v1',
  notaryReceipt: 'mergenotary.receipt.v1',
  evidenceBinder: 'mergenotary.binder.v1',
  vantaEvidence: 'mergenotary.vanta-evidence.v1',
  drataEvidence: 'mergenotary.drata-evidence.v1',
  trustAttestation: 'mergenotary.trust-attestation.v1',
} as const;

export const EXIT_CODES = Object.freeze({
  CLEAN: 0,
  ERROR: 1,
  USAGE: 2,
  NOT_FOUND: 3,
  AUTH: 4,
  SOD_VIOLATION: 5,
  DRY_RUN: 10,
} as const);

export type ExitCode = (typeof EXIT_CODES)[keyof typeof EXIT_CODES];

export type PlanTier = 'free' | 'starter' | 'growth';

export type ComplianceFrameworkId =
  | 'SOC2_CC8_1'
  | 'ISO27001_A_8_32'
  | 'ISO42001'
  | 'HIPAA'
  | 'DORA';

export interface PlanLimit {
  readonly tier: PlanTier;
  readonly displayName: string;
  readonly priceMonthlyUsd: number;
  /** -1 indicates unlimited repositories */
  readonly maxRepositories: number;
  readonly retentionDays: number;
  readonly soc2Binder: boolean;
  readonly extendedFrameworks: boolean;
  readonly vantaDrataSync: boolean;
  readonly rfc3161Anchor: boolean;
  readonly publicTrustBadge: boolean;
}

export const PLAN_LIMITS: Readonly<Record<PlanTier, PlanLimit>> = {
  free: {
    tier: 'free',
    displayName: 'Free OSS',
    priceMonthlyUsd: 0,
    maxRepositories: 1,
    retentionDays: 30,
    soc2Binder: false,
    extendedFrameworks: false,
    vantaDrataSync: false,
    rfc3161Anchor: true,
    publicTrustBadge: true,
  },
  starter: {
    tier: 'starter',
    displayName: 'Starter',
    priceMonthlyUsd: 49,
    maxRepositories: 10,
    retentionDays: 365,
    soc2Binder: true,
    extendedFrameworks: false,
    vantaDrataSync: false,
    rfc3161Anchor: true,
    publicTrustBadge: true,
  },
  growth: {
    tier: 'growth',
    displayName: 'Growth',
    priceMonthlyUsd: 199,
    maxRepositories: -1,
    retentionDays: 2555,
    soc2Binder: true,
    extendedFrameworks: true,
    vantaDrataSync: true,
    rfc3161Anchor: true,
    publicTrustBadge: true,
  },
} as const;

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type AttributionTrack =
  | 'deterministic_github_bot'
  | 'external_or_local_agent'
  | 'human_governance';

export type AttributionConfidence = 'deterministic' | 'corroborated' | 'self_attested' | 'unresolved';

export type TriggerAttributionSource =
  | 'workflow_run_actor'
  | 'issue_assignment'
  | 'issue_comment_mention'
  | 'pr_timeline_event'
  | 'commit_coauthor'
  | 'session_digest'
  | 'pr_opener'
  | 'unresolved';

export type KnownCodingAgentKind =
  | 'claude_code_action'
  | 'codex_action'
  | 'copilot_agent'
  | 'devin'
  | 'cursor_cloud'
  | 'coderabbit'
  | 'sweep'
  | 'dependabot'
  | 'renovate'
  | 'claude_code_local'
  | 'codex_cli_local'
  | 'cursor_local'
  | 'unknown_bot'
  | 'human';

export type SodRuleId =
  | 'MN-SOD-001'
  | 'MN-SOD-002'
  | 'MN-SOD-003'
  | 'MN-SOD-004'
  | 'MN-SOD-005'
  | 'MN-SOD-006';

export type ActorType = 'User' | 'Bot' | 'Organization' | 'Unknown';

export interface PrReviewRecord {
  readonly id?: string | number;
  readonly reviewer: string;
  readonly reviewerType?: ActorType;
  readonly state: 'APPROVED' | 'CHANGES_REQUESTED' | 'COMMENTED' | 'DISMISSED' | 'PENDING';
  readonly submittedAt: string;
  readonly commitId?: string;
}

export interface PrCommitMetadata {
  readonly sha: string;
  readonly authorLogin?: string;
  readonly committerLogin?: string;
  readonly authoredAt?: string;
  readonly committedAt?: string;
  /** Parsed Co-authored-by logins or agent names (no commit body stored). */
  readonly coAuthors?: readonly string[];
  /** Parsed MergeNotary-* git trailer metadata (hashes & IDs only, never code/prompts). */
  readonly trailers?: Readonly<Record<string, string>>;
}

export interface PrTimelineEventMetadata {
  readonly event:
    | 'assigned'
    | 'head_ref_force_pushed'
    | 'committed'
    | 'reviewed'
    | 'merged'
    | 'labeled'
    | 'mentioned'
    | 'cross-referenced'
    | 'other';
  readonly actor?: string;
  readonly actorType?: ActorType;
  readonly assignee?: string;
  readonly assigneeType?: ActorType;
  readonly createdAt: string;
  readonly commitId?: string;
}

export interface PrTriggerCommentMetadata {
  readonly author: string;
  readonly authorType?: ActorType;
  readonly createdAt: string;
  /** Matched bot mention tokens only (e.g., ["@claude", "@codex"]) — NEVER raw comment text. */
  readonly matchedBotTriggers: readonly string[];
}

export interface WorkflowRunMetadata {
  readonly id: string | number;
  readonly name?: string;
  readonly event?: string;
  readonly triggeringActor?: string;
  readonly actor?: string;
  readonly headSha?: string;
  readonly headBranch?: string;
  readonly createdAt: string;
}

/**
 * Opt-in Zero-Code Agent Session Digest emitted locally by `mergenotary hook record`.
 * Contains ZERO source code, ZERO diffs, and ZERO raw prompts.
 */
export interface AgentSessionDigestPayload {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.sessionDigest;
  readonly digestId: string;
  readonly repository?: string;
  readonly operatorId: string;
  readonly agentTool: 'claude-code' | 'codex' | 'cursor' | 'devin' | 'copilot' | 'other';
  readonly model: string;
  readonly promptSha256: string;
  readonly diffSha256: string;
  readonly commitSha?: string;
  readonly createdAt: string;
  readonly keyId: string;
}

export interface AgentSessionDigest extends AgentSessionDigestPayload {
  readonly digestSha256: string;
  readonly signatureB64Url: string;
  readonly publicKeyJwk?: JsonWebKey;
}

/**
 * Strictly metadata-only PR record consumed by the Dual Attribution Engine.
 */
export interface PullRequestEvidenceInput {
  readonly repository: string; // owner/repo
  readonly prNumber: number;
  readonly titleSummary?: string; // optional sanitized short label (no code/secrets)
  readonly baseBranch: string;
  readonly headBranch: string;
  readonly headSha: string;
  readonly state: 'open' | 'closed' | 'merged';
  readonly prAuthor: string;
  readonly prAuthorType?: ActorType;
  readonly openedAt: string;
  readonly mergedAt?: string | null;
  readonly mergedBy?: string | null;
  readonly mergedByType?: ActorType;
  readonly isAdminBypassSuspected?: boolean;
  readonly reviews: readonly PrReviewRecord[];
  readonly commits: readonly PrCommitMetadata[];
  readonly timelineEvents?: readonly PrTimelineEventMetadata[];
  readonly triggerComments?: readonly PrTriggerCommentMetadata[];
  readonly workflowRuns?: readonly WorkflowRunMetadata[];
  readonly sessionDigests?: readonly AgentSessionDigest[];
}

export interface SodRemediationHint {
  readonly summary: string;
  readonly commands: readonly string[];
  readonly docsUrl: string;
}

export interface SodFinding {
  readonly id: string;
  readonly ruleId: SodRuleId;
  readonly track: AttributionTrack;
  readonly confidence: AttributionConfidence;
  readonly severity: Severity;
  readonly repository: string;
  readonly prNumber: number;
  readonly title: string;
  readonly description: string;
  readonly triggerActor: string | null;
  readonly prAuthor: string;
  readonly approvers: readonly string[];
  readonly mergedBy: string | null;
  readonly complianceControls: readonly string[];
  readonly remediation: SodRemediationHint;
}

export interface PullRequestEvaluation {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.prEvaluation;
  readonly repository: string;
  readonly prNumber: number;
  readonly baseBranch: string;
  readonly headBranch: string;
  readonly headSha: string;
  readonly state: 'open' | 'closed' | 'merged';
  readonly openedAt: string;
  readonly mergedAt: string | null;
  readonly prAuthor: string;
  readonly isBotAuthor: boolean;
  readonly agentKind: KnownCodingAgentKind;
  readonly track: AttributionTrack;
  readonly confidence: AttributionConfidence;
  readonly triggerActor: string | null;
  readonly triggerAttributionSource: TriggerAttributionSource;
  readonly independentApprovers: readonly string[];
  readonly allApprovers: readonly string[];
  readonly mergedBy: string | null;
  readonly postApprovalForcePushDetected: boolean;
  readonly sessionDigestCount: number;
  readonly sessionDigestVerifiedCount: number;
  readonly verdict: 'pass' | 'fail' | 'warning';
  readonly sodCompliant: boolean;
  readonly findings: readonly SodFinding[];
}

export interface RepositoryAuditReport {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.auditReport;
  readonly repository: string;
  readonly generatedAt: string;
  readonly windowDays: number;
  readonly totalPrsScanned: number;
  readonly botPrCount: number;
  readonly externalLocalAgentPrCount: number;
  readonly passedCount: number;
  readonly failedCount: number;
  readonly warningCount: number;
  readonly complianceScore: number;
  readonly grade: 'low' | 'medium' | 'high' | 'critical';
  readonly deterministicBotFindings: readonly SodFinding[];
  readonly externalLocalAgentFindings: readonly SodFinding[];
  readonly humanGovernanceFindings: readonly SodFinding[];
  readonly findings: readonly SodFinding[];
  readonly evaluations: readonly PullRequestEvaluation[];
}

export interface NotaryReceiptPayload {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.notaryReceipt;
  readonly receiptId: string;
  readonly orgId: string;
  readonly repository: string;
  readonly prNumber: number;
  readonly headSha: string;
  readonly logIndex: number;
  readonly prevChainHash: string;
  readonly issuedAt: string;
  readonly keyId: string;
  readonly evaluation: PullRequestEvaluation;
  readonly zeroCodeInvariant: {
    readonly sourceCodeStored: false;
    readonly rawDiffsStored: false;
    readonly rawPromptsStored: false;
    readonly canonicalization: 'RFC-8785-JCS';
    readonly signatureAlgorithm: 'Ed25519';
  };
}

export interface NotaryReceipt {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.notaryReceipt;
  readonly receiptId: string;
  readonly orgId: string;
  readonly repository: string;
  readonly prNumber: number;
  readonly headSha: string;
  readonly logIndex: number;
  readonly prevChainHash: string;
  readonly chainHash: string;
  readonly leafDigestSha256: string;
  readonly signatureB64Url: string;
  readonly keyId: string;
  readonly issuedAt: string;
  readonly tsaUrl?: string;
  readonly rfc3161TokenBase64?: string;
  readonly rfc3161Timestamped: boolean;
  readonly payload: NotaryReceiptPayload;
}

export interface ComplianceControlAssessment {
  readonly framework: ComplianceFrameworkId;
  readonly controlId: string;
  readonly controlName: string;
  readonly status: 'pass' | 'warning' | 'fail';
  readonly summary: string;
  readonly relatedFindingIds: readonly string[];
}

export interface VantaCustomTestPayload {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.vantaEvidence;
  readonly externalId: string;
  readonly resourceName: string;
  readonly frameworkMappings: readonly string[];
  readonly collectedAt: string;
  readonly passing: boolean;
  readonly summary: string;
  readonly cryptographicProof: {
    readonly algorithm: 'Ed25519';
    readonly keyId: string;
    readonly binderChainSha256: string;
    readonly signatureB64Url: string;
    readonly rfc3161Timestamped: boolean;
  };
  readonly metrics: {
    readonly totalPrsEvaluated: number;
    readonly botPrCount: number;
    readonly externalLocalAgentPrCount: number;
    readonly deterministicViolations: number;
    readonly externalAgentViolations: number;
    readonly complianceScore: number;
  };
  readonly controls: readonly ComplianceControlAssessment[];
}

export interface DrataCustomEvidencePayload {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.drataEvidence;
  readonly evidenceId: string;
  readonly tenantOrgId: string;
  readonly controlCodes: readonly string[];
  readonly complianceStatus: 'COMPLIANT' | 'NEEDS_ATTENTION' | 'NON_COMPLIANT';
  readonly timestamp: string;
  readonly attestationDigestSha256: string;
  readonly signatureB64Url: string;
  readonly keyId: string;
  readonly rfc3161Timestamped: boolean;
  readonly summary: {
    readonly totalPrsEvaluated: number;
    readonly deterministicViolations: number;
    readonly externalAgentViolations: number;
    readonly complianceScore: number;
  };
  readonly findings: readonly SodFinding[];
}
