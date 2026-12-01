/**
 * Hardened Dual Attribution Engine & AI-PR Segregation-of-Duties (SoD) Evaluator.
 *
 * ARCHITECTURE INVARIANTS:
 * 1. Strictly separates deterministic GitHub-triggered bot attribution (`deterministic_github_bot`)
 *    from self-reported/hook external-UI & local agent attribution (`external_or_local_agent`).
 * 2. Never relies on unverified PR body prose for trigger attribution — correlates GitHub API
 *    workflow runs, issue/comment triggers, timeline assignments, and commit trailers.
 * 3. Fails closed on:
 *    - `MN-SOD-001`: Bot-proxy self-approval (`trigger_actor == approver_actor`)
 *    - `MN-SOD-002`: Bot self-merge / unapproved bot merge
 *    - `MN-SOD-003`: Admin branch-protection bypass / unreviewed merge
 *    - `MN-SOD-004`: Post-approval force-push or unreviewed commit injection
 *    - `MN-SOD-005`: Unattributed bot PR (missing deterministic trigger trail)
 *    - `MN-SOD-006`: External-UI / local coding agent self-approval or unreviewed merge
 */

import { canonicalJson, constantTimeEqual, sha256Hex, verifyCanonicalPayload } from './crypto.ts';
import { SCHEMA_VERSIONS } from './types.ts';
import type {
  ActorType,
  AgentSessionDigest,
  AttributionConfidence,
  AttributionTrack,
  KnownCodingAgentKind,
  PrCommitMetadata,
  PrReviewRecord,
  PullRequestEvaluation,
  PullRequestEvidenceInput,
  RepositoryAuditReport,
  SodFinding,
  TriggerAttributionSource,
} from './types.ts';

export interface EvaluationOptions {
  /** When true, unattributed bot PRs (`MN-SOD-005`) fail with `high` severity instead of `medium` warning. */
  readonly strictBotAttribution?: boolean;
  /** Optional trusted public key lookup for verifying signed local AgentSessionDigest envelopes. */
  readonly sessionDigestPublicKeys?: ReadonlyMap<string, JsonWebKey>;
}

const KNOWN_BOT_MAP: Readonly<Record<string, KnownCodingAgentKind>> = {
  'claude[bot]': 'claude_code_action',
  'claude-code-action[bot]': 'claude_code_action',
  'anthropic-claude[bot]': 'claude_code_action',
  'claude-code[bot]': 'claude_code_action',
  'codex[bot]': 'codex_action',
  'codex-action[bot]': 'codex_action',
  'openai-codex[bot]': 'codex_action',
  'copilot-swe-agent[bot]': 'copilot_agent',
  'github-copilot[bot]': 'copilot_agent',
  'copilot[bot]': 'copilot_agent',
  'devin-ai-integration[bot]': 'devin',
  'devin[bot]': 'devin',
  'cursor[bot]': 'cursor_cloud',
  'cursor-agent[bot]': 'cursor_cloud',
  'coderabbitai[bot]': 'coderabbit',
  'sweep-ai[bot]': 'sweep',
  'dependabot[bot]': 'dependabot',
  'renovate[bot]': 'renovate',
  'github-actions[bot]': 'unknown_bot',
};

const EXTERNAL_UI_BOT_KINDS = new Set<KnownCodingAgentKind>(['devin', 'cursor_cloud']);

const AI_COAUTHOR_MARKERS: ReadonlyArray<{ readonly pattern: RegExp; readonly kind: KnownCodingAgentKind }> = [
  { pattern: /\bclaude[- ]?code\b|noreply@anthropic\.com|\banthropic\b/i, kind: 'claude_code_local' },
  { pattern: /\bcodex\b|\bopenai\b/i, kind: 'codex_cli_local' },
  { pattern: /\bcursoragent\b|\bcursor[- ]?agent\b|cursor\.sh|cursor\.com/i, kind: 'cursor_local' },
  { pattern: /\bdevin[- ]?ai\b|devin\[bot\]|cognition\.ai/i, kind: 'devin' },
  { pattern: /\bcopilot[- ]?swe[- ]?agent\b|\bcopilot\b.*\[bot\]|github[- ]?copilot/i, kind: 'copilot_agent' },
];

const NON_TRIGGER_WORKFLOW_EVENTS = new Set([
  'pull_request_review',
  'pull_request_review_comment',
  'pull_request_review_thread',
  'status',
  'check_run',
  'check_suite',
  'merge_group',
  'deployment',
  'deployment_status',
]);

const TRIGGER_EVENT_PRIORITY: Readonly<Record<string, number>> = {
  issue_comment: 0,
  issues: 1,
  workflow_dispatch: 2,
  pull_request_target: 3,
  pull_request: 4,
  push: 5,
};

function isMergeNotaryOwnWorkflow(name?: string): boolean {
  const norm = (name ?? '').trim().toLowerCase();
  return norm.includes('mergenotary') || norm.includes('merge-notary') || norm.includes('merge notary');
}

function safeParseTime(iso?: string): number {
  if (!iso) return Number.NaN;
  return Date.parse(iso);
}

export function normalizeLogin(login: string | null | undefined): string {
  return (login ?? '').trim().toLowerCase();
}

export function isBotAccount(login: string | null | undefined, actorType?: ActorType): boolean {
  if (actorType === 'Bot') return true;
  const norm = normalizeLogin(login);
  if (!norm) return false;
  if (norm.endsWith('[bot]') || norm.startsWith('app/')) return true;
  return Object.prototype.hasOwnProperty.call(KNOWN_BOT_MAP, norm);
}

export function classifyBotKind(login: string | null | undefined, actorType?: ActorType): KnownCodingAgentKind {
  const norm = normalizeLogin(login);
  if (Object.prototype.hasOwnProperty.call(KNOWN_BOT_MAP, norm)) {
    return KNOWN_BOT_MAP[norm]!;
  }
  if (isBotAccount(login, actorType)) {
    if (norm.includes('claude')) return 'claude_code_action';
    if (norm.includes('codex')) return 'codex_action';
    if (norm.includes('copilot')) return 'copilot_agent';
    if (norm.includes('devin')) return 'devin';
    if (norm.includes('cursor')) return 'cursor_cloud';
    return 'unknown_bot';
  }
  return 'human';
}

function isAiIdentityString(value: string): boolean {
  const norm = normalizeLogin(value);
  if (isBotAccount(norm)) return true;
  return AI_COAUTHOR_MARKERS.some((m) => m.pattern.test(norm));
}

function detectLocalAgentFromCommits(
  commits: readonly PrCommitMetadata[],
): { readonly detected: boolean; readonly kind: KnownCodingAgentKind; readonly operatorHint: string | null } {
  for (const commit of commits) {
    const trailers = commit.trailers ?? {};
    const agentTrailer = (trailers['mergenotary-agent'] ?? trailers['agent-tool'] ?? '').trim().toLowerCase();
    const operatorTrailer = (trailers['mergenotary-operator'] ?? trailers['triggered-by'] ?? '').trim();
    if (agentTrailer) {
      let kind: KnownCodingAgentKind = 'claude_code_local';
      if (agentTrailer.includes('codex')) kind = 'codex_cli_local';
      else if (agentTrailer.includes('cursor')) kind = 'cursor_local';
      else if (agentTrailer.includes('devin')) kind = 'devin';
      else if (agentTrailer.includes('copilot')) kind = 'copilot_agent';
      return { detected: true, kind, operatorHint: operatorTrailer || commit.authorLogin || null };
    }

    for (const co of commit.coAuthors ?? []) {
      for (const marker of AI_COAUTHOR_MARKERS) {
        if (marker.pattern.test(co)) {
          return { detected: true, kind: marker.kind, operatorHint: commit.authorLogin || null };
        }
      }
    }
  }
  return { detected: false, kind: 'human', operatorHint: null };
}

interface TriggerCorrelationResult {
  readonly triggerActor: string | null;
  readonly source: TriggerAttributionSource;
  readonly confidence: AttributionConfidence;
}

function correlateDeterministicBotTrigger(pr: PullRequestEvidenceInput): TriggerCorrelationResult {
  const openedMs = safeParseTime(pr.openedAt);
  const headSha = pr.headSha.trim().toLowerCase();
  const commitShas = new Set((pr.commits ?? []).map((c) => c.sha.trim().toLowerCase()).filter(Boolean));
  if (headSha) commitShas.add(headSha);

  // 1. Correlate GitHub Actions workflow run triggering_actor / actor.
  //    Exclude non-triggering post-PR review/check events and MergeNotary's own gate runs.
  //    Sort oldest-first (prioritizing explicit trigger events like issue_comment/issues/workflow_dispatch)
  //    so subsequent reviewer actions or workflow re-runs cannot hijack or spoof the original trigger actor.
  const runs = [...(pr.workflowRuns ?? [])]
    .filter((run) => {
      const ev = (run.event ?? '').trim().toLowerCase();
      if (ev && NON_TRIGGER_WORKFLOW_EVENTS.has(ev)) return false;
      if (isMergeNotaryOwnWorkflow(run.name)) return false;
      return true;
    })
    .sort((a, b) => {
      const pa = TRIGGER_EVENT_PRIORITY[(a.event ?? '').trim().toLowerCase()] ?? 10;
      const pb = TRIGGER_EVENT_PRIORITY[(b.event ?? '').trim().toLowerCase()] ?? 10;
      if (pa !== pb) return pa - pb;
      const ta = safeParseTime(a.createdAt);
      const tb = safeParseTime(b.createdAt);
      if (!Number.isFinite(ta) && !Number.isFinite(tb)) return 0;
      if (!Number.isFinite(ta)) return 1;
      if (!Number.isFinite(tb)) return -1;
      return ta - tb;
    });

  for (const run of runs) {
    const runBranchMatch = Boolean(run.headBranch && pr.headBranch && run.headBranch === pr.headBranch);
    const runShaLower = (run.headSha ?? '').trim().toLowerCase();
    const runShaMatch = Boolean(runShaLower && (runShaLower === headSha || commitShas.has(runShaLower)));
    const runTimeMs = safeParseTime(run.createdAt);
    const withinWindow =
      Number.isFinite(openedMs) &&
      Number.isFinite(runTimeMs) &&
      runTimeMs >= openedMs - 24 * 3600_000 &&
      runTimeMs <= openedMs + 300_000;
    const isExplicitTriggerEvent =
      run.event === 'issue_comment' || run.event === 'issues' || run.event === 'workflow_dispatch';
    const candidate = run.triggeringActor || run.actor;

    if (
      candidate &&
      !isBotAccount(candidate) &&
      ((runShaMatch || runBranchMatch) && withinWindow || (isExplicitTriggerEvent && withinWindow && (runShaMatch || runBranchMatch || !run.headBranch)))
    ) {
      return {
        triggerActor: candidate,
        source: 'workflow_run_actor',
        confidence: 'deterministic',
      };
    }
  }

  // 2. Correlate timeline issue/PR assignments & cross-references
  const timeline = [...(pr.timelineEvents ?? [])].sort((a, b) => {
    const ta = safeParseTime(a.createdAt);
    const tb = safeParseTime(b.createdAt);
    if (!Number.isFinite(ta) && !Number.isFinite(tb)) return 0;
    if (!Number.isFinite(ta)) return 1;
    if (!Number.isFinite(tb)) return -1;
    return ta - tb;
  });
  for (const ev of timeline) {
    if (ev.event === 'assigned' && ev.assignee && isBotAccount(ev.assignee, ev.assigneeType)) {
      if (ev.actor && !isBotAccount(ev.actor, ev.actorType)) {
        return {
          triggerActor: ev.actor,
          source: 'issue_assignment',
          confidence: 'deterministic',
        };
      }
    }
  }

  // 3. Correlate issue/PR comments mentioning the bot trigger (@claude, @codex, @copilot, /codex, etc.)
  const comments = [...(pr.triggerComments ?? [])].sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
  for (const comment of comments) {
    if (comment.matchedBotTriggers.length > 0 && comment.author && !isBotAccount(comment.author, comment.authorType)) {
      return {
        triggerActor: comment.author,
        source: 'issue_comment_mention',
        confidence: 'deterministic',
      };
    }
  }

  // 4. Correlate human timeline triggers (`mentioned`, `cross-referenced`, `labeled` before PR open)
  for (const ev of timeline) {
    if (
      (ev.event === 'mentioned' || ev.event === 'cross-referenced') &&
      ev.actor &&
      !isBotAccount(ev.actor, ev.actorType)
    ) {
      return {
        triggerActor: ev.actor,
        source: 'pr_timeline_event',
        confidence: 'corroborated',
      };
    }
  }

  // 5. Fallback: Git commit co-author / MergeNotary trailer pointing to human operator
  for (const commit of pr.commits) {
    const trailerOp = (commit.trailers?.['mergenotary-operator'] ?? commit.trailers?.['triggered-by'] ?? '').trim();
    if (trailerOp && !isBotAccount(trailerOp)) {
      return {
        triggerActor: trailerOp,
        source: 'commit_coauthor',
        confidence: 'corroborated',
      };
    }
    if (commit.authorLogin && !isBotAccount(commit.authorLogin) && !isAiIdentityString(commit.authorLogin)) {
      return {
        triggerActor: commit.authorLogin,
        source: 'commit_coauthor',
        confidence: 'corroborated',
      };
    }
    for (const co of commit.coAuthors ?? []) {
      if (!isAiIdentityString(co) && co.trim().length > 0 && !co.includes(' ')) {
        return {
          triggerActor: co.trim(),
          source: 'commit_coauthor',
          confidence: 'corroborated',
        };
      }
    }
  }

  return {
    triggerActor: null,
    source: 'unresolved',
    confidence: 'unresolved',
  };
}

export async function verifySingleSessionDigest(
  d: AgentSessionDigest,
  keyMap?: ReadonlyMap<string, JsonWebKey>,
): Promise<{ readonly valid: boolean; readonly trustedKey: boolean }> {
  const payload = {
    schemaVersion: d.schemaVersion,
    digestId: d.digestId,
    ...(d.repository !== undefined ? { repository: d.repository } : {}),
    operatorId: d.operatorId,
    agentTool: d.agentTool,
    model: d.model,
    promptSha256: d.promptSha256,
    diffSha256: d.diffSha256,
    ...(d.commitSha !== undefined ? { commitSha: d.commitSha } : {}),
    createdAt: d.createdAt,
    keyId: d.keyId,
  };
  const expectedDigest = sha256Hex(canonicalJson(payload));
  if (!d.digestSha256 || !constantTimeEqual(expectedDigest, d.digestSha256.toLowerCase())) {
    return { valid: false, trustedKey: false };
  }
  const trustedJwk = keyMap?.get(d.keyId);
  if (trustedJwk) {
    const ok = await verifyCanonicalPayload(payload, d.signatureB64Url, trustedJwk);
    return { valid: ok, trustedKey: ok };
  }
  if (d.publicKeyJwk) {
    const ok = await verifyCanonicalPayload(payload, d.signatureB64Url, d.publicKeyJwk);
    return { valid: ok, trustedKey: false };
  }
  return { valid: false, trustedKey: false };
}

async function countVerifiedSessionDigests(
  digests: readonly AgentSessionDigest[],
  keyMap?: ReadonlyMap<string, JsonWebKey>,
): Promise<{ readonly totalVerified: number; readonly trustedVerified: number }> {
  let totalVerified = 0;
  let trustedVerified = 0;
  for (const d of digests) {
    const res = await verifySingleSessionDigest(d, keyMap);
    if (res.valid) {
      totalVerified += 1;
      if (res.trustedKey) trustedVerified += 1;
    }
  }
  return { totalVerified, trustedVerified };
}

function getLatestCommitTimeMs(commits: readonly PrCommitMetadata[]): number {
  let maxMs = -Infinity;
  for (const c of commits) {
    const t = Date.parse(c.committedAt ?? c.authoredAt ?? '');
    if (Number.isFinite(t) && t > maxMs) maxMs = t;
  }
  return maxMs;
}

function getEffectiveReviewerStates(reviews: readonly PrReviewRecord[]): PrReviewRecord[] {
  const sorted = [...reviews].sort((a, b) => {
    const ta = safeParseTime(a.submittedAt);
    const tb = safeParseTime(b.submittedAt);
    if (!Number.isFinite(ta) && !Number.isFinite(tb)) return 0;
    if (!Number.isFinite(ta)) return 1;
    if (!Number.isFinite(tb)) return -1;
    return ta - tb;
  });
  const byReviewer = new Map<string, PrReviewRecord>();
  for (const rev of sorted) {
    if (rev.state === 'PENDING') continue;
    const key = normalizeLogin(rev.reviewer);
    if (!key) continue;
    // COMMENTED reviews do not clear an earlier APPROVED or CHANGES_REQUESTED unless they are formal states
    if (rev.state === 'COMMENTED' && byReviewer.has(key)) {
      continue;
    }
    byReviewer.set(key, rev);
  }
  return [...byReviewer.values()];
}

function makeRemediationHint(ruleId: SodFinding['ruleId'], repository: string, prNumber: number): SodFinding['remediation'] {
  switch (ruleId) {
    case 'MN-SOD-001':
      return {
        summary: 'Require an independent human reviewer (distinct from the prompt/workflow trigger actor) to approve the final PR commit.',
        commands: [
          `gh pr review ${prNumber} --repo ${repository} --request-changes -b "SoD policy: trigger actor cannot self-approve AI PR"`,
          'npx @mergenotary/cli audit . --json',
        ],
        docsUrl: 'https://mergenotary.dev/docs#sod-rules',
      };
    case 'MN-SOD-002':
      return {
        summary: 'Disable bot auto-merge without prior independent human review and enforce required approving reviews in GitHub Rulesets.',
        commands: [
          'npx @mergenotary/cli init-hooks',
          'gh api repos/{owner}/{repo}/branches/main/protection',
        ],
        docsUrl: 'https://mergenotary.dev/docs#sod-rules',
      };
    case 'MN-SOD-003':
      return {
        summary: 'Enable "Do not allow bypassing the above settings" (enforce_admins) on protected branches and prohibit unreviewed merges.',
        commands: ['npx @mergenotary/cli audit . --json'],
        docsUrl: 'https://mergenotary.dev/docs#branch-protection',
      };
    case 'MN-SOD-004':
      return {
        summary: 'Enable "Dismiss stale pull request approvals when new commits are pushed" so post-approval force-pushes invalidate old approvals.',
        commands: [`gh pr checks ${prNumber} --repo ${repository}`],
        docsUrl: 'https://mergenotary.dev/docs#post-approval-tampering',
      };
    case 'MN-SOD-005':
      return {
        summary: 'Include explicit MergeNotary-Operator trailers or workflow triggering_actor correlation so bot PR provenance is auditable.',
        commands: ['npx @mergenotary/cli init-hooks --yes'],
        docsUrl: 'https://mergenotary.dev/docs#attribution',
      };
    case 'MN-SOD-006':
      return {
        summary: 'Ensure local or external-UI coding agent PRs receive at least one independent human approval distinct from the session operator.',
        commands: ['npx @mergenotary/cli init-hooks --yes', 'npx @mergenotary/cli audit . --json'],
        docsUrl: 'https://mergenotary.dev/docs#session-digests',
      };
  }
}

/**
 * Evaluates a single Pull Request for AI-PR Segregation-of-Duties (SoD) compliance.
 */
export async function evaluatePullRequestSod(
  pr: PullRequestEvidenceInput,
  options?: EvaluationOptions,
): Promise<PullRequestEvaluation> {
  const isBotAuthor = isBotAccount(pr.prAuthor, pr.prAuthorType);
  const botKind = classifyBotKind(pr.prAuthor, pr.prAuthorType);
  const sessionDigests = pr.sessionDigests ?? [];
  const digestCounts = await countVerifiedSessionDigests(
    sessionDigests,
    options?.sessionDigestPublicKeys,
  );
  const sessionDigestVerifiedCount = digestCounts.totalVerified;
  const localCommitSignal = detectLocalAgentFromCommits(pr.commits ?? []);

  const hasExternalOrLocalSignal =
    sessionDigests.length > 0 ||
    localCommitSignal.detected ||
    EXTERNAL_UI_BOT_KINDS.has(botKind);

  // Determine track + trigger actor
  let track: AttributionTrack = 'human_governance';
  let triggerActor: string | null = null;
  let triggerAttributionSource: TriggerAttributionSource = 'pr_opener';
  let confidence: AttributionConfidence = 'deterministic';

  if (isBotAuthor) {
    const corr = correlateDeterministicBotTrigger(pr);
    triggerActor = corr.triggerActor;
    triggerAttributionSource = corr.source;
    confidence = corr.confidence;

    if (EXTERNAL_UI_BOT_KINDS.has(botKind) && corr.triggerActor === null) {
      track = 'external_or_local_agent';
      if (sessionDigests.length > 0) {
        triggerActor = sessionDigests[0]!.operatorId;
        triggerAttributionSource = 'session_digest';
        // Only digests signed by a caller-trusted key promote confidence to 'corroborated';
        // self-signed embedded publicKeyJwk digests remain explicitly 'self_attested'.
        confidence = digestCounts.trustedVerified > 0 ? 'corroborated' : 'self_attested';
      }
    } else {
      track = 'deterministic_github_bot';
    }
  } else if (hasExternalOrLocalSignal) {
    track = 'external_or_local_agent';
    if (sessionDigests.length > 0) {
      triggerActor = sessionDigests[0]!.operatorId;
      triggerAttributionSource = 'session_digest';
      confidence = digestCounts.trustedVerified > 0 ? 'corroborated' : 'self_attested';
    } else {
      triggerActor = localCommitSignal.operatorHint ?? pr.prAuthor;
      triggerAttributionSource = 'commit_coauthor';
      confidence = 'self_attested';
    }
  } else {
    track = 'human_governance';
    triggerActor = pr.prAuthor;
    triggerAttributionSource = 'pr_opener';
    confidence = 'deterministic';
  }

  const effectiveReviews = getEffectiveReviewerStates(pr.reviews ?? []);
  const approvedReviews = effectiveReviews.filter((r) => r.state === 'APPROVED');
  const allApprovers = approvedReviews.map((r) => r.reviewer);

  // Detect post-approval force-push or unreviewed commits pushed after approval
  const headShaLower = pr.headSha.trim().toLowerCase();
  const forcePushEvents = (pr.timelineEvents ?? []).filter((e) => e.event === 'head_ref_force_pushed');
  const latestCommitMs = getLatestCommitTimeMs(pr.commits ?? []);

  const validAtHeadApprovals: PrReviewRecord[] = [];
  const staleApprovals: PrReviewRecord[] = [];

  for (const rev of approvedReviews) {
    const revTimeMs = safeParseTime(rev.submittedAt);
    const forcePushedAfter = forcePushEvents.some((fp) => {
      const fpMs = safeParseTime(fp.createdAt);
      return Number.isFinite(fpMs) && Number.isFinite(revTimeMs) && fpMs > revTimeMs;
    });
    const commitMismatch = Boolean(rev.commitId && rev.commitId.trim().toLowerCase() !== headShaLower);
    const commitsAfterApproval =
      !rev.commitId && Number.isFinite(latestCommitMs) && Number.isFinite(revTimeMs) && latestCommitMs > revTimeMs + 1000;

    if (forcePushedAfter || commitMismatch || commitsAfterApproval) {
      staleApprovals.push(rev);
    } else {
      validAtHeadApprovals.push(rev);
    }
  }

  const normTrigger = normalizeLogin(triggerActor);
  const normAuthor = normalizeLogin(pr.prAuthor);
  const normSessionOperators = new Set(sessionDigests.map((d) => normalizeLogin(d.operatorId)).filter(Boolean));
  const normMergedBy = normalizeLogin(pr.mergedBy);

  const independentApprovers = validAtHeadApprovals
    .filter((r) => {
      const normRev = normalizeLogin(r.reviewer);
      if (!normRev || isBotAccount(r.reviewer, r.reviewerType)) return false;
      if (normTrigger && normRev === normTrigger) return false;
      if (!isBotAuthor && normRev === normAuthor) return false;
      if (normSessionOperators.has(normRev)) return false;
      return true;
    })
    .map((r) => r.reviewer);

  // Post-approval tampering fires only when NO independent human has approved the current head SHA
  // after the force-push or new commit injection (prevents permanent false positives after re-review
  // and prevents bot/self-approvals at head SHA from masking unreviewed post-approval changes).
  const hadForcePushAfterAnyApproval = forcePushEvents.some((fp) => {
    const fpMs = safeParseTime(fp.createdAt);
    return approvedReviews.some((r) => {
      const rMs = safeParseTime(r.submittedAt);
      return Number.isFinite(fpMs) && Number.isFinite(rMs) && fpMs > rMs;
    });
  });
  const postApprovalForcePushDetected =
    independentApprovers.length === 0 && (hadForcePushAfterAnyApproval || staleApprovals.length > 0);

  const triggerSelfApprovals = validAtHeadApprovals.filter((r) => {
    const normRev = normalizeLogin(r.reviewer);
    return Boolean(normRev && ((normTrigger && normRev === normTrigger) || normSessionOperators.has(normRev)));
  });

  const findings: SodFinding[] = [];
  const baseComplianceTags = ['SOC2:CC8.1', 'ISO27001:A.8.32', 'ISO42001:A.9.3', 'DORA:Art.9.4'];

  const addFinding = (
    ruleId: SodFinding['ruleId'],
    findingTrack: AttributionTrack,
    severity: SodFinding['severity'],
    title: string,
    description: string,
  ): void => {
    findings.push({
      id: `${pr.repository}#${pr.prNumber}:${ruleId}`,
      ruleId,
      track: findingTrack,
      confidence,
      severity,
      repository: pr.repository,
      prNumber: pr.prNumber,
      title,
      description,
      triggerActor,
      prAuthor: pr.prAuthor,
      approvers: allApprovers,
      mergedBy: pr.mergedBy ?? null,
      complianceControls: baseComplianceTags,
      remediation: makeRemediationHint(ruleId, pr.repository, pr.prNumber),
    });
  };

  // Rule evaluation
  if (track === 'deterministic_github_bot') {
    // MN-SOD-001: Bot-proxy self-approval (`trigger_actor == approver_actor`)
    if (
      triggerActor &&
      (triggerSelfApprovals.length > 0 || (pr.state === 'merged' && normMergedBy === normTrigger && independentApprovers.length === 0))
    ) {
      const hasIndependent = independentApprovers.length > 0;
      const severity = hasIndependent ? 'medium' : 'critical';
      addFinding(
        'MN-SOD-001',
        'deterministic_github_bot',
        severity,
        hasIndependent
          ? `Trigger actor self-approval recorded on PR #${pr.prNumber} (mitigated by independent reviewer)`
          : `Bot-proxy self-approval on PR #${pr.prNumber} (${triggerActor} triggered & approved ${pr.prAuthor})`,
        hasIndependent
          ? `Human actor "${triggerActor}" initiated "${pr.prAuthor}" via ${triggerAttributionSource} and also submitted an approval; independent human reviewer(s) (${independentApprovers.join(', ')}) approved at head SHA.`
          : `Human actor "${triggerActor}" initiated "${pr.prAuthor}" via ${triggerAttributionSource}, then ${triggerSelfApprovals.length > 0 ? 'approved' : 'merged'} the bot PR without an independent human reviewer at head SHA.`,
      );
    }

    // MN-SOD-002: Bot self-merge / unapproved bot merge
    if (pr.state === 'merged' && pr.mergedBy && isBotAccount(pr.mergedBy, pr.mergedByType) && independentApprovers.length === 0) {
      addFinding(
        'MN-SOD-002',
        'deterministic_github_bot',
        'critical',
        `Bot self-merge on PR #${pr.prNumber} (merged by ${pr.mergedBy} with zero independent human approvals)`,
        `Bot-authored PR #${pr.prNumber} (${pr.prAuthor}) was merged by bot account "${pr.mergedBy}" without any valid independent human approval.`,
      );
    }

    // MN-SOD-005: Unattributed bot PR
    if (!triggerActor && triggerAttributionSource === 'unresolved') {
      addFinding(
        'MN-SOD-005',
        'deterministic_github_bot',
        options?.strictBotAttribution ? 'high' : 'medium',
        `Unattributed bot PR #${pr.prNumber} (${pr.prAuthor})`,
        `Bot account "${pr.prAuthor}" opened PR #${pr.prNumber}, but no deterministic human trigger actor could be resolved from workflow runs, issue assignments, or comment triggers.`,
      );
    }
  } else if (track === 'external_or_local_agent') {
    const operatorLabel = triggerActor ?? pr.prAuthor;
    const selfApprovedOrUnreviewed =
      triggerSelfApprovals.length > 0 ||
      (pr.state === 'merged' && independentApprovers.length === 0);

    if (selfApprovedOrUnreviewed) {
      addFinding(
        'MN-SOD-006',
        'external_or_local_agent',
        'high',
        `External/local AI agent PR #${pr.prNumber} lacked independent human approval (operator: ${operatorLabel})`,
        `External-UI or local coding agent (${botKind !== 'human' ? botKind : localCommitSignal.kind}) session attributed to "${operatorLabel}" via ${triggerAttributionSource} was ${triggerSelfApprovals.length > 0 ? 'self-approved by the operator' : 'merged without an independent reviewer'}.`,
      );
    }
  }

  // MN-SOD-004: Post-approval force-push / unreviewed commit injection (applies across all tracks)
  if (postApprovalForcePushDetected) {
    addFinding(
      'MN-SOD-004',
      track,
      'critical',
      `Post-approval commit / force-push invalidated approval on PR #${pr.prNumber}`,
      `An approval on PR #${pr.prNumber} was followed by a force-push or unreviewed commit leaving head SHA ${pr.headSha.slice(0, 10)} without fresh independent approval.`,
    );
  }

  // MN-SOD-003: Admin branch-protection bypass / unreviewed merge
  const alreadyCoveredUnreviewed = findings.some(
    (f) =>
      f.ruleId === 'MN-SOD-001' ||
      f.ruleId === 'MN-SOD-002' ||
      f.ruleId === 'MN-SOD-004' ||
      f.ruleId === 'MN-SOD-006',
  );
  if (
    pr.state === 'merged' &&
    independentApprovers.length === 0 &&
    (pr.isAdminBypassSuspected || !alreadyCoveredUnreviewed)
  ) {
    addFinding(
      'MN-SOD-003',
      track,
      'critical',
      `Admin bypass / unreviewed merge on PR #${pr.prNumber} (merged by ${pr.mergedBy ?? 'unknown'})`,
      `PR #${pr.prNumber} merged to "${pr.baseBranch}" with zero valid independent human approvals at head SHA ${pr.headSha.slice(0, 10)}.`,
    );
  }

  const hasCriticalOrHigh = findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  const hasAnyFinding = findings.length > 0;
  const verdict: PullRequestEvaluation['verdict'] = hasCriticalOrHigh
    ? 'fail'
    : hasAnyFinding
      ? 'warning'
      : 'pass';

  return {
    schemaVersion: SCHEMA_VERSIONS.prEvaluation,
    repository: pr.repository,
    prNumber: pr.prNumber,
    baseBranch: pr.baseBranch,
    headBranch: pr.headBranch,
    headSha: pr.headSha,
    state: pr.state,
    openedAt: pr.openedAt,
    mergedAt: pr.mergedAt ?? null,
    prAuthor: pr.prAuthor,
    isBotAuthor,
    agentKind: botKind !== 'human' ? botKind : localCommitSignal.kind,
    track,
    confidence,
    triggerActor,
    triggerAttributionSource,
    independentApprovers,
    allApprovers,
    mergedBy: pr.mergedBy ?? null,
    postApprovalForcePushDetected,
    sessionDigestCount: sessionDigests.length,
    sessionDigestVerifiedCount,
    verdict,
    sodCompliant: verdict === 'pass',
    findings,
  };
}

/**
 * Evaluates a population of PRs (e.g., last 90 days) into a complete RepositoryAuditReport
 * with explicit separation between `deterministicBotFindings` and `externalLocalAgentFindings`.
 */
export async function evaluateRepositoryAudit(
  repository: string,
  prs: readonly PullRequestEvidenceInput[],
  options?: EvaluationOptions & { readonly windowDays?: number; readonly generatedAt?: string },
): Promise<RepositoryAuditReport> {
  const generatedAt = options?.generatedAt ?? new Date().toISOString();
  const windowDays = options?.windowDays ?? 90;
  const evaluations: PullRequestEvaluation[] = [];

  for (const pr of prs) {
    evaluations.push(await evaluatePullRequestSod(pr, options));
  }

  evaluations.sort((a, b) => a.prNumber - b.prNumber);

  const allFindings: SodFinding[] = [];
  for (const ev of evaluations) {
    allFindings.push(...ev.findings);
  }

  const deterministicBotFindings = allFindings.filter((f) => f.track === 'deterministic_github_bot');
  const externalLocalAgentFindings = allFindings.filter((f) => f.track === 'external_or_local_agent');
  const humanGovernanceFindings = allFindings.filter((f) => f.track === 'human_governance');

  const passedCount = evaluations.filter((e) => e.verdict === 'pass').length;
  const failedCount = evaluations.filter((e) => e.verdict === 'fail').length;
  const warningCount = evaluations.filter((e) => e.verdict === 'warning').length;
  const botPrCount = evaluations.filter((e) => e.isBotAuthor).length;
  const externalLocalAgentPrCount = evaluations.filter(
    (e) => e.track === 'external_or_local_agent',
  ).length;

  const total = evaluations.length;
  const penalty = allFindings.reduce((acc, f) => {
    if (f.severity === 'critical') return acc + 25;
    if (f.severity === 'high') return acc + 15;
    if (f.severity === 'medium') return acc + 5;
    return acc + 2;
  }, 0);
  const complianceScore =
    total === 0 ? 100 : Math.max(0, Math.min(100, Math.round(100 - penalty / Math.max(1, total * 0.5))));

  const grade: RepositoryAuditReport['grade'] =
    allFindings.some((f) => f.severity === 'critical')
      ? 'critical'
      : allFindings.some((f) => f.severity === 'high')
        ? 'high'
        : allFindings.length > 0
          ? 'medium'
          : 'low';

  return {
    schemaVersion: SCHEMA_VERSIONS.auditReport,
    repository,
    generatedAt,
    windowDays,
    totalPrsScanned: total,
    botPrCount,
    externalLocalAgentPrCount,
    passedCount,
    failedCount,
    warningCount,
    complianceScore,
    grade,
    deterministicBotFindings,
    externalLocalAgentFindings,
    humanGovernanceFindings,
    findings: allFindings,
    evaluations,
  };
}
