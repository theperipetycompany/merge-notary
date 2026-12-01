/**
 * Read-Only GitHub REST API PR & Workflow Correlation Collector.
 *
 * SECURITY & ZERO-CODE INVARIANT:
 * - Never sends or persists raw source code, PR bodies, or raw comments.
 * - Extracts strictly metadata (actors, timestamps, SHAs, review states, timeline events,
 *   workflow run triggering_actor, git Co-authored-by / MergeNotary-* trailers, and
 *   boolean/token bot-mention matches like `@claude`, `@codex`, `@copilot`).
 * - Enforces HTTPS + allowedHosts (`api.github.com` or validated enterprise endpoint).
 */

import { validateOutboundUrl } from '../../core/src/index.ts';
import type {
  ActorType,
  AgentSessionDigest,
  PrCommitMetadata,
  PrReviewRecord,
  PrTimelineEventMetadata,
  PrTriggerCommentMetadata,
  PullRequestEvidenceInput,
  WorkflowRunMetadata,
} from '../../core/src/index.ts';

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

const BOT_MENTION_TOKENS: ReadonlyArray<{ readonly token: string; readonly pattern: RegExp }> = [
  { token: '@claude', pattern: /(?:^|\s)@claude(?:\b|\[bot\])/i },
  { token: '/claude', pattern: /(?:^|\s)\/claude\b/i },
  { token: '@codex', pattern: /(?:^|\s)@codex(?:\b|\[bot\])/i },
  { token: '/codex', pattern: /(?:^|\s)\/codex\b/i },
  { token: '@copilot', pattern: /(?:^|\s)@copilot(?:\b|\[bot\])/i },
  { token: '@devin', pattern: /(?:^|\s)@devin(?:\b|\[bot\])/i },
  { token: '@cursor', pattern: /(?:^|\s)@cursor(?:\b|\[bot\])/i },
];

export function extractBotMentionTokens(rawBody: string | null | undefined): string[] {
  if (!rawBody) return [];
  const matched: string[] = [];
  for (const item of BOT_MENTION_TOKENS) {
    if (item.pattern.test(rawBody)) {
      matched.push(item.token);
    }
  }
  return matched;
}

export function parseCommitTrailersAndCoAuthors(rawMessage: string | null | undefined): {
  readonly coAuthors: string[];
  readonly trailers: Record<string, string>;
} {
  const coAuthors: string[] = [];
  const trailers: Record<string, string> = {};
  if (!rawMessage) return { coAuthors, trailers };

  for (const line of rawMessage.split(/\r?\n/)) {
    const coMatch = /^\s*Co-authored-by:\s*([^<\r\n]+?)(?:\s*<[^>]*>)?\s*$/i.exec(line);
    if (coMatch?.[1]) {
      coAuthors.push(coMatch[1].trim());
      continue;
    }
    const trailerMatch = /^\s*(MergeNotary-[A-Za-z0-9-]+|Triggered-By|Agent-Tool):\s*(.{1,120})\s*$/i.exec(line);
    if (trailerMatch?.[1] && trailerMatch[2]) {
      trailers[trailerMatch[1].toLowerCase()] = trailerMatch[2].trim();
    }
  }
  return { coAuthors, trailers };
}

function toActorType(rawType: string | undefined): ActorType {
  if (rawType === 'Bot') return 'Bot';
  if (rawType === 'User') return 'User';
  if (rawType === 'Organization') return 'Organization';
  return 'Unknown';
}

export class GitHubApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'GitHubApiError';
    this.status = status;
  }
}

async function ghGetJson<T>(
  url: string,
  token: string,
  fetchImpl: FetchLike,
  allowInsecureLocalhost = false,
): Promise<T> {
  const safe = validateOutboundUrl(url, { allowInsecureLocalhost });
  const res = await fetchImpl(safe.toString(), {
    method: 'GET',
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'User-Agent': 'MergeNotary-CLI/0.1.0',
      'X-GitHub-Api-Version': '2022-11-28',
    },
    redirect: 'error',
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new GitHubApiError(
      res.status,
      `GitHub API HTTP ${res.status} for ${safe.pathname}${errText ? `: ${errText.slice(0, 160)}` : ''}`,
    );
  }
  return (await res.json()) as T;
}

interface GhPullRaw {
  readonly number: number;
  readonly state: string;
  readonly user?: { readonly login?: string; readonly type?: string } | null;
  readonly created_at: string;
  readonly merged_at: string | null;
  readonly updated_at: string;
  readonly merged_by?: { readonly login?: string; readonly type?: string } | null;
  readonly base?: { readonly ref?: string };
  readonly head?: { readonly ref?: string; readonly sha?: string };
}

interface GhReviewRaw {
  readonly id?: number;
  readonly user?: { readonly login?: string; readonly type?: string } | null;
  readonly state?: string;
  readonly submitted_at?: string;
  readonly commit_id?: string;
}

interface GhCommitRaw {
  readonly sha: string;
  readonly author?: { readonly login?: string } | null;
  readonly committer?: { readonly login?: string } | null;
  readonly commit?: {
    readonly message?: string;
    readonly author?: { readonly date?: string };
    readonly committer?: { readonly date?: string };
  };
}

interface GhCommentRaw {
  readonly user?: { readonly login?: string; readonly type?: string } | null;
  readonly created_at: string;
  readonly body?: string;
}

interface GhTimelineRaw {
  readonly event?: string;
  readonly actor?: { readonly login?: string; readonly type?: string } | null;
  readonly assignee?: { readonly login?: string } | null;
  readonly created_at?: string;
  readonly commit_id?: string;
}

interface GhWorkflowRunRaw {
  readonly id: number;
  readonly name?: string;
  readonly event?: string;
  readonly triggering_actor?: { readonly login?: string } | null;
  readonly actor?: { readonly login?: string } | null;
  readonly head_sha?: string;
  readonly head_branch?: string;
  readonly created_at: string;
}

export interface FetchPrEvidenceOptions {
  readonly repository: string;
  readonly token: string;
  readonly apiBaseUrl?: string;
  readonly windowDays?: number;
  readonly maxPrs?: number;
  readonly fetchImpl?: FetchLike;
  readonly allowInsecureLocalhost?: boolean;
  readonly localSessionDigests?: readonly AgentSessionDigest[];
  readonly now?: Date;
}

export async function fetchSinglePullRequestEvidence(params: {
  readonly repository: string;
  readonly prNumber: number;
  readonly token: string;
  readonly apiBaseUrl?: string;
  readonly fetchImpl?: FetchLike;
  readonly allowInsecureLocalhost?: boolean;
  readonly workflowRuns?: readonly WorkflowRunMetadata[];
  readonly localSessionDigests?: readonly AgentSessionDigest[];
}): Promise<PullRequestEvidenceInput> {
  const fetchFn = params.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const base = (params.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const [owner, repo] = params.repository.split('/') as [string, string];
  const prefix = `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;

  const [pr, rawReviews, rawCommits, rawComments, rawTimeline] = await Promise.all([
    ghGetJson<GhPullRaw>(`${prefix}/pulls/${params.prNumber}`, params.token, fetchFn, params.allowInsecureLocalhost),
    ghGetJson<GhReviewRaw[]>(`${prefix}/pulls/${params.prNumber}/reviews?per_page=100`, params.token, fetchFn, params.allowInsecureLocalhost),
    ghGetJson<GhCommitRaw[]>(`${prefix}/pulls/${params.prNumber}/commits?per_page=100`, params.token, fetchFn, params.allowInsecureLocalhost),
    ghGetJson<GhCommentRaw[]>(`${prefix}/issues/${params.prNumber}/comments?per_page=100`, params.token, fetchFn, params.allowInsecureLocalhost).catch(() => []),
    ghGetJson<GhTimelineRaw[]>(`${prefix}/issues/${params.prNumber}/timeline?per_page=100`, params.token, fetchFn, params.allowInsecureLocalhost).catch(() => []),
  ]);

  const reviews: PrReviewRecord[] = (rawReviews ?? []).map((r) => ({
    id: r.id,
    reviewer: r.user?.login ?? 'unknown',
    reviewerType: toActorType(r.user?.type),
    state: (r.state as PrReviewRecord['state']) ?? 'COMMENTED',
    submittedAt: r.submitted_at ?? pr.updated_at,
    ...(r.commit_id ? { commitId: r.commit_id } : {}),
  }));

  const commitShas = new Set<string>();
  const commits: PrCommitMetadata[] = (rawCommits ?? []).map((c) => {
    commitShas.add(c.sha.toLowerCase());
    const parsedMsg = parseCommitTrailersAndCoAuthors(c.commit?.message);
    return {
      sha: c.sha,
      ...(c.author?.login ? { authorLogin: c.author.login } : {}),
      ...(c.committer?.login ? { committerLogin: c.committer.login } : {}),
      ...(c.commit?.author?.date ? { authoredAt: c.commit.author.date } : {}),
      ...(c.commit?.committer?.date ? { committedAt: c.commit.committer.date } : {}),
      ...(parsedMsg.coAuthors.length > 0 ? { coAuthors: parsedMsg.coAuthors } : {}),
      ...(Object.keys(parsedMsg.trailers).length > 0 ? { trailers: parsedMsg.trailers } : {}),
    };
  });

  const triggerComments: PrTriggerCommentMetadata[] = [];
  for (const c of rawComments ?? []) {
    const matched = extractBotMentionTokens(c.body);
    if (matched.length > 0) {
      triggerComments.push({
        author: c.user?.login ?? 'unknown',
        authorType: toActorType(c.user?.type),
        createdAt: c.created_at,
        matchedBotTriggers: matched,
      });
    }
  }

  const timelineEvents: PrTimelineEventMetadata[] = [];
  let mergedByFromTimeline: string | undefined;
  let mergedByTypeFromTimeline: ActorType | undefined;
  for (const ev of rawTimeline ?? []) {
    const kind = ev.event ?? 'other';
    if (kind === 'merged' && ev.actor?.login) {
      mergedByFromTimeline = ev.actor.login;
      mergedByTypeFromTimeline = toActorType(ev.actor.type);
    }
    const mappedEvent: PrTimelineEventMetadata['event'] =
      kind === 'assigned' ||
      kind === 'head_ref_force_pushed' ||
      kind === 'committed' ||
      kind === 'reviewed' ||
      kind === 'merged' ||
      kind === 'labeled' ||
      kind === 'mentioned' ||
      kind === 'cross-referenced'
        ? kind
        : 'other';

    timelineEvents.push({
      event: mappedEvent,
      ...(ev.actor?.login ? { actor: ev.actor.login, actorType: toActorType(ev.actor.type) } : {}),
      ...(ev.assignee?.login ? { assignee: ev.assignee.login, assigneeType: toActorType((ev.assignee as { type?: string }).type) } : {}),
      createdAt: ev.created_at ?? pr.created_at,
      ...(ev.commit_id ? { commitId: ev.commit_id } : {}),
    });
  }

  const matchingDigests = (params.localSessionDigests ?? []).filter(
    (d) =>
      (!d.repository || d.repository.toLowerCase() === params.repository.toLowerCase()) &&
      (!d.commitSha || commitShas.has(d.commitSha.toLowerCase())),
  );

  const headBranch = pr.head?.ref ?? '';
  const headSha = (pr.head?.sha ?? '').toLowerCase();
  const matchingRuns = (params.workflowRuns ?? []).filter(
    (r) =>
      (r.headBranch && r.headBranch === headBranch) ||
      (r.headSha && r.headSha.toLowerCase() === headSha),
  );

  const isMerged = Boolean(pr.merged_at);
  return {
    repository: params.repository,
    prNumber: pr.number,
    baseBranch: pr.base?.ref ?? 'main',
    headBranch: headBranch || `pr-${pr.number}`,
    headSha: pr.head?.sha ?? '0'.repeat(40),
    state: isMerged ? 'merged' : pr.state === 'open' ? 'open' : 'closed',
    prAuthor: pr.user?.login ?? 'unknown',
    prAuthorType: toActorType(pr.user?.type),
    openedAt: pr.created_at,
    mergedAt: pr.merged_at,
    mergedBy: pr.merged_by?.login ?? mergedByFromTimeline ?? null,
    mergedByType: pr.merged_by?.type ? toActorType(pr.merged_by.type) : mergedByTypeFromTimeline,
    reviews,
    commits,
    timelineEvents,
    triggerComments,
    workflowRuns: matchingRuns,
    sessionDigests: matchingDigests,
  };
}

export async function fetchRepoWorkflowRuns(params: {
  readonly repository: string;
  readonly token: string;
  readonly apiBaseUrl?: string;
  readonly fetchImpl?: FetchLike;
  readonly allowInsecureLocalhost?: boolean;
}): Promise<WorkflowRunMetadata[]> {
  const fetchFn = params.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const base = (params.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const [owner, repo] = params.repository.split('/') as [string, string];
  if (!owner || !repo) return [];
  const prefix = `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  try {
    const runData = await ghGetJson<{ readonly workflow_runs?: GhWorkflowRunRaw[] }>(
      `${prefix}/actions/runs?per_page=100`,
      params.token,
      fetchFn,
      params.allowInsecureLocalhost,
    );
    return (runData.workflow_runs ?? []).map((r) => ({
      id: r.id,
      ...(r.name ? { name: r.name } : {}),
      ...(r.event ? { event: r.event } : {}),
      ...(r.triggering_actor?.login ? { triggeringActor: r.triggering_actor.login } : {}),
      ...(r.actor?.login ? { actor: r.actor.login } : {}),
      ...(r.head_sha ? { headSha: r.head_sha } : {}),
      ...(r.head_branch ? { headBranch: r.head_branch } : {}),
      createdAt: r.created_at,
    }));
  } catch {
    return [];
  }
}

export async function fetchMergedPrEvidencePopulation(
  opts: FetchPrEvidenceOptions,
): Promise<PullRequestEvidenceInput[]> {
  const fetchFn = opts.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const base = (opts.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const [owner, repo] = opts.repository.split('/') as [string, string];
  if (!owner || !repo) throw new Error(`Invalid repository slug "${opts.repository}" (expected owner/repo)`);
  const prefix = `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;

  const windowDays = Math.max(1, Math.min(365, opts.windowDays ?? 90));
  const maxPrs = Math.max(1, Math.min(250, opts.maxPrs ?? 100));
  const nowMs = (opts.now ?? new Date()).getTime();
  const cutoffMs = nowMs - windowDays * 86_400_000;

  // Fetch recent workflow runs once to correlate deterministic bot triggers quickly
  const workflowRuns = await fetchRepoWorkflowRuns({
    repository: opts.repository,
    token: opts.token,
    apiBaseUrl: base,
    fetchImpl: fetchFn,
    allowInsecureLocalhost: opts.allowInsecureLocalhost,
  });

  const mergedPrNumbers: number[] = [];
  for (let page = 1; page <= 5 && mergedPrNumbers.length < maxPrs; page++) {
    const pulls = await ghGetJson<GhPullRaw[]>(
      `${prefix}/pulls?state=closed&sort=updated&direction=desc&per_page=50&page=${page}`,
      opts.token,
      fetchFn,
      opts.allowInsecureLocalhost,
    );
    if (!Array.isArray(pulls) || pulls.length === 0) break;

    let hitUpdatedOlderThanWindow = false;
    for (const p of pulls) {
      const updatedMs = Date.parse(p.updated_at);
      if (Number.isFinite(updatedMs) && updatedMs < cutoffMs) {
        hitUpdatedOlderThanWindow = true;
      }
      if (!p.merged_at) continue;
      const mergedMs = Date.parse(p.merged_at);
      if (Number.isFinite(mergedMs) && mergedMs < cutoffMs) {
        // Do NOT abort pagination on merged_at — an old PR commented on recently sorts ahead of recent merges!
        continue;
      }
      mergedPrNumbers.push(p.number);
      if (mergedPrNumbers.length >= maxPrs) break;
    }
    if (hitUpdatedOlderThanWindow || pulls.length < 50) break;
  }

  // Fetch per-PR details in bounded concurrency batches of 6
  const results: PullRequestEvidenceInput[] = [];
  for (let i = 0; i < mergedPrNumbers.length; i += 6) {
    const batch = mergedPrNumbers.slice(i, i + 6);
    const evaluated = await Promise.all(
      batch.map((prNumber) =>
        fetchSinglePullRequestEvidence({
          repository: opts.repository,
          prNumber,
          token: opts.token,
          apiBaseUrl: base,
          fetchImpl: fetchFn,
          allowInsecureLocalhost: opts.allowInsecureLocalhost,
          workflowRuns,
          localSessionDigests: opts.localSessionDigests,
        }),
      ),
    );
    results.push(...evaluated);
  }

  return results;
}
