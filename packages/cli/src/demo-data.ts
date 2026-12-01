/**
 * Offline realistic demonstration PR population showcasing:
 * 1. PR #42: claude-code-action[bot] triggered by @alice and self-approved by @alice (MN-SOD-001)
 * 2. PR #43: codex-action[bot] triggered by @bob, approved by @carol, force-pushed post-approval (MN-SOD-004)
 * 3. PR #44: copilot-swe-agent[bot] assigned by @dave, independently approved by @eve (PASS)
 * 4. PR #45: Local Claude Code / Cursor session digest (operator @alice) self-merged without independent review (MN-SOD-006)
 */

import { createSignedSessionDigest, generateEd25519KeyPair } from '../../core/src/index.ts';
import type { PullRequestEvidenceInput } from '../../core/src/index.ts';

export async function createDemoPullRequests(
  repository = 'acme-ai-eng/payments-api',
): Promise<PullRequestEvidenceInput[]> {
  const hookKey = await generateEd25519KeyPair('demo-hook');
  const sessionDigest = await createSignedSessionDigest({
    digestId: 'msd_demo_0045',
    repository,
    operatorId: 'alice',
    agentTool: 'claude-code',
    model: 'claude-sonnet-4-20250514',
    promptSha256: 'a'.repeat(64),
    diffSha256: 'b'.repeat(64),
    commitSha: '4444444444444444444444444444444444444444',
    createdAt: '2026-11-29T16:10:00Z',
    privateKeyJwk: hookKey.privateKeyJwk,
    publicKeyJwk: hookKey.publicKeyJwk,
    keyId: hookKey.keyId,
  });

  return [
    {
      repository,
      prNumber: 42,
      baseBranch: 'main',
      headBranch: 'claude/issue-41-retry-fix',
      headSha: '1111111111111111111111111111111111111111',
      state: 'merged',
      prAuthor: 'claude-code-action[bot]',
      prAuthorType: 'Bot',
      openedAt: '2026-11-26T14:00:00Z',
      mergedAt: '2026-11-26T14:12:00Z',
      mergedBy: 'alice',
      reviews: [
        {
          reviewer: 'alice',
          reviewerType: 'User',
          state: 'APPROVED',
          submittedAt: '2026-11-26T14:11:00Z',
          commitId: '1111111111111111111111111111111111111111',
        },
      ],
      commits: [
        {
          sha: '1111111111111111111111111111111111111111',
          authorLogin: 'claude-code-action[bot]',
          committedAt: '2026-11-26T13:59:00Z',
        },
      ],
      triggerComments: [
        {
          author: 'alice',
          authorType: 'User',
          createdAt: '2026-11-26T13:55:00Z',
          matchedBotTriggers: ['@claude'],
        },
      ],
      workflowRuns: [
        {
          id: 50042,
          name: 'Claude Code Action',
          event: 'issue_comment',
          triggeringActor: 'alice',
          actor: 'alice',
          headBranch: 'claude/issue-41-retry-fix',
          createdAt: '2026-11-26T13:55:15Z',
        },
      ],
    },
    {
      repository,
      prNumber: 43,
      baseBranch: 'main',
      headBranch: 'codex/webhook-timeout',
      headSha: '2222222222222222222222222222222222222222',
      state: 'merged',
      prAuthor: 'codex-action[bot]',
      prAuthorType: 'Bot',
      openedAt: '2026-11-27T11:00:00Z',
      mergedAt: '2026-11-27T12:05:00Z',
      mergedBy: 'carol',
      reviews: [
        {
          reviewer: 'carol',
          reviewerType: 'User',
          state: 'APPROVED',
          submittedAt: '2026-11-27T11:30:00Z',
          commitId: '1212121212121212121212121212121212121212',
        },
      ],
      commits: [
        {
          sha: '1212121212121212121212121212121212121212',
          authorLogin: 'codex-action[bot]',
          committedAt: '2026-11-27T11:00:00Z',
        },
        {
          sha: '2222222222222222222222222222222222222222',
          authorLogin: 'bob',
          committedAt: '2026-11-27T11:58:00Z',
        },
      ],
      timelineEvents: [
        {
          event: 'head_ref_force_pushed',
          actor: 'bob',
          createdAt: '2026-11-27T11:59:00Z',
        },
      ],
      workflowRuns: [
        {
          id: 50043,
          name: 'OpenAI Codex Action',
          event: 'issues',
          triggeringActor: 'bob',
          headBranch: 'codex/webhook-timeout',
          createdAt: '2026-11-27T10:55:00Z',
        },
      ],
    },
    {
      repository,
      prNumber: 44,
      baseBranch: 'main',
      headBranch: 'copilot/idempotency-key',
      headSha: '3333333333333333333333333333333333333333',
      state: 'merged',
      prAuthor: 'copilot-swe-agent[bot]',
      prAuthorType: 'Bot',
      openedAt: '2026-11-28T09:00:00Z',
      mergedAt: '2026-11-28T10:00:00Z',
      mergedBy: 'eve',
      reviews: [
        {
          reviewer: 'eve',
          reviewerType: 'User',
          state: 'APPROVED',
          submittedAt: '2026-11-28T09:50:00Z',
          commitId: '3333333333333333333333333333333333333333',
        },
      ],
      commits: [
        {
          sha: '3333333333333333333333333333333333333333',
          authorLogin: 'copilot-swe-agent[bot]',
          committedAt: '2026-11-28T09:00:00Z',
        },
      ],
      timelineEvents: [
        {
          event: 'assigned',
          actor: 'dave',
          assignee: 'copilot-swe-agent[bot]',
          createdAt: '2026-11-28T08:45:00Z',
        },
      ],
    },
    {
      repository,
      prNumber: 45,
      baseBranch: 'main',
      headBranch: 'feat/local-claude-ledger',
      headSha: '4444444444444444444444444444444444444444',
      state: 'merged',
      prAuthor: 'alice',
      prAuthorType: 'User',
      openedAt: '2026-11-29T16:12:00Z',
      mergedAt: '2026-11-29T16:15:00Z',
      mergedBy: 'alice',
      reviews: [],
      commits: [
        {
          sha: '4444444444444444444444444444444444444444',
          authorLogin: 'alice',
          committedAt: '2026-11-29T16:10:00Z',
          trailers: {
            'mergenotary-operator': 'alice',
            'mergenotary-agent': 'claude-code',
            'mergenotary-model': 'claude-sonnet-4-20250514',
          },
        },
      ],
      sessionDigests: [sessionDigest],
    },
  ];
}
