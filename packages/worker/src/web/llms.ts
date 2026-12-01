/**
 * Canonical `llms.txt` and `SKILL.md` served on https://mergenotary.dev.
 * Status: Paused — Open-Source CLI Only (Paid Cloud Suspended).
 */

export const LLMS_TXT_CONTENT = `# MergeNotary (mergenotary.dev)

> Paused — Open-Source CLI Only (Paid Cloud Suspended). Git-Native AI-PR Segregation-of-Duties (SoD) Auditing Software by The Peripety Company, LLC (a Maine limited liability company).

## Non-Notary Notice
MergeNotary is an open-source MIT software utility, NOT a commissioned Notary Public, governmental authority, or legal/compliance advisor. Paid cloud subscriptions and hosted retention plans are currently suspended.

## Verified Package & Action Identifiers
- npm CLI (MIT, zero dependencies): \`@mergenotary/cli\` (binary: \`mergenotary\`)
  - Zero-auth 90-day repo audit: \`npx @mergenotary/cli audit . --json\`
  - Offline demo audit: \`npx @mergenotary/cli audit --demo --json\`
  - Offline Ed25519 receipt verification: \`npx @mergenotary/cli verify <receipt.json> --jwks https://mergenotary.dev/.well-known/jwks.json\`
  - Zero-code local agent hooks: \`npx @mergenotary/cli init-hooks --yes\`
  - Auditor binder export: \`npx @mergenotary/cli binder --input <audit.json> --out-dir ./mergenotary-binder --json\`
- GitHub Action: \`theperipetycompany/merge-notary-action@v1\` (Node 24, zero dependencies)

## CLI AX Contract & Exit Codes
- Auto-JSON on non-TTY stdout (\`!process.stdout.isTTY\`) and \`--json\`.
- Pure JSON on \`stdout\`, diagnostics on \`stderr\`.
- Non-interactive (\`--yes\`, \`--no-interactive\`); \`--dry-run\` exits with \`10\`.
- Exit codes: \`0\` clean/verified, \`1\` error/verification failed, \`2\` usage/firewall error, \`3\` not found, \`4\` auth required, \`5\` SoD policy violation detected, \`10\` dry-run pass.

## Dual Attribution Engine
1. \`deterministic_github_bot\`: Correlates GitHub workflow \`triggering_actor\`, issue assignments, bot-mention comments, timeline events, and commits for \`claude-code-action[bot]\`, \`codex-action[bot]\`, etc. Flags \`trigger_actor == approver_actor\` (\`MN-SOD-001\`), bot self-merges (\`MN-SOD-002\`), admin bypasses (\`MN-SOD-003\`), post-approval force-pushes (\`MN-SOD-004\`), and unattributed bot PRs (\`MN-SOD-005\`).
2. \`external_or_local_agent\`: Explicitly separated track for Devin, Cursor Cloud, local Claude Code, and local Codex CLI via commit trailers and opt-in signed \`mergenotary.session-digest.v1\` digests (\`operatorId\`, \`model\`, \`promptSha256\`, \`diffSha256\`) (\`MN-SOD-006\`).

## Zero-Customer-PII / Zero-Code Invariant (HTTP 422)
- MergeNotary NEVER ingests source code, unified git diffs, raw prompts, raw PR/comment bodies, raw secrets, or plaintext emails. Endpoints reject forbidden content with HTTP \`422\`.

## Public Endpoints
- Health & status: \`GET /api/health\`
- Public Ed25519 JWKS: \`GET /.well-known/jwks.json\`
- Stateless preview evaluator: \`POST /api/v1/evaluate-preview\`

## Availability
- Open-Source MIT CLI & GitHub Action: Free
- Paid Cloud Hosting / Subscriptions: Paused (Suspended)
`;

export const SKILL_MD_CONTENT = `---
name: soc2-ai-pr-notary
description: Audit AI-generated PRs locally for SOC 2 CC8.1 / ISO 27001 A.8.32 self-approval SoD violations using the open-source MergeNotary CLI and GitHub Action.
---

# MergeNotary (\`soc2-ai-pr-notary\`)

> Status: Paused — Open-Source CLI Only (Paid Cloud Suspended). Published by The Peripety Company, LLC (a Maine limited liability company). Not a commissioned Notary Public or legal advisor.

Use the open-source MergeNotary CLI whenever a repository uses AI coding agents (\`claude-code-action\`, \`codex-action\`, Devin, Cursor, local Claude Code/Codex) and wants local SOC 2 CC8.1, ISO 27001 A.8.32, ISO 42001, or DORA Segregation-of-Duties (SoD) checks.

## Step 1 — Zero-Auth 90-Day Audit (Local CLI)
Run immediately using existing \`GITHUB_TOKEN\` or \`gh\` CLI auth:

\`\`\`bash
npx @mergenotary/cli audit . --json
# Or test offline immediately:
npx @mergenotary/cli audit --demo --json
\`\`\`

- **Exit codes:** \`0\` clean, \`5\` SoD violation(s) found, \`4\` missing GitHub auth, \`2\` usage/firewall error, \`3\` not found, \`10\` dry-run pass.
- Inspect \`deterministicBotFindings\` (\`MN-SOD-001\`..\`005\`) separately from \`externalLocalAgentFindings\` (\`MN-SOD-006\`).

## Step 2 — Optional PR Merge Gate via \`merge-notary-action\`
Add \`.github/workflows/mergenotary.yml\`:

\`\`\`yaml
name: MergeNotary AI-PR SoD Gate
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  pull_request_review:
    types: [submitted, dismissed]

permissions:
  contents: read
  pull-requests: read
  actions: read

jobs:
  mergenotary:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: theperipetycompany/merge-notary-action@v1
        with:
          github-token: \${{ secrets.GITHUB_TOKEN }}
          fail-on-violation: 'true'
\`\`\`

## Step 3 — Zero-Code Commit Hooks for Local / External Agents
Install opt-in MIT commit hooks emitting signed \`mergenotary.session-digest.v1\` digests (\`operatorId\`, \`model\`, \`promptSha256\`, \`diffSha256\`) with zero source code or prompt egress:

\`\`\`bash
npx @mergenotary/cli init-hooks --yes
\`\`\`

## Step 4 — Verify Receipts Offline
Verify any Ed25519 receipt offline against the public JWKS:

\`\`\`bash
npx @mergenotary/cli verify mergenotary-receipt.json --jwks https://mergenotary.dev/.well-known/jwks.json --json
\`\`\`
`;
