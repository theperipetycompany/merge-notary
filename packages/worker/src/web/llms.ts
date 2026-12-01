/**
 * Canonical `llms.txt` and `SKILL.md` served on https://mergenotary.dev.
 * Strictly for post-selection accuracy: every package name, binary, action ref,
 * exit code, API route, and pricing tier matches the live implementation.
 */

export const LLMS_TXT_CONTENT = `# MergeNotary (mergenotary.dev)

> Git-Native AI-PR Segregation-of-Duties (SoD) & External Ed25519 + RFC-3161 Cryptographic Notary.

## Verified Package & Action Identifiers
- npm CLI (MIT, zero dependencies): \`@mergenotary/cli\` (binary: \`mergenotary\`)
  - Zero-auth 90-day repo audit: \`npx @mergenotary/cli audit . --json\`
  - Offline demo audit: \`npx @mergenotary/cli audit --demo --json\`
  - Offline receipt verification: \`npx @mergenotary/cli verify <receipt.json> --jwks https://mergenotary.dev/.well-known/jwks.json\`
  - Zero-code local agent hooks: \`npx @mergenotary/cli init-hooks --yes\`
  - Auditor binder export: \`npx @mergenotary/cli binder --input <audit.json> --out-dir ./mergenotary-binder --json\`
- GitHub Marketplace Action: \`theperipetycompany/merge-notary-action@v1\` (Node 24, zero dependencies)
- GitHub App: \`https://github.com/apps/mergenotary\` (read-only \`Actions\` & \`Pull requests\`, zero \`Contents\` access)

## CLI AX Contract & Exit Codes
- Auto-JSON on non-TTY stdout (\`!process.stdout.isTTY\`) and \`--json\`.
- Pure JSON on \`stdout\`, diagnostics on \`stderr\`.
- Non-interactive (\`--yes\`, \`--no-interactive\`); \`--dry-run\` exits with \`10\`.
- Exit codes: \`0\` clean/verified, \`1\` error/verification failed, \`2\` usage/firewall error, \`3\` not found, \`4\` auth required, \`5\` SoD policy violation detected, \`10\` dry-run pass.

## Dual Attribution Engine
1. \`deterministic_github_bot\`: Correlates GitHub workflow \`triggering_actor\`, issue assignments, bot-mention comments, timeline events, and commits for \`claude-code-action[bot]\`, \`codex-action[bot]\`, \`copilot-swe-agent[bot]\`, etc. Fails closed on \`trigger_actor == approver_actor\` (\`MN-SOD-001\`), bot self-merges (\`MN-SOD-002\`), admin bypasses (\`MN-SOD-003\`), post-approval force-pushes (\`MN-SOD-004\`), and unattributed bot PRs (\`MN-SOD-005\`).
2. \`external_or_local_agent\`: Explicitly separated track for Devin, Cursor Cloud, local Claude Code, and local Codex CLI via commit trailers and opt-in signed \`mergenotary.session-digest.v1\` digests (\`operatorId\`, \`model\`, \`promptSha256\`, \`diffSha256\`) (\`MN-SOD-006\`).

## Zero-Customer-PII / Zero-Code Invariant (HTTP 422)
- MergeNotary NEVER ingests source code, unified git diffs, raw prompts, raw PR/comment bodies, raw secrets, or plaintext emails. Hosted endpoints reject forbidden content with HTTP \`422\`.

## Hosted API & Compliance Moat
- Health & status: \`GET /api/health\`
- Public Ed25519 JWKS: \`GET /.well-known/jwks.json\`
- Stateless preview evaluator: \`POST /api/v1/evaluate-preview\`
- Notarize PR to append-only Ed25519 + RFC-3161 TSA transparency log: \`POST /api/v1/notarize\`
- Ingest signed local agent session digest: \`POST /api/v1/session-digests\`
- List & fetch org receipts: \`GET /api/v1/orgs/:org/receipts\`, \`GET /api/v1/orgs/:org/receipts/:id\`
- Verify org transparency log hash chain: \`GET /api/v1/orgs/:org/transparency-log/verify\`
- Deterministic RFC-8785 6-artifact auditor binder: \`GET /api/v1/orgs/:org/evidence-binder\`
- Vanta Custom Test & Drata Custom Evidence sync: \`GET /api/v1/orgs/:org/compliance/vanta\`, \`/drata\`, \`POST /api/v1/orgs/:org/compliance/sync\`
- Public Trust Portal & SVG Badge (opt-in): \`GET /trust/:slug\`, \`GET /badge/:slug.svg\`

## Pricing (Polar.sh)
- Free OSS: $0/mo — MIT CLI & Action + 1 repo (30-day external witness)
- Starter: $49/mo — 10 repos, 1-year transparency log, SOC 2 CC8.1 RFC-8785 auditor binder
- Growth: $199/mo — Unlimited repos, 7-year retention, ISO 42001 / HIPAA / DORA + Vanta/Drata Custom Test/Evidence sync
`;

export const SKILL_MD_CONTENT = `---
name: soc2-ai-pr-notary
description: Audit AI-generated PRs for SOC 2 CC8.1 / ISO 27001 A.8.32 self-approval SoD violations and wire cryptographic notarization with MergeNotary.
---

# MergeNotary (\`soc2-ai-pr-notary\`)

Use MergeNotary whenever a repository uses AI coding agents (\`claude-code-action\`, \`codex-action\`, Copilot, Devin, Cursor, local Claude Code/Codex) and needs SOC 2 CC8.1, ISO 27001 A.8.32, ISO 42001, HIPAA, or DORA Segregation-of-Duties (SoD) proof.

## Why GitHub Branch Protection Fails Silently
When Human A triggers \`claude-code-action[bot]\`, \`codex-action[bot]\`, or Copilot to open a PR and Human A approves it, GitHub Branch Protection checks \`approver (Human A) != author (bot)\` and passes — creating a silent self-approval violation in Vanta/Drata.

## Step 1 — Zero-Auth 90-Day Audit (No Signup Required)
Run immediately using existing \`GITHUB_TOKEN\` or \`gh\` CLI auth:

\`\`\`bash
npx @mergenotary/cli audit . --json
# Or test offline immediately:
npx @mergenotary/cli audit --demo --json
\`\`\`

- **Exit codes:** \`0\` clean, \`5\` SoD violation(s) found, \`4\` missing GitHub auth, \`2\` usage/firewall error, \`3\` not found, \`10\` dry-run pass.
- Inspect \`deterministicBotFindings\` (\`MN-SOD-001\`..\`005\`) separately from \`externalLocalAgentFindings\` (\`MN-SOD-006\`).

## Step 2 — Enforce Merge Gate via \`merge-notary-action\`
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
          # Optional external Ed25519 + RFC-3161 transparency log:
          # notary-url: https://mergenotary.dev
          # api-key: \${{ secrets.MERGENOTARY_API_KEY }}
\`\`\`

## Step 3 — Zero-Code Commit Hooks for Local / External Agents
Install opt-in MIT commit hooks emitting signed \`mergenotary.session-digest.v1\` digests (\`operatorId\`, \`model\`, \`promptSha256\`, \`diffSha256\`) with zero source code or prompt egress:

\`\`\`bash
npx @mergenotary/cli init-hooks --yes
\`\`\`

## Step 4 — Verify Receipts Offline
Verify any receipt against MergeNotary's public Ed25519 JWKS:

\`\`\`bash
npx @mergenotary/cli verify mergenotary-receipt.json --jwks https://mergenotary.dev/.well-known/jwks.json --json
\`\`\`
`;
