---
name: soc2-ai-pr-notary
description: Audit AI-generated PRs locally for SOC 2 CC8.1 / ISO 27001 A.8.32 self-approval SoD violations using the open-source MergeNotary CLI and GitHub Action.
---

# MergeNotary (`soc2-ai-pr-notary`)

> Status: Paused — Open-Source CLI Only (Paid Cloud Suspended). Published by The Peripety Company, LLC (a Maine limited liability company). Not a commissioned Notary Public or legal advisor.

Use the open-source MergeNotary CLI whenever a repository uses AI coding agents (`claude-code-action`, `codex-action`, Devin, Cursor, local Claude Code/Codex) and wants local SOC 2 CC8.1, ISO 27001 A.8.32, ISO 42001, or DORA Segregation-of-Duties (SoD) checks.

## Step 1 — Zero-Auth 90-Day Audit (Local CLI)
Run immediately using existing `GITHUB_TOKEN` or `gh` CLI auth:

```bash
npx @mergenotary/cli audit . --json
# Or test offline immediately:
npx @mergenotary/cli audit --demo --json
```

- **Exit codes:** `0` clean, `5` SoD violation(s) found, `4` missing GitHub auth, `2` usage/firewall error, `3` not found, `10` dry-run pass.
- Inspect `deterministicBotFindings` (`MN-SOD-001`..`005`) separately from `externalLocalAgentFindings` (`MN-SOD-006`).

## Step 2 — Optional PR Merge Gate via `merge-notary-action`
Add `.github/workflows/mergenotary.yml`:

```yaml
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
          github-token: ${{ secrets.GITHUB_TOKEN }}
          fail-on-violation: 'true'
```

## Step 3 — Zero-Code Commit Hooks for Local / External Agents
Install opt-in MIT commit hooks emitting signed `mergenotary.session-digest.v1` digests (`operatorId`, `model`, `promptSha256`, `diffSha256`) with zero source code or prompt egress:

```bash
npx @mergenotary/cli init-hooks --yes
```

## Step 4 — Verify Receipts Offline
Verify any Ed25519 receipt offline against the public JWKS:

```bash
npx @mergenotary/cli verify mergenotary-receipt.json --jwks https://mergenotary.dev/.well-known/jwks.json --json
```
