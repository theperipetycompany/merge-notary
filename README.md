# MergeNotary (`mergenotary.dev`)

> **Status: Paused — Open-Source CLI Only (Paid Cloud Suspended).** Hosted paid subscriptions and cloud retention plans are currently paused. The MIT-licensed CLI and GitHub Action remain available as open-source software.

**Git-Native AI-PR Segregation-of-Duties (SoD) Auditing Software** for SOC 2 CC8.1, ISO/IEC 27001 A.8.32, ISO/IEC 42001, and DORA change-management workflows.

## Non-Notary Disclaimer
MergeNotary is an open-source software utility published by **The Peripety Company, LLC (a Maine limited liability company)**. Neither MergeNotary nor The Peripety Company, LLC is a commissioned Notary Public, governmental authority, Qualified Trust Service Provider, or legal/compliance advisor. The software is provided "AS IS" under the MIT License without warranty, BAA, or hosted retention SLA.

## What MergeNotary Checks
1. Human A triggers `claude-code-action[bot]`, `codex-action[bot]`, or another bot to open PR #42.
2. Human A approves and merges PR #42.
3. Standard branch protection checks `approver (Human A) != author (bot)` → **PASS** — creating a potential self-approval gap.

MergeNotary correlates workflow `triggering_actor`, issue assignments, bot-mention comments, timeline events, and post-approval force-pushes to flag `trigger_actor == approver_actor`, bot self-merges, admin bypasses, and stale approvals, and exports locally verifiable Ed25519-signed RFC-8785 evidence artifacts.

## 30-Second Zero-Auth Local Audit
```bash
npx @mergenotary/cli audit . --json
# Or test offline right now:
npx @mergenotary/cli audit --demo --json
```

## Architecture
- `packages/core` — Zero-dependency Dual Attribution Engine, HTTP 422 Zero-Code/Zero-Secret Firewall, RFC-8785 JCS, Ed25519 signing/verification, and 6-Artifact Auditor Evidence Binder + Deterministic Random Sampler.
- `packages/cli` — `@mergenotary/cli` (`mergenotary`) MIT CLI with auto-JSON on non-TTY, semantic exit codes (`0/1/2/3/4/5/10`), `--dry-run`, `init-hooks`, and offline `verify`.
- `packages/action` — Zero-dependency Node 24 GitHub Action (mirrored in `../merge-notary-action`).
- `packages/worker` — Cloudflare Worker serving the stateless playground, documentation, `/.well-known/jwks.json`, and `llms.txt`.

## Commands
```bash
npm test          # Run core, CLI, Action & Worker test suites
npm run typecheck # Verify Node 22 strip-types across all packages
npm run build     # Build .mjs distributions, sync ../merge-notary-action, enforce zero-dep & INV-7 invariants
npm run canary    # Run end-to-end synthetic verification canary
npm run dev       # Start local Worker server on http://127.0.0.1:8789
```
