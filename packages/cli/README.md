# MergeNotary (`mergenotary.dev`)

**Git-Native AI-PR Segregation-of-Duties (SoD) & External Cryptographic Notary** for SOC 2 CC8.1, ISO/IEC 27001 A.8.32, ISO/IEC 42001, HIPAA, and DORA.

## The Loophole MergeNotary Closes
1. Human A triggers `claude-code-action[bot]`, `codex-action[bot]`, or Copilot to open PR #42.
2. Human A approves and merges PR #42.
3. GitHub Branch Protection checks `approver (Human A) != author (bot)` → **PASS**; Vanta/Drata pull GitHub's pass → **PASS** — creating a silent **SOC 2 CC8.1 / ISO 27001 A.8.32** self-approval violation.

MergeNotary correlates workflow `triggering_actor`, issue assignments, bot-mention comments, timeline events, and post-approval force-pushes to fail closed on `trigger_actor == approver_actor`, bot self-merges, admin bypasses, and stale approvals — while sealing tamper-evident **Ed25519 + RFC-3161 TSA** receipts in an external append-only transparency log.

## 30-Second Zero-Auth Audit (No Signup Required)
```bash
npx @mergenotary/cli audit . --json
# Or test offline right now:
npx @mergenotary/cli audit --demo --json
```

## Architecture
- `packages/core` — Zero-dependency Dual Attribution Engine, HTTP 422 Zero-Code/Zero-Secret Firewall, RFC-8785 JCS, Ed25519, RFC-3161 DER, and 6-Artifact Auditor Evidence Binder + Deterministic Random Sampler.
- `packages/cli` — `@mergenotary/cli` (`mergenotary`) MIT CLI with auto-JSON on non-TTY, semantic exit codes (`0/1/2/3/4/5/10`), `--dry-run`, `init-hooks`, and offline `verify`.
- `packages/action` — Zero-dependency Node 24 GitHub Action (mirrored in `../merge-notary-action`).
- `packages/worker` — Cloudflare Workers + D1 + R2 external append-only transparency log, `/.well-known/jwks.json`, Vanta/Drata sync, Polar.sh billing, and Perseus admin rollup.

## Commands
```bash
npm test          # Run core, CLI, Action & Worker test suites
npm run typecheck # Verify Node 22 strip-types across all packages
npm run build     # Build .mjs distributions, sync ../merge-notary-action, enforce zero-dep & INV-7 invariants
npm run canary    # Run end-to-end synthetic verification canary
npm run dev       # Start local Worker server on http://127.0.0.1:8789
```
