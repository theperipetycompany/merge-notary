# `@mergenotary/cli`

Zero-auth, zero-dependency MIT CLI for catching **AI-PR Segregation-of-Duties (SoD)** self-approval loopholes (`claude-code-action[bot]`, `codex-action[bot]`, Copilot, Devin, Cursor, local Claude Code/Codex) and verifying **Ed25519 + RFC-3161** cryptographic receipts offline.

## Quick Start (No Signup Required)

```bash
# Audit the last 90 days of merged PRs using existing GITHUB_TOKEN or `gh` auth
npx @mergenotary/cli audit . --json

# Run an instant offline demo audit (dry-run exits 10)
npx @mergenotary/cli audit --demo --dry-run --json

# Install opt-in zero-code commit hooks for local Claude Code / Codex / Cursor sessions
npx @mergenotary/cli init-hooks --yes

# Verify any notarized receipt offline against MergeNotary's public Ed25519 JWKS
npx @mergenotary/cli verify receipt.json --jwks https://mergenotary.dev/.well-known/jwks.json --json

# Export a 6-artifact deterministic RFC-8785 SOC 2 / ISO 27001 / DORA auditor binder
npx @mergenotary/cli binder --input audit.json --out-dir ./mergenotary-binder --json
```

## Agent-First AX Contract
- **Auto-JSON** when `stdout` is non-TTY (`!process.stdout.isTTY`) or `--json` is passed.
- **Strict stream separation:** pure JSON on `stdout`, diagnostics on `stderr`.
- **100% non-interactive:** supports `--yes`, `--no-interactive`, and `--dry-run`.
- **Deterministic exit codes:** `0` clean/verified, `1` error/verification failed, `2` usage/firewall error, `3` not found, `4` auth required, `5` SoD policy violation detected, `10` dry-run pass.

## Links
- Website & Hosted Notary: https://mergenotary.dev
- Public Ed25519 JWKS: https://mergenotary.dev/.well-known/jwks.json
- GitHub Marketplace Action: https://github.com/marketplace/actions/mergenotary-ai-pr-sod-gate-cryptographic-notary
- Source Repository: https://github.com/theperipetycompany/merge-notary
