# Local & External-UI Coding Agent Hooks (Claude Code, Codex CLI, Cursor, Devin)

When developers run **Claude Code**, **Codex CLI**, or **Cursor** locally, commits are authored under their own GitHub account rather than `[bot]`. MergeNotary keeps this attribution track (`external_or_local_agent`) explicitly separated from `deterministic_github_bot` and supports opt-in **zero-code commit hooks**.

## Install Zero-Code Hooks

```bash
npx @mergenotary/cli init-hooks --yes
```

This creates:
- `.git/mergenotary-key.jwk` (`0o600` local Ed25519 key — never tracked by Git)
- `.git/hooks/prepare-commit-msg` (attaches `MergeNotary-Operator`, `MergeNotary-Agent`, `MergeNotary-Model`, `MergeNotary-Prompt-SHA256`, `MergeNotary-Diff-SHA256` trailers when `MERGENOTARY_AGENT` or Claude/Codex/Cursor env vars are active)
- `.git/hooks/post-commit` (records signed `mergenotary.session-digest.v1` JSON in `.mergenotary/digests/`)

## Record a Signed Session Digest Explicitly

```bash
npx @mergenotary/cli hook record \
  --agent claude-code \
  --model claude-sonnet-4-20250514 \
  --operator alice \
  --prompt-hash "$(printf 'my prompt' | shasum -a 256 | awk '{print $1}')" \
  --diff-hash "$(git diff --cached | shasum -a 256 | awk '{print $1}')" \
  --json
```

**Zero source code, zero raw diffs, and zero raw prompts leave your machine.**
