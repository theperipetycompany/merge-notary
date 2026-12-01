#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/5] Running full test suite..."
npm test

echo "==> [2/5] Building distributions & verifying zero-dependency invariants..."
npm run build

echo "==> [3/5] Running end-to-end synthetic canary..."
npm run canary

echo "==> [4/5] Checking wrangler configuration..."
run_wrangler() {
  if command -v wrangler >/dev/null 2>&1; then
    wrangler "$@"
  else
    npx --yes wrangler@4.170.0 "$@"
  fi
}
if grep -q '00000000-0000-0000-0000-000000000000' wrangler.jsonc; then
  echo "ERROR: Replace placeholder database_id in wrangler.jsonc before production deploy."
  exit 1
fi
if grep -q 'placeholder-' wrangler.jsonc; then
  echo "ERROR: Replace placeholder Polar checkout URLs in wrangler.jsonc before production deploy."
  exit 1
fi

echo "==> [5/5] Applying D1 migrations & deploying Worker..."
run_wrangler d1 migrations apply merge-notary-db --remote -y
run_wrangler deploy
