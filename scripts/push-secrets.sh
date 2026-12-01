#!/usr/bin/env bash
set -euo pipefail
set +x

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ENV_FILE="$ROOT_DIR/.env.local"

# Strict allowlist of Worker secret names permitted to be loaded or pushed.
SECRETS=(
  "ED25519_PRIVATE_KEY_JWK"
  "ED25519_PUBLIC_KEY_JWK"
  "FINGERPRINT_HMAC_SALT"
  "API_KEY_PEPPER"
  "ADMIN_DASHBOARD_TOKEN"
  "GITHUB_APP_ID"
  "GITHUB_PRIVATE_KEY_PEM"
  "GITHUB_WEBHOOK_SECRET"
  "GITHUB_OAUTH_CLIENT_ID"
  "GITHUB_OAUTH_CLIENT_SECRET"
  "POLAR_WEBHOOK_SECRET"
  "POLAR_CHECKOUT_SIGNING_SECRET"
  "POLAR_STARTER_PRODUCT_ID"
  "POLAR_GROWTH_PRODUCT_ID"
  "POLAR_API_TOKEN"
  "VANTA_WEBHOOK_URL"
  "DRATA_WEBHOOK_URL"
  "CANARY_WEBHOOK_URL"
  "OWNER_ALERT_EMAIL"
)

run_wrangler() {
  if command -v wrangler >/dev/null 2>&1; then
    wrangler "$@"
  else
    npx --yes wrangler@4.170.0 "$@"
  fi
}

is_allowed_secret() {
  local candidate="$1"
  local s
  for s in "${SECRETS[@]}"; do
    if [[ "$s" == "$candidate" ]]; then
      return 0
    fi
  done
  return 1
}

is_placeholder_value() {
  local v="$1"
  [[ -z "$v" || "$v" == replace-with-* || "$v" == https://hooks.example.invalid/* ]]
}

is_complete_pem() {
  local v="$1"
  [[ "$v" == *"-----BEGIN "*"PRIVATE KEY-----"* && "$v" == *"-----END "*"PRIVATE KEY-----"* ]]
}

expand_home_prefix() {
  local p="$1"
  printf '%s' "${p/#\~\//$HOME/}"
}

if [[ -f "$ENV_FILE" ]]; then
  echo "==> Loading allowlisted secret values from .env.local (values hidden, unexported)..."
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    [[ -z "$line" || "$line" == \#* ]] && continue

    if [[ "$line" =~ ^export[[:space:]]+(.*)$ ]]; then
      line="${BASH_REMATCH[1]}"
    fi

    if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      key="${BASH_REMATCH[1]}"
      val="${BASH_REMATCH[2]}"

      if ! is_allowed_secret "$key"; then
        continue
      fi

      if [[ "$val" =~ ^\"(.*)\"$ ]]; then
        val="${BASH_REMATCH[1]}"
      elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
        val="${BASH_REMATCH[1]}"
      fi

      if is_placeholder_value "$val"; then
        continue
      fi

      loaded_var="LOADED_SECRET_${key}"
      if [[ -z "${!loaded_var:-}" ]]; then
        printf -v "$loaded_var" '%s' "$val"
      fi
    fi
  done < "$ENV_FILE"
fi

echo "==> Verifying Cloudflare Wrangler authentication..."
if ! run_wrangler whoami >/dev/null 2>&1; then
  echo "ERROR: Wrangler is not authenticated. Run: wrangler login"
  exit 1
fi
echo "    Wrangler authenticated."

pushed=0
skipped=0

echo ""
echo "==> Pushing non-empty secrets to Cloudflare Workers (values are never printed)..."

for name in "${SECRETS[@]}"; do
  loaded_var="LOADED_SECRET_${name}"
  val="${!name:-${!loaded_var:-}}"

  if is_placeholder_value "${val:-}"; then
    val=""
  fi

  if [[ -n "$val" ]]; then
    if [[ "$name" == "GITHUB_PRIVATE_KEY_PEM" ]]; then
      unescaped="${val//\\n/$'\n'}"
      if is_complete_pem "$unescaped"; then
        val="$unescaped"
        echo "  [loaded] $name (complete inline PEM)"
      else
        expanded_path="$(expand_home_prefix "$val")"
        if [[ -f "$expanded_path" && -r "$expanded_path" ]]; then
          pem_content="$(cat -- "$expanded_path")"
          if ! is_complete_pem "$pem_content"; then
            echo "  [error]  $name file is missing complete BEGIN/END PRIVATE KEY markers — skipping"
            skipped=$((skipped + 1))
            continue
          fi
          val="$pem_content"
          echo "  [loaded] $name (from PEM file)"
        else
          echo "  [error]  $name must be a complete PEM or readable .pem file path — skipping"
          skipped=$((skipped + 1))
          continue
        fi
      fi
    else
      echo "  [loaded] $name"
    fi
  fi

  if is_placeholder_value "${val:-}"; then
    echo "  [skip]   $name"
    skipped=$((skipped + 1))
    continue
  fi

  echo "  [push]   $name -> Cloudflare Workers..."
  printf '%s' "$val" | run_wrangler secret put "$name" >/dev/null
  pushed=$((pushed + 1))
done

echo ""
echo "==> Complete. Pushed: $pushed secret(s), Skipped: $skipped secret(s)."
