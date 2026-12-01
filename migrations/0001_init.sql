-- MergeNotary D1 / SQLite Schema (v1)
-- Independent External AI-PR SoD Control Plane & Append-Only Transparency Log
--
-- SECURITY INVARIANTS:
-- 1. ZERO source code, git diffs, raw prompts, or raw credentials stored anywhere.
-- 2. API keys store ONLY salted SHA-256 hash + non-secret display prefix.
-- 3. `transparency_log` is strictly append-only (enforced by immutability triggers,
--    shadow `transparency_log_heads` counter, `UNIQUE(org_id, prev_chain_hash)`, and `ON DELETE RESTRICT`).
-- 4. Webhook deliveries are deduplicated by `(provider, delivery_id)` to block replays.

CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY CHECK (length(id) >= 4 AND length(id) <= 128),
  slug TEXT NOT NULL UNIQUE CHECK (length(slug) >= 2 AND length(slug) <= 64 AND slug NOT GLOB '*[^a-z0-9-]*'),
  name TEXT NOT NULL CHECK (length(name) >= 1 AND length(name) <= 128),
  plan_tier TEXT NOT NULL DEFAULT 'free' CHECK (plan_tier IN ('free', 'starter', 'growth')),
  policy_json TEXT NOT NULL DEFAULT '{}',
  trust_badge_public INTEGER NOT NULL DEFAULT 0 CHECK (trust_badge_public IN (0, 1)),
  security_email TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_orgs_plan_active ON orgs(plan_tier, active);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY CHECK (length(id) >= 8 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  label TEXT NOT NULL CHECK (length(label) >= 1 AND length(label) <= 128),
  key_prefix TEXT NOT NULL CHECK (length(key_prefix) >= 6 AND length(key_prefix) <= 20),
  key_salt TEXT NOT NULL CHECK (length(key_salt) >= 32 AND length(key_salt) <= 128),
  key_hash_sha256 TEXT NOT NULL UNIQUE CHECK (length(key_hash_sha256) = 64 AND key_hash_sha256 NOT GLOB '*[^0-9a-f]*'),
  scopes_json TEXT NOT NULL DEFAULT '["notarize:write","evidence:read"]',
  created_by TEXT NOT NULL,
  last_used_at TEXT,
  expires_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_api_keys_org_active ON api_keys(org_id, revoked_at);

CREATE TABLE IF NOT EXISTS github_installations (
  id TEXT PRIMARY KEY CHECK (length(id) >= 4 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  external_installation_id TEXT NOT NULL UNIQUE CHECK (length(external_installation_id) >= 1),
  account_login TEXT NOT NULL CHECK (length(account_login) >= 1 AND length(account_login) <= 64),
  account_type TEXT NOT NULL DEFAULT 'Organization' CHECK (account_type IN ('Organization', 'User')),
  repository_selection TEXT NOT NULL DEFAULT 'selected' CHECK (repository_selection IN ('all', 'selected')),
  permissions_json TEXT NOT NULL DEFAULT '{}',
  suspended_at TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gh_installations_org ON github_installations(org_id, active);

CREATE TABLE IF NOT EXISTS github_setup_states (
  state_token_hash TEXT PRIMARY KEY CHECK (length(state_token_hash) = 64 AND state_token_hash NOT GLOB '*[^0-9a-f]*'),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT
);

CREATE TABLE IF NOT EXISTS monitored_repos (
  id TEXT PRIMARY KEY CHECK (length(id) >= 8 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  repo_full_name TEXT NOT NULL CHECK (length(repo_full_name) >= 3 AND length(repo_full_name) <= 160),
  first_seen_at TEXT NOT NULL,
  last_notarized_at TEXT NOT NULL,
  UNIQUE (org_id, repo_full_name)
);

CREATE INDEX IF NOT EXISTS idx_monitored_repos_org ON monitored_repos(org_id, last_notarized_at DESC);

-- Append-only Ed25519 + RFC-3161 External Transparency Log
CREATE TABLE IF NOT EXISTS transparency_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  receipt_id TEXT NOT NULL UNIQUE CHECK (length(receipt_id) >= 8 AND length(receipt_id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE RESTRICT,
  repository TEXT NOT NULL CHECK (length(repository) >= 3 AND length(repository) <= 160),
  pr_number INTEGER NOT NULL CHECK (pr_number >= 1),
  head_sha TEXT NOT NULL CHECK (length(head_sha) >= 7 AND length(head_sha) <= 64),
  track TEXT NOT NULL CHECK (track IN ('deterministic_github_bot', 'external_or_local_agent', 'human_governance')),
  confidence TEXT NOT NULL CHECK (confidence IN ('deterministic', 'corroborated', 'self_attested', 'unresolved')),
  verdict TEXT NOT NULL CHECK (verdict IN ('pass', 'warning', 'fail')),
  sod_compliant INTEGER NOT NULL CHECK (sod_compliant IN (0, 1)),
  trigger_actor TEXT,
  approvers_json TEXT NOT NULL DEFAULT '[]',
  findings_count INTEGER NOT NULL DEFAULT 0 CHECK (findings_count >= 0),
  findings_json TEXT NOT NULL DEFAULT '[]',
  log_index INTEGER NOT NULL CHECK (log_index >= 1),
  prev_chain_hash TEXT NOT NULL CHECK (length(prev_chain_hash) = 64 AND prev_chain_hash NOT GLOB '*[^0-9a-f]*'),
  leaf_digest_sha256 TEXT NOT NULL CHECK (length(leaf_digest_sha256) = 64 AND leaf_digest_sha256 NOT GLOB '*[^0-9a-f]*'),
  chain_hash TEXT NOT NULL UNIQUE CHECK (length(chain_hash) = 64 AND chain_hash NOT GLOB '*[^0-9a-f]*'),
  ed25519_signature TEXT NOT NULL CHECK (length(ed25519_signature) = 86 AND ed25519_signature NOT GLOB '*[^A-Za-z0-9_-]*'),
  key_id TEXT NOT NULL CHECK (length(key_id) >= 2 AND length(key_id) <= 64),
  tsa_url TEXT,
  rfc3161_timestamped INTEGER NOT NULL DEFAULT 0 CHECK (rfc3161_timestamped IN (0, 1)),
  r2_receipt_key TEXT NOT NULL CHECK (length(r2_receipt_key) >= 4),
  issued_at TEXT NOT NULL,
  UNIQUE (org_id, prev_chain_hash),
  UNIQUE (org_id, log_index)
);

CREATE INDEX IF NOT EXISTS idx_transparency_org_idx ON transparency_log(org_id, log_index DESC);
CREATE INDEX IF NOT EXISTS idx_transparency_repo_pr ON transparency_log(org_id, repository, pr_number);

CREATE TABLE IF NOT EXISTS transparency_log_heads (
  org_id TEXT PRIMARY KEY REFERENCES orgs(id) ON DELETE RESTRICT,
  head_hash TEXT NOT NULL CHECK (length(head_hash) = 64 AND head_hash NOT GLOB '*[^0-9a-f]*'),
  row_count INTEGER NOT NULL CHECK (row_count >= 1)
);

CREATE TRIGGER IF NOT EXISTS trg_transparency_heads_no_delete
BEFORE DELETE ON transparency_log_heads
BEGIN
  SELECT RAISE(ABORT, 'transparency_log_heads is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_transparency_no_update
BEFORE UPDATE ON transparency_log
BEGIN
  SELECT RAISE(ABORT, 'transparency_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_transparency_no_delete
BEFORE DELETE ON transparency_log
BEGIN
  SELECT RAISE(ABORT, 'transparency_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_transparency_append_verify
AFTER INSERT ON transparency_log
BEGIN
  SELECT CASE
    WHEN COALESCE(
      (SELECT head_hash FROM transparency_log_heads WHERE org_id = NEW.org_id),
      '0000000000000000000000000000000000000000000000000000000000000000'
    ) != NEW.prev_chain_hash
    THEN RAISE(ABORT, 'transparency_log hash chain discontinuity')
  END;

  SELECT CASE
    WHEN NEW.log_index != COALESCE((SELECT row_count FROM transparency_log_heads WHERE org_id = NEW.org_id), 0) + 1
    THEN RAISE(ABORT, 'transparency_log log_index discontinuity')
  END;

  SELECT CASE
    WHEN (SELECT COUNT(*) FROM transparency_log WHERE org_id = NEW.org_id) !=
         COALESCE((SELECT row_count FROM transparency_log_heads WHERE org_id = NEW.org_id), 0) + 1
    THEN RAISE(ABORT, 'transparency_log row replacement forbidden')
  END;

  INSERT INTO transparency_log_heads (org_id, head_hash, row_count)
  VALUES (NEW.org_id, NEW.chain_hash, 1)
  ON CONFLICT(org_id) DO UPDATE SET
    head_hash = excluded.head_hash,
    row_count = transparency_log_heads.row_count + 1;
END;

CREATE TABLE IF NOT EXISTS session_digests (
  digest_id TEXT PRIMARY KEY CHECK (length(digest_id) >= 6 AND length(digest_id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  repository TEXT NOT NULL,
  operator_id TEXT NOT NULL,
  agent_tool TEXT NOT NULL,
  model TEXT NOT NULL,
  prompt_sha256 TEXT NOT NULL CHECK (length(prompt_sha256) = 64 AND prompt_sha256 NOT GLOB '*[^0-9a-f]*'),
  diff_sha256 TEXT NOT NULL CHECK (length(diff_sha256) = 64 AND diff_sha256 NOT GLOB '*[^0-9a-f]*'),
  commit_sha TEXT,
  signature_b64url TEXT NOT NULL,
  key_id TEXT NOT NULL,
  signature_verified INTEGER NOT NULL DEFAULT 0 CHECK (signature_verified IN (0, 1)),
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_session_digests_org ON session_digests(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS compliance_sync_events (
  id TEXT PRIMARY KEY CHECK (length(id) >= 8 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  target TEXT NOT NULL CHECK (target IN ('vanta', 'drata')),
  binder_id TEXT NOT NULL,
  ok INTEGER NOT NULL CHECK (ok IN (0, 1)),
  status_code INTEGER NOT NULL DEFAULT 0,
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_compliance_sync_org ON compliance_sync_events(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  provider TEXT NOT NULL CHECK (provider IN ('github', 'polar', 'custom')),
  delivery_id TEXT NOT NULL CHECK (length(delivery_id) >= 4 AND length(delivery_id) <= 128),
  payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'),
  received_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY (provider, delivery_id)
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_expires ON webhook_deliveries(expires_at);

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY CHECK (length(bucket_key) >= 3 AND length(bucket_key) <= 256),
  window_start INTEGER NOT NULL CHECK (window_start >= 0),
  count INTEGER NOT NULL DEFAULT 0 CHECK (count >= 0)
);

CREATE TABLE IF NOT EXISTS admin_audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE CHECK (length(id) >= 8 AND length(id) <= 128),
  actor_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_org_id TEXT,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_checklist (
  id TEXT PRIMARY KEY,
  done INTEGER NOT NULL DEFAULT 0 CHECK (done IN (0, 1)),
  note TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  session_id TEXT PRIMARY KEY CHECK (length(session_id) >= 16 AND length(session_id) <= 128),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS subscriptions (
  id TEXT PRIMARY KEY CHECK (length(id) >= 4 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  billing_provider TEXT NOT NULL DEFAULT 'polar' CHECK (billing_provider IN ('polar', 'manual')),
  external_subscription_id TEXT NOT NULL UNIQUE,
  external_customer_id TEXT NOT NULL,
  plan_tier TEXT NOT NULL CHECK (plan_tier IN ('free', 'starter', 'growth')),
  status TEXT NOT NULL CHECK (status IN ('active', 'trialing', 'past_due', 'canceled', 'incomplete', 'revoked')),
  amount_cents INTEGER NOT NULL DEFAULT 0 CHECK (amount_cents >= 0),
  currency TEXT NOT NULL DEFAULT 'USD' CHECK (length(currency) = 3),
  current_period_start TEXT,
  current_period_end TEXT,
  cancel_at_period_end INTEGER NOT NULL DEFAULT 0 CHECK (cancel_at_period_end IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_subscriptions_org_status ON subscriptions(org_id, status);

CREATE TABLE IF NOT EXISTS canary_runs (
  id TEXT PRIMARY KEY CHECK (length(id) >= 8 AND length(id) <= 128),
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  ok INTEGER NOT NULL CHECK (ok IN (0, 1)),
  checks_passed INTEGER NOT NULL DEFAULT 0,
  checks_failed INTEGER NOT NULL DEFAULT 0,
  steps_json TEXT NOT NULL
);
