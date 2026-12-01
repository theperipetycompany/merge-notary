-- MergeNotary D1 Hardening Migration (0002)
-- 1. Scope session_digests primary key by (org_id, digest_id) to prevent cross-tenant overwrite/squatting.
-- 2. Add partial index on api_keys(key_prefix) for fast active key lookups.

PRAGMA foreign_keys = OFF;

CREATE TABLE IF NOT EXISTS session_digests_v2 (
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  digest_id TEXT NOT NULL CHECK (length(digest_id) BETWEEN 6 AND 128),
  repository TEXT NOT NULL CHECK (length(repository) BETWEEN 3 AND 160),
  operator_id TEXT NOT NULL CHECK (length(operator_id) BETWEEN 1 AND 120),
  agent_tool TEXT NOT NULL CHECK (length(agent_tool) BETWEEN 1 AND 64),
  model TEXT NOT NULL CHECK (length(model) BETWEEN 1 AND 120),
  prompt_sha256 TEXT NOT NULL CHECK (length(prompt_sha256) = 64),
  diff_sha256 TEXT NOT NULL CHECK (length(diff_sha256) = 64),
  commit_sha TEXT CHECK (commit_sha IS NULL OR length(commit_sha) BETWEEN 7 AND 64),
  signature_b64url TEXT NOT NULL CHECK (length(signature_b64url) BETWEEN 40 AND 256),
  key_id TEXT NOT NULL CHECK (length(key_id) BETWEEN 1 AND 80),
  signature_verified INTEGER NOT NULL DEFAULT 0 CHECK (signature_verified IN (0, 1)),
  created_at TEXT NOT NULL,
  PRIMARY KEY (org_id, digest_id)
);

INSERT OR IGNORE INTO session_digests_v2 (
  org_id, digest_id, repository, operator_id, agent_tool, model,
  prompt_sha256, diff_sha256, commit_sha, signature_b64url, key_id,
  signature_verified, created_at
)
SELECT
  org_id, digest_id, repository, operator_id, agent_tool, model,
  prompt_sha256, diff_sha256, commit_sha, signature_b64url, key_id,
  signature_verified, created_at
FROM session_digests;

DROP TABLE session_digests;
ALTER TABLE session_digests_v2 RENAME TO session_digests;

CREATE INDEX IF NOT EXISTS idx_session_digests_org_repo
  ON session_digests(org_id, repository, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_api_keys_prefix
  ON api_keys(key_prefix)
  WHERE revoked_at IS NULL;

PRAGMA foreign_keys = ON;
