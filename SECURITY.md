# MergeNotary Security Model

1. **Zero Source Code, Zero Diffs, Zero Prompts, Zero Secrets (`HTTP 422` Firewall):**
   Every hosted ingestion and evaluation endpoint enforces `assertZeroCustomerPayload()` (`packages/core/src/payload-firewall.ts`), rejecting raw API keys, PEM keys, JWTs, unified git diffs (`diff --git`), fenced/multi-line code blocks, raw prompts, raw PR/issue bodies, and plaintext emails with **HTTP 422**.
2. **Append-Only Transparency Log:**
   `transparency_log` in Cloudflare D1 is protected by immutability SQL triggers (`BEFORE UPDATE`, `BEFORE DELETE`), a shadow head tracker (`transparency_log_heads`), strict linear chaining (`UNIQUE(org_id, prev_chain_hash)`), Ed25519 signatures, and optional RFC-3161 TSA timestamp tokens, backed by immutable JSON receipts in R2.
3. **Zero External Dependencies (`INV-1`):**
   Zero third-party npm packages across `core`, `cli`, `action`, and `worker`. Verified automatically on every build by `scripts/build-worker.mjs`.
4. **Public Independent Verification:**
   Auditors verify receipts offline via `GET /.well-known/jwks.json` and `npx @mergenotary/cli verify <receipt.json> --jwks https://mergenotary.dev/.well-known/jwks.json`.
