# Vanta Custom Test & Drata Custom Evidence Sync Recipe (Growth Tier)

MergeNotary exports tamper-evident **RFC-8785 SHA-256 deterministic random-sampling evidence binders** plus structured **Vanta Custom Test** and **Drata Custom Evidence** payloads covering **SOC 2 CC8.1**, **ISO/IEC 27001:2022 A.8.32**, **ISO/IEC 42001 A.9.3**, **HIPAA §164.312(c)**, and **DORA Art. 9(4)**.

## 1. Pull Vanta or Drata Signed Evidence JSON

```bash
curl -sf \
  -H "Authorization: Bearer $MERGENOTARY_API_KEY" \
  "https://mergenotary.dev/api/v1/orgs/<org-slug>/compliance/vanta" > vanta-ai-pr-sod.json

curl -sf \
  -H "Authorization: Bearer $MERGENOTARY_API_KEY" \
  "https://mergenotary.dev/api/v1/orgs/<org-slug>/compliance/drata" > drata-ai-pr-sod.json
```

## 2. Export 6-Artifact RFC-8785 Auditor Evidence Binder (with Seeded Sampling)

```bash
curl -sf \
  -H "Authorization: Bearer $MERGENOTARY_API_KEY" \
  "https://mergenotary.dev/api/v1/orgs/<org-slug>/evidence-binder?sampleSize=25&seed=soc2-2026-q4" \
  > binder-response.json
```

## 3. Trigger Automated Outbound Sync (`POST /compliance/sync`)

```bash
curl -sf -X POST \
  -H "Authorization: Bearer $MERGENOTARY_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"target":"both"}' \
  "https://mergenotary.dev/api/v1/orgs/<org-slug>/compliance/sync"
```

## 4. Offline Verification by External Auditors

Auditors independently verify every receipt and binder against MergeNotary's public Ed25519 JWKS (`https://mergenotary.dev/.well-known/jwks.json`):

```bash
npx @mergenotary/cli verify ./mergenotary-receipt.json \
  --jwks https://mergenotary.dev/.well-known/jwks.json --json
```
