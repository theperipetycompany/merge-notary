/**
 * Self-contained, CSP-hardened HTML pages for MergeNotary (`mergenotary.dev`).
 */

import { escapeHtml, safeJsonForScript } from '../security.ts';
import type { OrgRow, TransparencyLogRow, WorkerEnv } from '../types.ts';

function renderShell(title: string, bodyHtml: string, _showcaseSlug?: string, scriptHtml = ''): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>${escapeHtml(title)}</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #070b14; color: #e2e8f0; line-height: 1.55; }
  header { border-bottom: 1px solid #1e293b; background: #0b1120; padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }
  nav { display: flex; gap: 16px; flex-wrap: wrap; align-items: center; }
  a { color: #38bdf8; text-decoration: none; }
  a:hover { text-decoration: underline; }
  main { max-width: 1080px; margin: 28px auto; padding: 0 20px 64px; }
  footer { max-width: 1080px; margin: 0 auto 40px; padding: 16px 20px; border-top: 1px solid #1e293b; color: #94a3b8; font-size: 12px; }
  .card { background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 22px; margin-bottom: 20px; }
  .badge { display: inline-block; font-size: 12px; padding: 3px 10px; border-radius: 999px; background: #1e293b; color: #cbd5e1; border: 1px solid #334155; }
  .badge-emerald { background: #064e3b; color: #6ee7b7; border-color: #059669; }
  .badge-amber { background: #78350f; color: #fde68a; border-color: #d97706; }
  .badge-red { background: #7f1d1d; color: #fca5a5; border-color: #dc2626; }
  .btn { display: inline-block; padding: 9px 15px; border-radius: 6px; border: 1px solid #334155; background: #1e293b; color: #f8fafc; font-weight: 600; cursor: pointer; font-size: 14px; }
  .btn-primary { background: #6366f1; border-color: #818cf8; color: #fff; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
  pre, code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; background: #020617; border-radius: 6px; }
  pre { padding: 14px; overflow-x: auto; border: 1px solid #1e293b; }
  code { padding: 2px 5px; }
  textarea { width: 100%; min-height: 210px; background: #020617; color: #e2e8f0; border: 1px solid #334155; border-radius: 6px; padding: 12px; font-family: ui-monospace, Menlo, monospace; font-size: 12px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { border-bottom: 1px solid #1e293b; padding: 8px 10px; text-align: left; }
  .muted { color: #94a3b8; }
</style>
</head>
<body>
<header>
  <div><strong><a href="/" style="color:#f8fafc;font-size:18px;">MergeNotary</a></strong> <span class="badge badge-amber">Paused — Open-Source CLI Only</span></div>
  <nav>
    <a href="/">Playground</a>
    <a href="/docs">Docs</a>
    <a href="/security">Zero-Code Security</a>
    <a href="/llms.txt">llms.txt</a>
    <a href="/.well-known/jwks.json">JWKS</a>
  </nav>
</header>
<main>${bodyHtml}</main>
<footer>
  <p style="margin:0;">
    <strong>Non-Notary Disclaimer:</strong> MergeNotary is an open-source software utility published by <strong>The Peripety Company, LLC (a Maine limited liability company)</strong>. Neither MergeNotary nor The Peripety Company, LLC is a commissioned Notary Public, governmental authority, Qualified Trust Service Provider, or legal/compliance advisor. Paid hosted cloud plans and hosted retention SLAs are currently suspended; the MIT-licensed CLI and GitHub Action are provided "AS IS" without warranty.
  </p>
</footer>
${scriptHtml}
</body>
</html>`;
}

const PRESETS = [
  {
    id: 'claude-self-approve',
    label: 'Preset 1: claude-code-action Self-Approval Trap (FAIL)',
    payload: {
      repository: 'acme-ai-eng/payments-api',
      prNumber: 42,
      baseBranch: 'main',
      headBranch: 'claude/fix-42',
      headSha: '1111111111111111111111111111111111111111',
      state: 'merged',
      prAuthor: 'claude-code-action[bot]',
      prAuthorType: 'Bot',
      openedAt: '2026-11-30T10:00:00Z',
      mergedAt: '2026-11-30T10:15:00Z',
      mergedBy: 'alice',
      reviews: [
        { reviewer: 'alice', reviewerType: 'User', state: 'APPROVED', submittedAt: '2026-11-30T10:12:00Z', commitId: '1111111111111111111111111111111111111111' },
      ],
      commits: [{ sha: '1111111111111111111111111111111111111111', authorLogin: 'claude-code-action[bot]' }],
      workflowRuns: [{ id: 101, event: 'issue_comment', triggeringActor: 'alice', headBranch: 'claude/fix-42', createdAt: '2026-11-30T09:58:00Z' }],
    },
  },
  {
    id: 'codex-force-push',
    label: 'Preset 2: Post-Approval Force-Push (FAIL)',
    payload: {
      repository: 'acme-ai-eng/payments-api',
      prNumber: 43,
      baseBranch: 'main',
      headBranch: 'codex/patch-43',
      headSha: '2222222222222222222222222222222222222222',
      state: 'merged',
      prAuthor: 'codex-action[bot]',
      prAuthorType: 'Bot',
      openedAt: '2026-11-30T11:00:00Z',
      mergedAt: '2026-11-30T11:30:00Z',
      mergedBy: 'carol',
      reviews: [
        { reviewer: 'carol', reviewerType: 'User', state: 'APPROVED', submittedAt: '2026-11-30T11:15:00Z', commitId: '1212121212121212121212121212121212121212' },
      ],
      commits: [{ sha: '2222222222222222222222222222222222222222', authorLogin: 'bob' }],
      timelineEvents: [{ event: 'head_ref_force_pushed', actor: 'bob', createdAt: '2026-11-30T11:25:00Z' }],
      workflowRuns: [{ id: 102, triggeringActor: 'bob', headBranch: 'codex/patch-43', createdAt: '2026-11-30T10:59:00Z' }],
    },
  },
  {
    id: 'clean-copilot',
    label: 'Preset 3: Independent Reviewer at Head SHA (PASS)',
    payload: {
      repository: 'acme-ai-eng/payments-api',
      prNumber: 44,
      baseBranch: 'main',
      headBranch: 'copilot/fix-44',
      headSha: '3333333333333333333333333333333333333333',
      state: 'merged',
      prAuthor: 'copilot-swe-agent[bot]',
      prAuthorType: 'Bot',
      openedAt: '2026-11-30T12:00:00Z',
      mergedAt: '2026-11-30T12:20:00Z',
      mergedBy: 'eve',
      reviews: [
        { reviewer: 'eve', reviewerType: 'User', state: 'APPROVED', submittedAt: '2026-11-30T12:15:00Z', commitId: '3333333333333333333333333333333333333333' },
      ],
      commits: [{ sha: '3333333333333333333333333333333333333333', authorLogin: 'copilot-swe-agent[bot]' }],
      timelineEvents: [{ event: 'assigned', actor: 'dave', assignee: 'copilot-swe-agent[bot]', createdAt: '2026-11-30T11:55:00Z' }],
    },
  },
] as const;

export function renderLandingHtml(_env: WorkerEnv, nonce: string): string {
  const presetBtns = PRESETS.map(
    (p, idx) => `<button type="button" class="btn" data-preset="${idx}">${escapeHtml(p.label)}</button>`,
  ).join(' ');

  const body = `
<section class="card" style="background:linear-gradient(135deg,#0f172a 0%,#111827 100%);">
  <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
    <span class="badge badge-amber">Paused — Open-Source CLI Only (Paid Cloud Suspended)</span>
    <span class="badge badge-emerald">Zero Source Code / Zero Prompts (HTTP 422 Firewall)</span>
    <span class="badge">SOC 2 CC8.1 · ISO 27001 A.8.32 · ISO 42001</span>
  </div>
  <h1 style="margin:0 0 10px 0;">AI-PR Segregation-of-Duties Auditing (Open-Source CLI &amp; GitHub Action)</h1>
  <p class="muted" style="max-width:780px;">
    When a human triggers <code>claude-code-action[bot]</code>, <code>codex-action[bot]</code>, or another automation bot to open a PR and approves it themselves, standard branch protection only checks <code>approver != bot</code>. MergeNotary is an open-source software tool from <strong>The Peripety Company, LLC (a Maine limited liability company)</strong> that inspects GitHub workflow trigger actors, reviews, and local signed session digests to detect self-approval loops and export Ed25519-signed RFC-8785 evidence artifacts locally.
  </p>
  <pre><code># Zero-auth 90-day local audit using existing GITHUB_TOKEN or gh auth (MIT OSS CLI)
npx @mergenotary/cli audit . --json
npx @mergenotary/cli audit --demo --json</code></pre>
</section>

<section class="card">
  <h2 style="margin-top:0;">Interactive AI-PR SoD Evaluator (Zero-Code Firewall Protected)</h2>
  <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">${presetBtns}</div>
  <textarea id="pr-json-input">${escapeHtml(JSON.stringify(PRESETS[0]!.payload, null, 2))}</textarea>
  <div style="margin-top:10px;display:flex;gap:10px;align-items:center;">
    <button type="button" class="btn btn-primary" id="eval-btn">Evaluate PR SoD</button>
    <span class="muted">Try pasting a raw token or <code>diff --git</code> to verify the HTTP 422 firewall.</span>
  </div>
  <pre id="eval-out" style="margin-top:14px;">Click "Evaluate PR SoD" to inspect dual-track attribution output.</pre>
</section>

<section id="pricing" class="card">
  <h2 style="margin-top:0;">Status: Paused — Open-Source CLI Only (Paid Cloud Suspended)</h2>
  <p class="muted">
    Hosted paid subscriptions, cloud retention plans, and commercial checkout are currently <strong>paused and unavailable</strong>. No payments are accepted on this site.
  </p>
  <div class="card" style="margin:0;">
    <h3>Open-Source MIT CLI &amp; GitHub Action — Free</h3>
    <p class="muted">Run local 90-day AI-PR Segregation-of-Duties audits, local commit hooks, and offline Ed25519 receipt verification with zero external SaaS dependency.</p>
    <code>npx @mergenotary/cli audit . --json</code>
  </div>
</section>`;

  const script = `<script nonce="${escapeHtml(nonce)}">
const presets = ${safeJsonForScript(PRESETS.map((p) => p.payload))};
const ta = document.getElementById('pr-json-input');
const out = document.getElementById('eval-out');
for (const btn of document.querySelectorAll('[data-preset]')) {
  btn.addEventListener('click', () => {
    const idx = Number(btn.getAttribute('data-preset'));
    if (presets[idx]) ta.value = JSON.stringify(presets[idx], null, 2);
  });
}
document.getElementById('eval-btn').addEventListener('click', async () => {
  out.textContent = 'Evaluating...';
  try {
    const res = await fetch('/api/v1/evaluate-preview', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: ta.value
    });
    const data = await res.json();
    out.textContent = 'HTTP ' + res.status + '\\n' + JSON.stringify(data, null, 2);
  } catch (err) {
    out.textContent = 'Error: ' + String(err);
  }
});
</script>`;

  return renderShell('MergeNotary — Open-Source AI-PR Segregation-of-Duties CLI', body, undefined, script);
}

export function renderDocsHtml(_showcaseSlug?: string): string {
  const body = `
<section class="card">
  <h1>MergeNotary Documentation</h1>
  <p class="muted"><strong>Paused — Open-Source CLI Only (Paid Cloud Suspended).</strong> Dual attribution engine, zero-auth MIT CLI, GitHub Action, and zero-code commit hooks.</p>
  <h2 id="attribution">1. Zero-Auth 90-Day Repository Audit &amp; Dual Attribution</h2>
  <pre><code>npx @mergenotary/cli audit . --json</code></pre>
  <p class="muted">Separates <code>deterministic_github_bot</code> attribution (workflow <code>triggering_actor</code>, issue assignments, bot-mention comments) from <code>external_or_local_agent</code> session digests.</p>
  <h2 id="sod-rules">2. GitHub Action &amp; SoD Rules (MN-SOD-001..006)</h2>
  <pre><code>uses: theperipetycompany/merge-notary-action@v1
with:
  github-token: \${{ secrets.GITHUB_TOKEN }}
  fail-on-violation: 'true'</code></pre>
  <h3 id="branch-protection">Branch Protection &amp; Admin Bypass (MN-SOD-002 / MN-SOD-003)</h3>
  <p class="muted">Enable <code>enforce_admins</code> and require at least one independent human reviewer distinct from the AI workflow trigger actor.</p>
  <h3 id="post-approval-tampering">Post-Approval Force-Push Detection (MN-SOD-004)</h3>
  <p class="muted">Enable "Dismiss stale pull request approvals when new commits are pushed" so post-approval force-pushes cannot bypass review.</p>
  <h2 id="session-digests">3. Opt-In Zero-Code Local Agent Commit Hooks (MN-SOD-006)</h2>
  <pre><code>npx @mergenotary/cli init-hooks --yes</code></pre>
  <p class="muted">Emits signed <code>mergenotary.session-digest.v1</code> JSON files containing only <code>operatorId</code>, <code>model</code>, <code>promptSha256</code>, and <code>diffSha256</code>.</p>
  <h2 id="verification">4. Offline Verification</h2>
  <pre><code>npx @mergenotary/cli verify receipt.json --jwks https://mergenotary.dev/.well-known/jwks.json --json</code></pre>
  <h2 id="pricing">5. Availability</h2>
  <p class="muted">Paid hosted plans are suspended. The MIT-licensed CLI and GitHub Action remain publicly available on GitHub and npm.</p>
</section>`;
  return renderShell('MergeNotary Docs', body);
}

export function renderSecurityHtml(_showcaseSlug?: string): string {
  const body = `
<section class="card">
  <h1>Zero-Code &amp; Zero-Secret Security Architecture</h1>
  <ul>
    <li><strong>HTTP 422 Payload Firewall:</strong> Preview and API endpoints reject source code, unified git diffs, raw prompts, raw PR/issue bodies, raw credentials, and plaintext emails before processing.</li>
    <li><strong>Hash-Chained Receipts:</strong> Local and open-source evidence artifacts use RFC-8785 canonical JSON SHA-256 digests and Ed25519 signatures.</li>
    <li><strong>Public Verification:</strong> Verify Ed25519 signatures offline using <code>GET /.well-known/jwks.json</code> and RFC-8785 canonical JSON SHA-256.</li>
    <li><strong>Non-Notary Notice:</strong> MergeNotary is an open-source software utility by The Peripety Company, LLC (a Maine limited liability company), not a commissioned Notary Public or legal authority. Paid cloud services and hosted retention are suspended.</li>
  </ul>
</section>`;
  return renderShell('MergeNotary Security', body);
}

export function renderTrustPortalHtml(params: {
  readonly org: OrgRow;
  readonly receipts: readonly TransparencyLogRow[];
  readonly chainHeadHash: string;
  readonly chainValid: boolean;
  readonly showcaseSlug?: string;
}): string {
  const rows = params.receipts
    .slice(0, 20)
    .map(
      (r) => `
    <tr>
      <td>#${r.log_index}</td>
      <td><code>${escapeHtml(r.repository)}#${r.pr_number}</code></td>
      <td><code>${escapeHtml(r.track)}</code></td>
      <td>${escapeHtml(r.trigger_actor ?? 'unresolved')}</td>
      <td><strong>${escapeHtml(r.verdict.toUpperCase())}</strong></td>
      <td>${r.rfc3161_timestamped ? 'Ed25519 + RFC-3161' : 'Ed25519'}</td>
      <td><code>${escapeHtml(r.chain_hash.slice(0, 16))}…</code></td>
    </tr>`,
    )
    .join('');

  const body = `
<section class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
    <div>
      <h1 style="margin:0;">${escapeHtml(params.org.name)} — AI-PR SoD Trust Portal</h1>
      <p class="muted" style="margin:4px 0 0;">Plan: <code>${escapeHtml(params.org.plan_tier)}</code> · Chain Integrity: <strong style="color:${params.chainValid ? '#34d399' : '#f87171'};">${params.chainValid ? 'VERIFIED' : 'ALERT'}</strong></p>
    </div>
    <img src="/badge/${escapeHtml(params.org.slug)}.svg" alt="MergeNotary SoD Badge" />
  </div>
  <p><strong>Transparency Log Head Hash:</strong> <code>${escapeHtml(params.chainHeadHash)}</code></p>
  <table>
    <thead><tr><th>Index</th><th>PR</th><th>Attribution Track</th><th>Trigger Actor</th><th>Verdict</th><th>Proof</th><th>Chain Hash</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="7" class="muted">No notarized receipts yet.</td></tr>'}</tbody>
  </table>
</section>`;

  return renderShell(`${params.org.name} — MergeNotary Trust Portal`, body, params.showcaseSlug);
}
