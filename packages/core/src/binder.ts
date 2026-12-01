/**
 * RFC-8785 SHA-256 Deterministic Random-Sampling Auditor Evidence Binder,
 * Multi-Framework Compliance Mapper (SOC 2 CC8.1, ISO 27001 A.8.32, ISO 42001, HIPAA, DORA),
 * Vanta Custom Test & Drata Custom Evidence Exporters, and XSS-Safe SVG Trust Badge.
 *
 * Inherits Perseus `Change Guard` evidence binder DNA.
 */

import {
  canonicalJson,
  compareUtf8,
  constantTimeEqual,
  randomHex,
  sha256Bytes,
  sha256Hex,
  signCanonicalPayload,
  verifyCanonicalPayload,
} from './crypto.ts';
import { assertZeroCustomerPayload } from './payload-firewall.ts';
import { generateCsvExport, sanitizeMarkdownInline } from './security-utils.ts';
import type { CsvColumn } from './security-utils.ts';
import { SCHEMA_VERSIONS } from './types.ts';
import type {
  ComplianceControlAssessment,
  ComplianceFrameworkId,
  DrataCustomEvidencePayload,
  PullRequestEvaluation,
  RepositoryAuditReport,
  SodFinding,
  VantaCustomTestPayload,
} from './types.ts';

export const BINDER_SCHEMA_VERSION = '1.0' as const;

export interface DeterministicPrSampleResult {
  readonly seed: string;
  readonly requestedSize: number;
  readonly actualSize: number;
  readonly populationSize: number;
  readonly sampledPrKeys: readonly string[];
}

export function generateAuditSampleSeed(): string {
  return randomHex(8);
}

function deterministicUint32(seed: string, counter: number): number {
  const digest = sha256Bytes(`${seed}:${counter}`);
  const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
  return view.getUint32(0, false);
}

/**
 * Deterministic Fisher-Yates shuffle over UTF-8-sorted PR keys (`repo#prNumber`)
 * driven by portable `SHA-256(seed + ":" + counter)` stream.
 */
export function drawDeterministicPrSample(params: {
  readonly prKeys: readonly string[];
  readonly sampleSize: number;
  readonly seed?: string | null;
}): DeterministicPrSampleResult {
  const sorted = [...new Set(params.prKeys)].sort(compareUtf8);
  const populationSize = sorted.length;
  const safeRaw = Number.isFinite(params.sampleSize) ? Math.floor(params.sampleSize) : 25;
  const requestedSize = Math.max(1, Math.min(1_000, safeRaw));
  const cleanSeed = (params.seed ?? '').replace(/[\0\r\n]/g, '').trim().slice(0, 64);
  const seed = cleanSeed || generateAuditSampleSeed();

  if (populationSize === 0) {
    return { seed, requestedSize, actualSize: 0, populationSize: 0, sampledPrKeys: [] };
  }

  const pool = [...sorted];
  let counter = 0;
  for (let i = pool.length - 1; i > 0; i -= 1) {
    const rand = deterministicUint32(seed, counter);
    counter += 1;
    const j = rand % (i + 1);
    const tmp = pool[i]!;
    pool[i] = pool[j]!;
    pool[j] = tmp;
  }

  const actualSize = Math.min(requestedSize, populationSize);
  const sampledPrKeys = pool.slice(0, actualSize).sort(compareUtf8);
  return { seed, requestedSize, actualSize, populationSize, sampledPrKeys };
}

interface FrameworkControlSpec {
  readonly framework: ComplianceFrameworkId;
  readonly controlId: string;
  readonly controlName: string;
}

const COMPLIANCE_CONTROL_SPECS: readonly FrameworkControlSpec[] = [
  {
    framework: 'SOC2_CC8_1',
    controlId: 'CC8.1',
    controlName: 'Change Management Segregation of Duties (Approver != Author/Trigger Actor)',
  },
  {
    framework: 'ISO27001_A_8_32',
    controlId: 'A.8.32',
    controlName: 'Change Management Authorization, Independent Review & Tamper Protection',
  },
  {
    framework: 'ISO42001',
    controlId: 'A.9.3',
    controlName: 'AI System Lifecycle Human Oversight & Responsible Use Attribution',
  },
  {
    framework: 'HIPAA',
    controlId: '164.312(c)',
    controlName: 'Integrity & Change Authorization Controls Over ePHI Processing Systems',
  },
  {
    framework: 'DORA',
    controlId: 'Art.9(4)',
    controlName: 'ICT Change Management Segregation, Auditability & Post-Approval Integrity',
  },
];

export function assessComplianceFrameworks(
  report: RepositoryAuditReport,
  frameworks?: readonly ComplianceFrameworkId[],
): ComplianceControlAssessment[] {
  const allowed = frameworks ? new Set(frameworks) : null;
  const specs = allowed
    ? COMPLIANCE_CONTROL_SPECS.filter((s) => allowed.has(s.framework))
    : COMPLIANCE_CONTROL_SPECS;

  const hasCritOrHigh = report.findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  const hasMedOrLow = report.findings.some((f) => f.severity === 'medium' || f.severity === 'low');

  return specs.map((spec) => {
    const status: ComplianceControlAssessment['status'] = hasCritOrHigh
      ? 'fail'
      : hasMedOrLow
        ? 'warning'
        : 'pass';
    const summary =
      status === 'fail'
        ? `${report.failedCount} of ${report.totalPrsScanned} PR(s) failed AI-PR SoD or post-approval integrity controls under ${spec.controlId}.`
        : status === 'warning'
          ? `${report.warningCount} PR(s) had attribution warnings requiring review under ${spec.controlId}.`
          : `All ${report.totalPrsScanned} evaluated PR(s) satisfied independent SoD review controls for ${spec.controlId}.`;

    return {
      framework: spec.framework,
      controlId: spec.controlId,
      controlName: spec.controlName,
      status,
      summary,
      relatedFindingIds: report.findings.map((f) => f.id),
    };
  });
}

export interface BinderArtifactDigest {
  readonly filename: string;
  readonly sha256: string;
  readonly byteLength: number;
}

export interface EvidenceBinderManifest {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.evidenceBinder;
  readonly canonicalization: 'RFC-8785';
  readonly sortOrder: 'UTF-8';
  readonly algorithm: 'SHA-256';
  readonly binderId: string;
  readonly orgId: string;
  readonly repository: string;
  readonly generatedAt: string;
  readonly sampleSeed: string;
  readonly sampleSize: number;
  readonly populationSize: number;
  readonly populationSha256: string;
  readonly evaluationsSha256: string;
  readonly findingsSha256: string;
  readonly binderChainSha256: string;
  readonly exportBundleSha256: string;
  readonly keyId?: string;
  readonly signatureB64Url?: string;
  readonly artifacts: readonly BinderArtifactDigest[];
}

export interface BinderArtifactFile {
  readonly key: 'POPULATION_CSV' | 'CONTROLS_CSV' | 'FINDINGS_CSV' | 'HTML_REPORT' | 'FULL_JSON' | 'MANIFEST_JSON';
  readonly filename: string;
  readonly mimeType: string;
  readonly content: string;
  readonly sha256: string;
  readonly byteLength: number;
  readonly rowCount: number;
}

export interface EvidenceBinderPackage {
  readonly manifest: EvidenceBinderManifest;
  readonly artifacts: readonly BinderArtifactFile[];
  readonly controls: readonly ComplianceControlAssessment[];
}

function escapeHtml(raw: string | number | null | undefined): string {
  if (raw === null || raw === undefined) return '';
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const POPULATION_CSV_COLUMNS: readonly CsvColumn<PullRequestEvaluation & { readonly inSample: boolean }>[] = [
  { header: 'pr_key', getValue: (e) => `${e.repository}#${e.prNumber}` },
  { header: 'pr_number', getValue: (e) => e.prNumber },
  { header: 'in_sample', getValue: (e) => (e.inSample ? 'YES' : 'NO') },
  { header: 'verdict', getValue: (e) => e.verdict.toUpperCase() },
  { header: 'track', getValue: (e) => e.track },
  { header: 'agent_kind', getValue: (e) => e.agentKind },
  { header: 'confidence', getValue: (e) => e.confidence },
  { header: 'pr_author', getValue: (e) => e.prAuthor },
  { header: 'trigger_actor', getValue: (e) => e.triggerActor ?? '' },
  { header: 'trigger_source', getValue: (e) => e.triggerAttributionSource },
  { header: 'independent_approvers', getValue: (e) => e.independentApprovers.join('; ') },
  { header: 'all_approvers', getValue: (e) => e.allApprovers.join('; ') },
  { header: 'merged_by', getValue: (e) => e.mergedBy ?? '' },
  { header: 'head_sha', getValue: (e) => e.headSha },
  { header: 'post_approval_force_push', getValue: (e) => (e.postApprovalForcePushDetected ? 'YES' : 'NO') },
  { header: 'merged_at', getValue: (e) => e.mergedAt ?? '' },
];

const CONTROLS_CSV_COLUMNS: readonly CsvColumn<ComplianceControlAssessment>[] = [
  { header: 'framework', getValue: (c) => c.framework },
  { header: 'control_id', getValue: (c) => c.controlId },
  { header: 'control_name', getValue: (c) => c.controlName },
  { header: 'status', getValue: (c) => c.status.toUpperCase() },
  { header: 'finding_count', getValue: (c) => c.relatedFindingIds.length },
  { header: 'summary', getValue: (c) => c.summary },
];

const FINDINGS_CSV_COLUMNS: readonly CsvColumn<SodFinding>[] = [
  { header: 'finding_id', getValue: (f) => f.id },
  { header: 'rule_id', getValue: (f) => f.ruleId },
  { header: 'severity', getValue: (f) => f.severity.toUpperCase() },
  { header: 'track', getValue: (f) => f.track },
  { header: 'confidence', getValue: (f) => f.confidence },
  { header: 'pr_number', getValue: (f) => f.prNumber },
  { header: 'trigger_actor', getValue: (f) => f.triggerActor ?? '' },
  { header: 'pr_author', getValue: (f) => f.prAuthor },
  { header: 'approvers', getValue: (f) => f.approvers.join('; ') },
  { header: 'merged_by', getValue: (f) => f.mergedBy ?? '' },
  { header: 'title', getValue: (f) => f.title },
];

function renderBinderHtmlReport(params: {
  readonly binderId: string;
  readonly orgId: string;
  readonly report: RepositoryAuditReport;
  readonly controls: readonly ComplianceControlAssessment[];
  readonly sample: DeterministicPrSampleResult;
  readonly binderChainSha256: string;
}): string {
  const { binderId, orgId, report, controls, sample, binderChainSha256 } = params;
  const ctrlRows = controls
    .map(
      (c) => `
      <tr>
        <td><code>${escapeHtml(c.framework)}</code></td>
        <td><code>${escapeHtml(c.controlId)}</code></td>
        <td>${escapeHtml(c.controlName)}</td>
        <td><strong>${escapeHtml(c.status.toUpperCase())}</strong></td>
        <td>${escapeHtml(c.summary)}</td>
      </tr>`,
    )
    .join('');

  const findingRows =
    report.findings.length === 0
      ? '<tr><td colspan="6">Zero AI-PR SoD violations detected in this audit window.</td></tr>'
      : report.findings
          .map(
            (f) => `
      <tr>
        <td><code>${escapeHtml(f.ruleId)}</code></td>
        <td><strong>${escapeHtml(f.severity.toUpperCase())}</strong></td>
        <td><code>${escapeHtml(f.track)}</code></td>
        <td>#${f.prNumber}</td>
        <td>${escapeHtml(f.triggerActor ?? 'unresolved')}</td>
        <td>${escapeHtml(f.title)}</td>
      </tr>`,
          )
          .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>MergeNotary Auditor Evidence Binder — ${escapeHtml(report.repository)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 28px; font-size: 13px; line-height: 1.45; }
  h1 { font-size: 21px; margin: 0 0 6px 0; }
  h2 { font-size: 15px; margin: 22px 0 8px 0; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
  code { font-family: ui-monospace, Menlo, monospace; font-size: 11px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
  .box { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; margin-top: 10px; }
</style>
</head>
<body>
  <h1>MergeNotary AI-PR Segregation-of-Duties Evidence Binder</h1>
  <div class="box">
    <div><strong>Binder ID:</strong> <code>${escapeHtml(binderId)}</code> · <strong>Org:</strong> <code>${escapeHtml(orgId)}</code> · <strong>Repository:</strong> <code>${escapeHtml(report.repository)}</code></div>
    <div><strong>Generated:</strong> ${escapeHtml(report.generatedAt)} · <strong>Window:</strong> ${report.windowDays} days · <strong>Compliance Score:</strong> ${report.complianceScore}/100</div>
    <div><strong>Random Sample Seed:</strong> <code>${escapeHtml(sample.seed)}</code> (${sample.actualSize} sampled of ${sample.populationSize} PRs)</div>
    <div><strong>RFC-8785 Binder Chain SHA-256:</strong> <code>${escapeHtml(binderChainSha256)}</code></div>
    <div><strong>Zero-Code Invariant:</strong> Source code, git diffs, raw prompts, and plaintext emails excluded by HTTP 422 firewall.</div>
  </div>
  <h2>1. Multi-Framework Control Assessment</h2>
  <table><thead><tr><th>Framework</th><th>Control</th><th>Title</th><th>Status</th><th>Summary</th></tr></thead><tbody>${ctrlRows}</tbody></table>
  <h2>2. Dual-Track Findings Register (${report.findings.length})</h2>
  <table><thead><tr><th>Rule</th><th>Severity</th><th>Attribution Track</th><th>PR</th><th>Trigger Actor</th><th>Title</th></tr></thead><tbody>${findingRows}</tbody></table>
</body>
</html>`;
}

export async function buildEvidenceBinderPackage(params: {
  readonly binderId: string;
  readonly orgId: string;
  readonly report: RepositoryAuditReport;
  readonly sampleSize?: number;
  readonly seed?: string | null;
  readonly frameworks?: readonly ComplianceFrameworkId[];
  readonly privateKeyJwk?: JsonWebKey;
  readonly keyId?: string;
}): Promise<EvidenceBinderPackage> {
  assertZeroCustomerPayload(params.report, 'buildEvidenceBinderPackage');

  const sortedEvaluations = [...params.report.evaluations].sort((a, b) =>
    compareUtf8(`${a.repository}#${a.prNumber}`, `${b.repository}#${b.prNumber}`),
  );
  const prKeys = sortedEvaluations.map((e) => `${e.repository}#${e.prNumber}`);
  const sample = drawDeterministicPrSample({
    prKeys,
    sampleSize: params.sampleSize ?? 25,
    seed: params.seed,
  });
  const sampleSet = new Set(sample.sampledPrKeys);

  const populationWithFlags = sortedEvaluations.map((e) => ({
    ...e,
    inSample: sampleSet.has(`${e.repository}#${e.prNumber}`),
  }));
  const controls = assessComplianceFrameworks(params.report, params.frameworks);
  const sortedFindings = [...params.report.findings].sort((a, b) => compareUtf8(a.id, b.id));

  const populationSha256 = sha256Hex(canonicalJson(prKeys));
  const evaluationsSha256 = sha256Hex(
    canonicalJson(
      sortedEvaluations.map((e) => ({
        prNumber: e.prNumber,
        headSha: e.headSha,
        track: e.track,
        triggerActor: e.triggerActor,
        independentApprovers: e.independentApprovers,
        verdict: e.verdict,
      })),
    ),
  );
  const findingsSha256 = sha256Hex(
    canonicalJson(
      sortedFindings.map((f) => ({
        id: f.id,
        ruleId: f.ruleId,
        severity: f.severity,
        track: f.track,
      })),
    ),
  );

  const binderChainSha256 = sha256Hex(
    canonicalJson({
      schemaVersion: SCHEMA_VERSIONS.evidenceBinder,
      canonicalization: 'RFC-8785',
      sortOrder: 'UTF-8',
      binderId: params.binderId,
      orgId: params.orgId,
      repository: params.report.repository,
      generatedAt: params.report.generatedAt,
      sampleSeed: sample.seed,
      sampleSize: sample.actualSize,
      populationSize: sample.populationSize,
      populationSha256,
      evaluationsSha256,
      findingsSha256,
    }),
  );

  const popCsv = generateCsvExport(POPULATION_CSV_COLUMNS, populationWithFlags);
  const ctrlCsv = generateCsvExport(CONTROLS_CSV_COLUMNS, controls);
  const findCsv = generateCsvExport(FINDINGS_CSV_COLUMNS, sortedFindings);
  const htmlReport = renderBinderHtmlReport({
    binderId: params.binderId,
    orgId: params.orgId,
    report: params.report,
    controls,
    sample,
    binderChainSha256,
  });
  const fullJson = JSON.stringify(
    {
      schemaVersion: SCHEMA_VERSIONS.evidenceBinder,
      binderId: params.binderId,
      orgId: params.orgId,
      generatedAt: params.report.generatedAt,
      sample,
      controls,
      report: params.report,
    },
    null,
    2,
  );

  const rawArtifacts: Array<{
    readonly key: BinderArtifactFile['key'];
    readonly filename: string;
    readonly mimeType: string;
    readonly content: string;
    readonly rowCount: number;
  }> = [
    { key: 'POPULATION_CSV', filename: 'mergenotary-population.csv', mimeType: 'text/csv', content: popCsv.content, rowCount: popCsv.rowCount },
    { key: 'CONTROLS_CSV', filename: 'mergenotary-controls.csv', mimeType: 'text/csv', content: ctrlCsv.content, rowCount: ctrlCsv.rowCount },
    { key: 'FINDINGS_CSV', filename: 'mergenotary-findings.csv', mimeType: 'text/csv', content: findCsv.content, rowCount: findCsv.rowCount },
    { key: 'HTML_REPORT', filename: 'mergenotary-report.html', mimeType: 'text/html', content: htmlReport, rowCount: sortedEvaluations.length },
    { key: 'FULL_JSON', filename: 'mergenotary-binder.json', mimeType: 'application/json', content: fullJson, rowCount: sortedEvaluations.length },
  ];

  const artifactDigests: BinderArtifactDigest[] = rawArtifacts
    .map((a) => ({
      filename: a.filename,
      sha256: sha256Hex(a.content),
      byteLength: new TextEncoder().encode(a.content).byteLength,
    }))
    .sort((a, b) => compareUtf8(a.filename, b.filename));

  const exportBundleSha256 = sha256Hex(
    canonicalJson({
      binderChainSha256,
      artifacts: artifactDigests,
    }),
  );

  const unsignedManifestBody = {
    schemaVersion: SCHEMA_VERSIONS.evidenceBinder,
    canonicalization: 'RFC-8785' as const,
    sortOrder: 'UTF-8' as const,
    algorithm: 'SHA-256' as const,
    binderId: params.binderId,
    orgId: params.orgId,
    repository: params.report.repository,
    generatedAt: params.report.generatedAt,
    sampleSeed: sample.seed,
    sampleSize: sample.actualSize,
    populationSize: sample.populationSize,
    populationSha256,
    evaluationsSha256,
    findingsSha256,
    binderChainSha256,
    exportBundleSha256,
    artifacts: artifactDigests,
    ...(params.keyId ? { keyId: params.keyId } : {}),
  };

  let signatureB64Url: string | undefined;
  if (params.privateKeyJwk && params.keyId) {
    const signed = await signCanonicalPayload(unsignedManifestBody, params.privateKeyJwk, params.keyId);
    signatureB64Url = signed.signatureB64Url;
  }

  const manifest: EvidenceBinderManifest = {
    ...unsignedManifestBody,
    ...(signatureB64Url ? { signatureB64Url } : {}),
  };

  const manifestJson = `${JSON.stringify(manifest, null, 2)}\n`;
  const artifacts: BinderArtifactFile[] = [
    ...rawArtifacts.map((a) => ({
      key: a.key,
      filename: a.filename,
      mimeType: a.mimeType,
      content: a.content,
      sha256: sha256Hex(a.content),
      byteLength: new TextEncoder().encode(a.content).byteLength,
      rowCount: a.rowCount,
    })),
    {
      key: 'MANIFEST_JSON',
      filename: 'manifest.sha256.json',
      mimeType: 'application/json',
      content: manifestJson,
      sha256: sha256Hex(manifestJson),
      byteLength: new TextEncoder().encode(manifestJson).byteLength,
      rowCount: artifactDigests.length,
    },
  ];

  return { manifest, artifacts, controls };
}

export async function verifyEvidenceBinderPackage(params: {
  readonly manifest: EvidenceBinderManifest;
  readonly files: ReadonlyMap<string, string>;
  readonly publicKeyJwk?: JsonWebKey;
}): Promise<{ readonly valid: boolean; readonly reasons: readonly string[] }> {
  const reasons: string[] = [];
  const { manifest, files, publicKeyJwk } = params;

  if (!Array.isArray(manifest.artifacts) || manifest.artifacts.length === 0) {
    reasons.push('EMPTY_ARTIFACT_LIST');
  }

  for (const art of manifest.artifacts ?? []) {
    const content = files.get(art.filename);
    if (content === undefined) {
      reasons.push(`MISSING_ARTIFACT:${art.filename}`);
      continue;
    }
    const actualSha = sha256Hex(content);
    const actualLen = new TextEncoder().encode(content).byteLength;
    if (!constantTimeEqual(actualSha, art.sha256.toLowerCase()) || actualLen !== art.byteLength) {
      reasons.push(`ARTIFACT_HASH_MISMATCH:${art.filename}`);
    }
  }

  const recomputedBinderChain = sha256Hex(
    canonicalJson({
      schemaVersion: manifest.schemaVersion,
      canonicalization: manifest.canonicalization,
      sortOrder: manifest.sortOrder,
      binderId: manifest.binderId,
      orgId: manifest.orgId,
      repository: manifest.repository,
      generatedAt: manifest.generatedAt,
      sampleSeed: manifest.sampleSeed,
      sampleSize: manifest.sampleSize,
      populationSize: manifest.populationSize,
      populationSha256: manifest.populationSha256,
      evaluationsSha256: manifest.evaluationsSha256,
      findingsSha256: manifest.findingsSha256,
    }),
  );
  if (!constantTimeEqual(recomputedBinderChain, manifest.binderChainSha256)) {
    reasons.push('BINDER_CHAIN_HASH_MISMATCH');
  }

  const recomputedExportBundle = sha256Hex(
    canonicalJson({
      binderChainSha256: manifest.binderChainSha256,
      artifacts: [...(manifest.artifacts ?? [])].sort((a, b) => compareUtf8(a.filename, b.filename)),
    }),
  );
  if (!constantTimeEqual(recomputedExportBundle, manifest.exportBundleSha256)) {
    reasons.push('EXPORT_BUNDLE_HASH_MISMATCH');
  }

  if (publicKeyJwk) {
    if (!manifest.signatureB64Url) {
      reasons.push('MISSING_SIGNATURE');
    } else if (publicKeyJwk.kid && manifest.keyId && publicKeyJwk.kid !== manifest.keyId) {
      reasons.push('KEY_ID_MISMATCH');
    } else {
      const unsignedBody = {
        schemaVersion: manifest.schemaVersion,
        canonicalization: manifest.canonicalization,
        sortOrder: manifest.sortOrder,
        algorithm: manifest.algorithm,
        binderId: manifest.binderId,
        orgId: manifest.orgId,
        repository: manifest.repository,
        generatedAt: manifest.generatedAt,
        sampleSeed: manifest.sampleSeed,
        sampleSize: manifest.sampleSize,
        populationSize: manifest.populationSize,
        populationSha256: manifest.populationSha256,
        evaluationsSha256: manifest.evaluationsSha256,
        findingsSha256: manifest.findingsSha256,
        binderChainSha256: manifest.binderChainSha256,
        exportBundleSha256: manifest.exportBundleSha256,
        artifacts: manifest.artifacts,
        ...(manifest.keyId ? { keyId: manifest.keyId } : {}),
      };
      const sigOk = await verifyCanonicalPayload(unsignedBody, manifest.signatureB64Url, publicKeyJwk);
      if (!sigOk) reasons.push('SIGNATURE_INVALID');
    }
  }

  return { valid: reasons.length === 0, reasons };
}

export function buildVantaCustomTestPayload(params: {
  readonly externalId: string;
  readonly orgId: string;
  readonly report: RepositoryAuditReport;
  readonly binderChainSha256: string;
  readonly signatureB64Url: string;
  readonly keyId: string;
  readonly rfc3161Timestamped?: boolean;
}): VantaCustomTestPayload {
  const controls = assessComplianceFrameworks(params.report);
  const passing = controls.every((c) => c.status !== 'fail');
  return {
    schemaVersion: SCHEMA_VERSIONS.vantaEvidence,
    externalId: params.externalId,
    resourceName: `mergenotary:${params.orgId}:${params.report.repository}`,
    frameworkMappings: controls.map((c) => `${c.framework}:${c.controlId}`),
    collectedAt: params.report.generatedAt,
    passing,
    summary: passing
      ? `AI-PR SoD verified across ${params.report.totalPrsScanned} PR(s) (${params.report.complianceScore}/100).`
      : `AI-PR SoD violations detected: ${params.report.deterministicBotFindings.length} deterministic bot finding(s), ${params.report.externalLocalAgentFindings.length} external/local agent finding(s).`,
    cryptographicProof: {
      algorithm: 'Ed25519',
      keyId: params.keyId,
      binderChainSha256: params.binderChainSha256,
      signatureB64Url: params.signatureB64Url,
      rfc3161Timestamped: Boolean(params.rfc3161Timestamped),
    },
    metrics: {
      totalPrsEvaluated: params.report.totalPrsScanned,
      botPrCount: params.report.botPrCount,
      externalLocalAgentPrCount: params.report.externalLocalAgentPrCount,
      deterministicViolations: params.report.deterministicBotFindings.length,
      externalAgentViolations: params.report.externalLocalAgentFindings.length,
      complianceScore: params.report.complianceScore,
    },
    controls,
  };
}

export function buildDrataCustomEvidencePayload(params: {
  readonly evidenceId: string;
  readonly tenantOrgId: string;
  readonly report: RepositoryAuditReport;
  readonly attestationDigestSha256: string;
  readonly signatureB64Url: string;
  readonly keyId: string;
  readonly rfc3161Timestamped?: boolean;
}): DrataCustomEvidencePayload {
  const controls = assessComplianceFrameworks(params.report);
  const hasFail = controls.some((c) => c.status === 'fail');
  const hasWarn = controls.some((c) => c.status === 'warning');
  return {
    schemaVersion: SCHEMA_VERSIONS.drataEvidence,
    evidenceId: params.evidenceId,
    tenantOrgId: params.tenantOrgId,
    controlCodes: controls.map((c) => c.controlId),
    complianceStatus: hasFail ? 'NON_COMPLIANT' : hasWarn ? 'NEEDS_ATTENTION' : 'COMPLIANT',
    timestamp: params.report.generatedAt,
    attestationDigestSha256: params.attestationDigestSha256,
    signatureB64Url: params.signatureB64Url,
    keyId: params.keyId,
    rfc3161Timestamped: Boolean(params.rfc3161Timestamped),
    summary: {
      totalPrsEvaluated: params.report.totalPrsScanned,
      deterministicViolations: params.report.deterministicBotFindings.length,
      externalAgentViolations: params.report.externalLocalAgentFindings.length,
      complianceScore: params.report.complianceScore,
    },
    findings: params.report.findings,
  };
}

export function escapeXml(text: string): string {
  return String(text)
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function renderSodBadgeSvg(params: {
  readonly score?: number;
  readonly grade?: 'low' | 'medium' | 'high' | 'critical' | 'unmonitored';
  readonly leftLabel?: string;
  readonly rightLabel?: string;
}): string {
  const grade = params.grade ?? 'unmonitored';
  const score = Number.isFinite(params.score) ? Math.max(0, Math.min(100, Math.round(params.score!))) : 0;
  let rightColor = '#64748b';
  let defaultRight = 'Unmonitored';
  if (grade === 'low') {
    rightColor = '#059669';
    defaultRight = `AI-PR SoD ${score}/100`;
  } else if (grade === 'medium') {
    rightColor = '#d97706';
    defaultRight = `Warnings ${score}/100`;
  } else if (grade === 'high') {
    rightColor = '#ea580c';
    defaultRight = `SoD Risk ${score}/100`;
  } else if (grade === 'critical') {
    rightColor = '#dc2626';
    defaultRight = `SoD Fail ${score}/100`;
  }

  const rawLeft = (params.leftLabel ?? 'MergeNotary').slice(0, 32);
  const rawRight = (params.rightLabel ?? defaultRight).slice(0, 32);
  const left = escapeXml(rawLeft);
  const right = escapeXml(rawRight);
  const aria = escapeXml(`${rawLeft}: ${rawRight}`);
  const leftW = Math.max(88, rawLeft.length * 7 + 18);
  const rightW = Math.max(106, rawRight.length * 7 + 20);
  const totalW = leftW + rightW;

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="20" role="img" aria-label="${aria}">`,
    `  <title>${aria}</title>`,
    `  <rect width="${leftW}" height="20" rx="3" fill="#0f172a"/>`,
    `  <rect x="${leftW}" width="${rightW}" height="20" rx="3" fill="${rightColor}"/>`,
    `  <g fill="#fff" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">`,
    `    <text x="${Math.round(leftW / 2)}" y="14" text-anchor="middle">${left}</text>`,
    `    <text x="${leftW + Math.round(rightW / 2)}" y="14" text-anchor="middle" font-weight="600">${right}</text>`,
    '  </g>',
    '</svg>',
  ].join('\n');
}

export function renderAuditMarkdownSummary(report: RepositoryAuditReport): string {
  const lines = [
    `# MergeNotary AI-PR SoD Audit — ${sanitizeMarkdownInline(report.repository)}`,
    '',
    `- **Window**: Last ${report.windowDays} days`,
    `- **PRs Scanned**: ${report.totalPrsScanned} (${report.botPrCount} bot-authored, ${report.externalLocalAgentPrCount} external/local agent)`,
    `- **Compliance Score**: **${report.complianceScore}/100** (${report.grade.toUpperCase()})`,
    `- **Deterministic GitHub-Bot Violations**: ${report.deterministicBotFindings.length}`,
    `- **External-UI / Local Agent Violations**: ${report.externalLocalAgentFindings.length}`,
    '',
  ];
  if (report.findings.length === 0) {
    lines.push('All audited Pull Requests passed AI-PR Segregation-of-Duties controls.');
  } else {
    lines.push('| PR | Rule | Track | Severity | Trigger Actor | Approvers |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const f of report.findings) {
      lines.push(
        `| #${f.prNumber} | \`${f.ruleId}\` | \`${f.track}\` | **${f.severity.toUpperCase()}** | ${sanitizeMarkdownInline(f.triggerActor ?? 'unresolved')} | ${sanitizeMarkdownInline(f.approvers.join(', ') || 'none')} |`,
      );
    }
  }
  return `${lines.join('\n')}\n`;
}
