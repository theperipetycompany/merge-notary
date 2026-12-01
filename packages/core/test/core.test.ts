import assert from 'node:assert/strict';
import test from 'node:test';
import {
  assertZeroCustomerPayload,
  AUDIT_GENESIS_HASH,
  buildDrataCustomEvidencePayload,
  buildEvidenceBinderPackage,
  buildRfc3161RequestDer,
  buildVantaCustomTestPayload,
  bytesToBase64,
  createSignedSessionDigest,
  CustomerPayloadRejectedError,
  drawDeterministicPrSample,
  escapeCsvCell,
  evaluatePullRequestSod,
  evaluateRepositoryAudit,
  generateEd25519KeyPair,
  hexToBytes,
  parseRfc3161ResponseDer,
  RawSecretDetectedError,
  signNotaryReceipt,
  verifyEvidenceBinderPackage,
  verifyNotaryReceipt,
  verifyRfc3161ResponseAgainstDigest,
} from '../src/index.ts';
import type { PullRequestEvidenceInput } from '../src/index.ts';

function derWrap(tag: number, content: Uint8Array): Uint8Array {
  const len = content.length;
  let lenBytes: Uint8Array;
  if (len < 0x80) {
    lenBytes = new Uint8Array([len]);
  } else if (len <= 0xff) {
    lenBytes = new Uint8Array([0x81, len]);
  } else {
    lenBytes = new Uint8Array([0x82, (len >> 8) & 0xff, len & 0xff]);
  }
  const out = new Uint8Array(1 + lenBytes.length + len);
  out[0] = tag;
  out.set(lenBytes, 1);
  out.set(content, 1 + lenBytes.length);
  return out;
}

function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
  const total = chunks.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function buildSyntheticTimeStampRespBase64(sha256HexDigest: string, genTimeUtc = '20261130230000Z'): string {
  // PKIStatusInfo: SEQUENCE { INTEGER 0 (granted) }
  const statusInfo = derWrap(0x30, new Uint8Array([0x02, 0x01, 0x00]));
  // MessageImprint with SHA-256 OID + digest
  const algId = derWrap(
    0x30,
    new Uint8Array([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00]),
  );
  const imprintOctet = derWrap(0x04, hexToBytes(sha256HexDigest));
  const msgImprint = derWrap(0x30, concatBytes(algId, imprintOctet));
  const genTimeNode = derWrap(0x18, new TextEncoder().encode(genTimeUtc));
  const tstInfo = derWrap(0x30, concatBytes(msgImprint, genTimeNode));
  const token = derWrap(0x30, derWrap(0x04, tstInfo));
  const resp = derWrap(0x30, concatBytes(statusInfo, token));
  return bytesToBase64(resp);
}

test('Dual attribution catches deterministic bot-proxy self-approval (MN-SOD-001)', async () => {
  const pr: PullRequestEvidenceInput = {
    repository: 'acme/api',
    prNumber: 42,
    baseBranch: 'main',
    headBranch: 'claude/fix-auth-42',
    headSha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    state: 'merged',
    prAuthor: 'claude-code-action[bot]',
    prAuthorType: 'Bot',
    openedAt: '2026-11-28T10:00:00Z',
    mergedAt: '2026-11-28T10:15:00Z',
    mergedBy: 'alice',
    reviews: [
      {
        reviewer: 'alice',
        reviewerType: 'User',
        state: 'APPROVED',
        submittedAt: '2026-11-28T10:14:00Z',
        commitId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      },
    ],
    commits: [
      {
        sha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        authorLogin: 'claude-code-action[bot]',
        committedAt: '2026-11-28T09:59:00Z',
      },
    ],
    triggerComments: [
      {
        author: 'alice',
        authorType: 'User',
        createdAt: '2026-11-28T09:55:00Z',
        matchedBotTriggers: ['@claude'],
      },
    ],
    workflowRuns: [
      {
        id: 901,
        name: 'Claude Code',
        event: 'issue_comment',
        triggeringActor: 'alice',
        actor: 'alice',
        headBranch: 'claude/fix-auth-42',
        createdAt: '2026-11-28T09:55:10Z',
      },
    ],
  };

  const ev = await evaluatePullRequestSod(pr);
  assert.equal(ev.verdict, 'fail');
  assert.equal(ev.sodCompliant, false);
  assert.equal(ev.track, 'deterministic_github_bot');
  assert.equal(ev.confidence, 'deterministic');
  assert.equal(ev.triggerActor, 'alice');
  assert.equal(ev.triggerAttributionSource, 'workflow_run_actor');
  assert.deepEqual(ev.independentApprovers, []);
  assert.ok(ev.findings.some((f) => f.ruleId === 'MN-SOD-001' && f.severity === 'critical'));
});

test('Dual attribution passes when independent human approves bot PR at head SHA', async () => {
  const pr: PullRequestEvidenceInput = {
    repository: 'acme/api',
    prNumber: 43,
    baseBranch: 'main',
    headBranch: 'codex/add-tests',
    headSha: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    state: 'merged',
    prAuthor: 'codex-action[bot]',
    prAuthorType: 'Bot',
    openedAt: '2026-11-28T11:00:00Z',
    mergedAt: '2026-11-28T12:00:00Z',
    mergedBy: 'bob',
    reviews: [
      {
        reviewer: 'carol',
        reviewerType: 'User',
        state: 'APPROVED',
        submittedAt: '2026-11-28T11:45:00Z',
        commitId: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      },
    ],
    commits: [
      {
        sha: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        authorLogin: 'codex-action[bot]',
        committedAt: '2026-11-28T11:00:00Z',
      },
    ],
    workflowRuns: [
      {
        id: 902,
        event: 'issues',
        triggeringActor: 'bob',
        headBranch: 'codex/add-tests',
        createdAt: '2026-11-28T10:55:00Z',
      },
    ],
  };

  const ev = await evaluatePullRequestSod(pr);
  assert.equal(ev.verdict, 'pass');
  assert.equal(ev.sodCompliant, true);
  assert.equal(ev.triggerActor, 'bob');
  assert.deepEqual(ev.independentApprovers, ['carol']);
  assert.equal(ev.findings.length, 0);
});

test('Post-approval force-push invalidates prior independent approval (MN-SOD-004)', async () => {
  const pr: PullRequestEvidenceInput = {
    repository: 'acme/api',
    prNumber: 44,
    baseBranch: 'main',
    headBranch: 'copilot/fix-44',
    headSha: 'dddddddddddddddddddddddddddddddddddddddd',
    state: 'merged',
    prAuthor: 'copilot-swe-agent[bot]',
    prAuthorType: 'Bot',
    openedAt: '2026-11-28T12:00:00Z',
    mergedAt: '2026-11-28T13:00:00Z',
    mergedBy: 'dave',
    reviews: [
      {
        reviewer: 'eve',
        reviewerType: 'User',
        state: 'APPROVED',
        submittedAt: '2026-11-28T12:20:00Z',
        commitId: 'cccccccccccccccccccccccccccccccccccccccc',
      },
    ],
    commits: [
      { sha: 'cccccccccccccccccccccccccccccccccccccccc', committedAt: '2026-11-28T12:00:00Z' },
      { sha: 'dddddddddddddddddddddddddddddddddddddddd', committedAt: '2026-11-28T12:50:00Z' },
    ],
    timelineEvents: [
      { event: 'assigned', actor: 'dave', assignee: 'copilot-swe-agent[bot]', createdAt: '2026-11-28T11:50:00Z' },
      { event: 'head_ref_force_pushed', actor: 'dave', createdAt: '2026-11-28T12:50:00Z' },
    ],
  };

  const ev = await evaluatePullRequestSod(pr);
  assert.equal(ev.verdict, 'fail');
  assert.equal(ev.postApprovalForcePushDetected, true);
  assert.ok(ev.findings.some((f) => f.ruleId === 'MN-SOD-004' && f.severity === 'critical'));
});

test('Bot self-merge & unattributed bot PR fail closed (MN-SOD-002 & MN-SOD-005)', async () => {
  const pr: PullRequestEvidenceInput = {
    repository: 'acme/api',
    prNumber: 45,
    baseBranch: 'main',
    headBranch: 'auto/bump',
    headSha: 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
    state: 'merged',
    prAuthor: 'coderabbitai[bot]',
    prAuthorType: 'Bot',
    openedAt: '2026-11-28T14:00:00Z',
    mergedAt: '2026-11-28T14:05:00Z',
    mergedBy: 'coderabbitai[bot]',
    mergedByType: 'Bot',
    reviews: [],
    commits: [{ sha: 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', committedAt: '2026-11-28T14:00:00Z' }],
  };

  const ev = await evaluatePullRequestSod(pr, { strictBotAttribution: true });
  assert.equal(ev.verdict, 'fail');
  assert.ok(ev.findings.some((f) => f.ruleId === 'MN-SOD-002'));
  assert.ok(ev.findings.some((f) => f.ruleId === 'MN-SOD-005' && f.severity === 'high'));
});

test('External/local agent signed SessionDigest track is explicitly separated (MN-SOD-006)', async () => {
  const kp = await generateEd25519KeyPair('local-hook');
  const digest = await createSignedSessionDigest({
    digestId: 'msd_test_01',
    repository: 'acme/api',
    operatorId: 'alice',
    agentTool: 'claude-code',
    model: 'claude-sonnet-4-20250514',
    promptSha256: '1'.repeat(64),
    diffSha256: '2'.repeat(64),
    commitSha: 'ffffffffffffffffffffffffffffffffffffffff',
    createdAt: '2026-11-29T09:00:00Z',
    privateKeyJwk: kp.privateKeyJwk,
    publicKeyJwk: kp.publicKeyJwk,
    keyId: kp.keyId,
  });

  const pr: PullRequestEvidenceInput = {
    repository: 'acme/api',
    prNumber: 46,
    baseBranch: 'main',
    headBranch: 'feat/local-claude',
    headSha: 'ffffffffffffffffffffffffffffffffffffffff',
    state: 'merged',
    prAuthor: 'alice',
    prAuthorType: 'User',
    openedAt: '2026-11-29T09:05:00Z',
    mergedAt: '2026-11-29T09:10:00Z',
    mergedBy: 'alice',
    reviews: [],
    commits: [{ sha: 'ffffffffffffffffffffffffffffffffffffffff', authorLogin: 'alice' }],
    sessionDigests: [digest],
  };

  const report = await evaluateRepositoryAudit('acme/api', [pr]);
  assert.equal(report.externalLocalAgentPrCount, 1);
  assert.equal(report.deterministicBotFindings.length, 0);
  assert.equal(report.externalLocalAgentFindings.length, 1);
  assert.equal(report.externalLocalAgentFindings[0]!.ruleId, 'MN-SOD-006');
  assert.equal(report.evaluations[0]!.sessionDigestVerifiedCount, 1);
});

test('HTTP 422 payload firewall blocks raw secrets, git diffs, code, prompts, and PII emails', () => {
  assert.throws(
    () => assertZeroCustomerPayload({ token: 'ghp_1234567890abcdefghij123456' }, 'test'),
    RawSecretDetectedError,
  );
  assert.throws(
    () => assertZeroCustomerPayload({ patch: 'diff --git a/src/a.ts b/src/a.ts\n@@ -1,1 +1,1 @@' }, 'test'),
    CustomerPayloadRejectedError,
  );
  assert.throws(
    () => assertZeroCustomerPayload({ promptText: 'refactor the billing webhook' }, 'test'),
    CustomerPayloadRejectedError,
  );
  assert.throws(
    () => assertZeroCustomerPayload({ body: '```ts\nexport const x = 1;\n```' }, 'test'),
    CustomerPayloadRejectedError,
  );
  assert.throws(
    () => assertZeroCustomerPayload({ note: 'contact alice@example.com for details' }, 'test'),
    CustomerPayloadRejectedError,
  );

  // Clean metadata-only payload passes
  assertZeroCustomerPayload({
    repository: 'acme/api',
    prNumber: 42,
    promptSha256: 'a'.repeat(64),
    diffSha256: 'b'.repeat(64),
    triggerActor: 'alice',
  });
});

test('Ed25519 receipt signing, tamper rejection & RFC-3161 DER verification work end-to-end', async () => {
  const kp = await generateEd25519KeyPair('notary-test');
  const prEv = await evaluatePullRequestSod({
    repository: 'acme/api',
    prNumber: 99,
    baseBranch: 'main',
    headBranch: 'bot/fix',
    headSha: '1234567890abcdef1234567890abcdef12345678',
    state: 'merged',
    prAuthor: 'claude-code-action[bot]',
    openedAt: '2026-11-30T10:00:00Z',
    mergedAt: '2026-11-30T10:30:00Z',
    mergedBy: 'carol',
    reviews: [
      {
        reviewer: 'carol',
        state: 'APPROVED',
        submittedAt: '2026-11-30T10:20:00Z',
        commitId: '1234567890abcdef1234567890abcdef12345678',
      },
    ],
    commits: [{ sha: '1234567890abcdef1234567890abcdef12345678' }],
    workflowRuns: [{ id: 1, triggeringActor: 'alice', headBranch: 'bot/fix', createdAt: '2026-11-30T09:59:00Z' }],
  });

  const issuedAt = '2026-11-30T10:30:30Z';
  const unsignedReceipt = await signNotaryReceipt({
    receiptId: 'rcpt_01',
    orgId: 'org_acme',
    evaluation: prEv,
    logIndex: 1,
    prevChainHash: AUDIT_GENESIS_HASH,
    issuedAt,
    privateKeyJwk: kp.privateKeyJwk,
    keyId: kp.keyId,
  });

  // Build RFC-3161 request DER + synthetic TimeStampResp bound to receipt.chainHash
  const reqDer = buildRfc3161RequestDer(unsignedReceipt.chainHash);
  assert.ok(reqDer.byteLength >= 59 && reqDer.byteLength <= 80 && reqDer[0] === 0x30);
  // Minimal 9-byte DER (PKIStatus=0 + empty TimeStampToken SEQUENCE) MUST fail closed
  const emptyImprintCheck = verifyRfc3161ResponseAgainstDigest('MAcwAwIBADAA', unsignedReceipt.chainHash);
  assert.equal(emptyImprintCheck.valid, false);
  const tsaTokenB64 = buildSyntheticTimeStampRespBase64(unsignedReceipt.chainHash, '20261130103100Z');
  const parsedTsa = parseRfc3161ResponseDer(tsaTokenB64);
  assert.equal(parsedTsa.validDer, true);
  assert.equal(parsedTsa.granted, true);
  assert.equal(parsedTsa.embeddedDigestSha256, unsignedReceipt.chainHash);
  assert.equal(parsedTsa.genTime, '2026-11-30T10:31:00Z');

  const stampedReceipt = await signNotaryReceipt({
    receiptId: 'rcpt_01',
    orgId: 'org_acme',
    evaluation: prEv,
    logIndex: 1,
    prevChainHash: AUDIT_GENESIS_HASH,
    issuedAt,
    privateKeyJwk: kp.privateKeyJwk,
    keyId: kp.keyId,
    tsaUrl: 'https://freetsa.org/tsr',
    rfc3161TokenBase64: tsaTokenB64,
  });

  const pubKeyWithKid = { ...kp.publicKeyJwk, kid: kp.keyId };
  const verified = await verifyNotaryReceipt(stampedReceipt, pubKeyWithKid);
  assert.equal(verified.valid, true);
  assert.equal(verified.signatureValid, true);
  assert.equal(verified.chainHashValid, true);
  assert.equal(verified.rfc3161Checked, true);
  assert.equal(verified.rfc3161Valid, true);

  // Tampering fails closed
  const tampered = {
    ...stampedReceipt,
    payload: {
      ...stampedReceipt.payload,
      evaluation: { ...stampedReceipt.payload.evaluation, sodCompliant: false },
    },
  };
  const badVerify = await verifyNotaryReceipt(tampered, pubKeyWithKid);
  assert.equal(badVerify.valid, false);

  // Wrong TSA imprint fails verification
  const wrongImprintCheck = verifyRfc3161ResponseAgainstDigest(tsaTokenB64, '0'.repeat(64));
  assert.equal(wrongImprintCheck.valid, false);
});

test('Deterministic random sampling, 6-artifact RFC-8785 Evidence Binder & Vanta/Drata exports', async () => {
  const keys = ['acme/api#1', 'acme/api#2', 'acme/api#3', 'acme/api#4', 'acme/api#5'];
  const s1 = drawDeterministicPrSample({ prKeys: keys, sampleSize: 3, seed: 'audit-2026-q4' });
  const s2 = drawDeterministicPrSample({ prKeys: [...keys].reverse(), sampleSize: 3, seed: 'audit-2026-q4' });
  assert.deepEqual(s1.sampledPrKeys, s2.sampledPrKeys);
  assert.equal(s1.actualSize, 3);

  assert.equal(escapeCsvCell('=HYPERLINK("https://evil.example")'), `"'=HYPERLINK(""https://evil.example"")"`);

  const kp = await generateEd25519KeyPair('binder-key');
  const report = await evaluateRepositoryAudit('acme/api', [
    {
      repository: 'acme/api',
      prNumber: 42,
      baseBranch: 'main',
      headBranch: 'claude/pr-42',
      headSha: 'a'.repeat(40),
      state: 'merged',
      prAuthor: 'claude-code-action[bot]',
      openedAt: '2026-11-28T10:00:00Z',
      mergedAt: '2026-11-28T10:15:00Z',
      mergedBy: 'alice',
      reviews: [{ reviewer: 'alice', state: 'APPROVED', submittedAt: '2026-11-28T10:10:00Z', commitId: 'a'.repeat(40) }],
      commits: [{ sha: 'a'.repeat(40) }],
      workflowRuns: [{ id: 1, triggeringActor: 'alice', headBranch: 'claude/pr-42', createdAt: '2026-11-28T09:59:00Z' }],
    },
  ]);

  const binder = await buildEvidenceBinderPackage({
    binderId: 'bnd_01',
    orgId: 'org_acme',
    report,
    sampleSize: 1,
    seed: 'seed-123',
    privateKeyJwk: kp.privateKeyJwk,
    keyId: kp.keyId,
  });

  assert.equal(binder.artifacts.length, 6);
  const fileMap = new Map(binder.artifacts.map((a) => [a.filename, a.content]));
  const verifyOk = await verifyEvidenceBinderPackage({
    manifest: binder.manifest,
    files: fileMap,
    publicKeyJwk: kp.publicKeyJwk,
  });
  assert.equal(verifyOk.valid, true);

  // Tamper one artifact -> fails verification
  fileMap.set('mergenotary-findings.csv', 'tampered');
  const verifyBad = await verifyEvidenceBinderPackage({
    manifest: binder.manifest,
    files: fileMap,
    publicKeyJwk: kp.publicKeyJwk,
  });
  assert.equal(verifyBad.valid, false);
  assert.ok(verifyBad.reasons.includes('ARTIFACT_HASH_MISMATCH:mergenotary-findings.csv'));

  // Stripping signatureB64Url when publicKeyJwk is provided MUST fail closed (MISSING_SIGNATURE)
  const cleanMap = new Map(binder.artifacts.map((a) => [a.filename, a.content]));
  const { signatureB64Url: _stripped, ...unsignedManifest } = binder.manifest;
  const verifyStripped = await verifyEvidenceBinderPackage({
    manifest: unsignedManifest,
    files: cleanMap,
    publicKeyJwk: kp.publicKeyJwk,
  });
  assert.equal(verifyStripped.valid, false);
  assert.ok(verifyStripped.reasons.includes('MISSING_SIGNATURE'));

  const vanta = buildVantaCustomTestPayload({
    externalId: binder.manifest.binderId,
    orgId: 'org_acme',
    report,
    binderChainSha256: binder.manifest.binderChainSha256,
    signatureB64Url: binder.manifest.signatureB64Url!,
    keyId: kp.keyId,
  });
  assert.equal(vanta.passing, false);
  assert.equal(vanta.metrics.deterministicViolations, 1);

  const drata = buildDrataCustomEvidencePayload({
    evidenceId: binder.manifest.binderId,
    tenantOrgId: 'org_acme',
    report,
    attestationDigestSha256: binder.manifest.binderChainSha256,
    signatureB64Url: binder.manifest.signatureB64Url!,
    keyId: kp.keyId,
  });
  assert.equal(drata.complianceStatus, 'NON_COMPLIANT');
});

test('Security regressions: pull_request_review run does not hijack triggerActor, re-review clears MN-SOD-004, self-signed digest stays self_attested', async () => {
  // 1. C1 regression: MergeNotary's own pull_request_review run by independent reviewer `bob`
  //    MUST NOT overwrite original `issue_comment` trigger actor `alice` (no false MN-SOD-001).
  const ev = await evaluatePullRequestSod({
    repository: 'acme/app',
    prNumber: 101,
    baseBranch: 'main',
    headBranch: 'claude/fix-101',
    headSha: 'a'.repeat(40),
    state: 'open',
    prAuthor: 'claude-code-action[bot]',
    openedAt: '2026-11-30T10:00:00Z',
    reviews: [{ reviewer: 'bob', state: 'APPROVED', submittedAt: '2026-11-30T10:05:00Z', commitId: 'a'.repeat(40) }],
    commits: [{ sha: 'a'.repeat(40) }],
    workflowRuns: [
      { id: 1, name: 'Claude Code', event: 'issue_comment', triggeringActor: 'alice', headBranch: 'claude/fix-101', headSha: 'a'.repeat(40), createdAt: '2026-11-30T09:58:00Z' },
      { id: 2, name: 'MergeNotary AI-PR SoD Gate', event: 'pull_request_review', triggeringActor: 'bob', headBranch: 'claude/fix-101', headSha: 'a'.repeat(40), createdAt: '2026-11-30T10:05:05Z' },
    ],
  });
  assert.equal(ev.triggerActor, 'alice');
  assert.equal(ev.verdict, 'pass');
  assert.equal(ev.sodCompliant, true);

  // 2. H5 regression: independent re-approval at new headSha after force-push clears MN-SOD-004
  const reReviewed = await evaluatePullRequestSod({
    repository: 'acme/app',
    prNumber: 102,
    baseBranch: 'main',
    headBranch: 'claude/fix-102',
    headSha: 'b'.repeat(40),
    state: 'merged',
    prAuthor: 'claude-code-action[bot]',
    openedAt: '2026-11-30T10:00:00Z',
    mergedAt: '2026-11-30T10:30:00Z',
    mergedBy: 'carol',
    reviews: [
      { reviewer: 'bob', state: 'APPROVED', submittedAt: '2026-11-30T10:05:00Z', commitId: 'a'.repeat(40) },
      { reviewer: 'carol', state: 'APPROVED', submittedAt: '2026-11-30T10:25:00Z', commitId: 'b'.repeat(40) },
    ],
    commits: [{ sha: 'b'.repeat(40) }],
    timelineEvents: [{ event: 'head_ref_force_pushed', actor: 'alice', createdAt: '2026-11-30T10:15:00Z' }],
    workflowRuns: [{ id: 1, name: 'Claude Code', event: 'issue_comment', triggeringActor: 'alice', headBranch: 'claude/fix-102', createdAt: '2026-11-30T09:59:00Z' }],
  });
  assert.equal(reReviewed.postApprovalForcePushDetected, false);
  assert.equal(reReviewed.verdict, 'pass');

  // 3. H4 regression: self-signed embedded publicKeyJwk MUST stay self_attested (never corroborated) unless trusted keyMap is supplied
  const kp = await generateEd25519KeyPair('untrusted-local');
  const digest = await createSignedSessionDigest({
    digestId: 'msd_self_signed',
    repository: 'acme/app',
    operatorId: 'alice',
    agentTool: 'claude-code',
    model: 'claude-sonnet-4-6',
    promptSha256: '1'.repeat(64),
    diffSha256: '2'.repeat(64),
    commitSha: 'c'.repeat(40),
    privateKeyJwk: kp.privateKeyJwk,
    publicKeyJwk: kp.publicKeyJwk,
    keyId: kp.keyId,
  });
  const untrustedEv = await evaluatePullRequestSod({
    repository: 'acme/app',
    prNumber: 103,
    baseBranch: 'main',
    headBranch: 'feat/local',
    headSha: 'c'.repeat(40),
    state: 'merged',
    prAuthor: 'alice',
    openedAt: '2026-11-30T10:00:00Z',
    mergedAt: '2026-11-30T10:10:00Z',
    mergedBy: 'bob',
    reviews: [{ reviewer: 'bob', state: 'APPROVED', submittedAt: '2026-11-30T10:08:00Z', commitId: 'c'.repeat(40) }],
    commits: [{ sha: 'c'.repeat(40) }],
    sessionDigests: [digest],
  });
  assert.equal(untrustedEv.confidence, 'self_attested');

  const trustedKeys = new Map<string, JsonWebKey>([[kp.keyId, kp.publicKeyJwk]]);
  const trustedEv = await evaluatePullRequestSod(
    {
      repository: 'acme/app',
      prNumber: 103,
      baseBranch: 'main',
      headBranch: 'feat/local',
      headSha: 'c'.repeat(40),
      state: 'merged',
      prAuthor: 'alice',
      openedAt: '2026-11-30T10:00:00Z',
      mergedAt: '2026-11-30T10:10:00Z',
      mergedBy: 'bob',
      reviews: [{ reviewer: 'bob', state: 'APPROVED', submittedAt: '2026-11-30T10:08:00Z', commitId: 'c'.repeat(40) }],
      commits: [{ sha: 'c'.repeat(40) }],
      sessionDigests: [digest],
    },
    { sessionDigestPublicKeys: trustedKeys },
  );
  assert.equal(trustedEv.confidence, 'corroborated');
});
