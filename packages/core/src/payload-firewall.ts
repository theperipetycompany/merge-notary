/**
 * Zero-Secret, Zero-Source-Code, Zero-Prompt & Zero-PII HTTP 422 Payload Firewall.
 *
 * SECURITY INVARIANT (INV-2):
 * 1. Linear-time regexes only (no nested quantifiers, O(N) scan bounded by strict limits).
 * 2. Rejects BOTH raw credentials (`RawSecretDetectedError`, HTTP 422) AND customer source code,
 *    git diffs, raw prompts, raw PR/issue/comment bodies, and plaintext emails
 *    (`CustomerPayloadRejectedError`, HTTP 422).
 * 3. Fail-closed limits (`SecretScanLimitError`, HTTP 413) on oversized strings, deep graphs, or node blowup.
 */

export interface FirewallDetection {
  readonly kind: 'secret' | 'source_code' | 'raw_diff' | 'raw_prompt' | 'pii_email' | 'forbidden_field';
  readonly ruleId: string;
  readonly path: string;
  readonly length: number;
  readonly preview: string;
}

export interface FirewallScanOptions {
  readonly maxDepth?: number;
  readonly maxNodes?: number;
  readonly maxStringLength?: number;
  readonly maxDetections?: number;
  readonly strictLimits?: boolean;
  /** When false, skips email PII check (used only for billing/contact endpoints that explicitly require contact email). */
  readonly rejectEmails?: boolean;
}

const DEFAULT_OPTIONS: Required<FirewallScanOptions> = {
  maxDepth: 32,
  maxNodes: 50_000,
  maxStringLength: 1_048_576, // 1 MiB
  maxDetections: 100,
  strictLimits: true,
  rejectEmails: true,
};

export class RawSecretDetectedError extends Error {
  readonly statusCode = 422;
  readonly code = 'RAW_SECRET_REJECTED';
  readonly detections: readonly FirewallDetection[];

  constructor(detections: readonly FirewallDetection[], context?: string) {
    const summary = detections
      .slice(0, 5)
      .map((d) => `${d.ruleId} at ${d.path}`)
      .join(', ');
    const prefix = context ? `${context}: ` : '';
    super(
      `${prefix}Raw secret material detected and rejected (${detections.length} match${detections.length === 1 ? '' : 'es'}: ${summary})`,
    );
    this.name = 'RawSecretDetectedError';
    this.detections = detections;
  }
}

export class CustomerPayloadRejectedError extends Error {
  readonly statusCode = 422;
  readonly code = 'CUSTOMER_PAYLOAD_REJECTED';
  readonly detections: readonly FirewallDetection[];

  constructor(detections: readonly FirewallDetection[], context?: string) {
    const summary = detections
      .slice(0, 5)
      .map((d) => `${d.ruleId} at ${d.path}`)
      .join(', ');
    const prefix = context ? `${context}: ` : '';
    super(
      `${prefix}Zero-code / zero-PII firewall rejected customer source code, diff, prompt, or email (${detections.length} match${detections.length === 1 ? '' : 'es'}: ${summary})`,
    );
    this.name = 'CustomerPayloadRejectedError';
    this.detections = detections;
  }
}

export class SecretScanLimitError extends Error {
  readonly statusCode = 413;
  readonly code = 'PAYLOAD_SCAN_LIMIT_EXCEEDED';
  readonly limitKind: 'maxStringLength' | 'maxDepth' | 'maxNodes';
  readonly path: string;

  constructor(limitKind: 'maxStringLength' | 'maxDepth' | 'maxNodes', path: string, limit: number) {
    super(`Zero-payload firewall fail-closed: payload exceeded ${limitKind} (${limit}) at ${path}`);
    this.name = 'SecretScanLimitError';
    this.limitKind = limitKind;
    this.path = path;
  }
}

interface SecretRule {
  readonly ruleId: string;
  readonly pattern: RegExp;
  readonly safePrefixLen: number;
  readonly secretGroup?: number;
  readonly filter?: (matched: string) => boolean;
}

function isMixedCaseAlnumSecret(token: string): boolean {
  const body = token.startsWith('sk-') ? token.slice(3) : token;
  if (/^[0-9a-fA-F]+$/.test(body)) return false;
  return /[a-z]/.test(body) && /[A-Z]/.test(body) && /[0-9]/.test(body);
}

const SECRET_RULES: readonly SecretRule[] = [
  {
    ruleId: 'pem_private_key',
    pattern: /-----BEGIN (?:[A-Za-z0-9 ]{0,40}PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/gi,
    safePrefixLen: 15,
  },
  {
    ruleId: 'mergenotary_api_key',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(mn_(?:live|test)_[A-Za-z0-9_-]{16,255})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 8,
    secretGroup: 1,
  },
  {
    ruleId: 'github_pat_fine_grained',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])/g,
    safePrefixLen: 11,
    secretGroup: 1,
  },
  {
    ruleId: 'github_pat_classic',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{20,255})(?![A-Za-z0-9])/g,
    safePrefixLen: 4,
    secretGroup: 1,
  },
  {
    ruleId: 'aws_access_key_id',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])((?:AKIA|ASIA)[A-Z0-9]{16})(?![A-Za-z0-9])/g,
    safePrefixLen: 4,
    secretGroup: 1,
  },
  {
    ruleId: 'aws_secret_access_key',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(?:aws[-_]?secret[-_]?(?:access[-_]?)?key|secret[-_]?access[-_]?key|secretaccesskey)[\s:=\x22\x27\\]{1,12}([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    safePrefixLen: 0,
    secretGroup: 1,
  },
  {
    ruleId: 'stripe_secret_key',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255})(?![A-Za-z0-9])/g,
    safePrefixLen: 8,
    secretGroup: 1,
  },
  {
    ruleId: 'webhook_signing_secret',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(whsec_[A-Za-z0-9+/=_-]{16,255})(?![A-Za-z0-9+/=_-])/g,
    safePrefixLen: 6,
    secretGroup: 1,
  },
  {
    ruleId: 'anthropic_api_key',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(sk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{20,255})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 7,
    secretGroup: 1,
  },
  {
    ruleId: 'openai_api_key',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,255})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 8,
    secretGroup: 1,
  },
  {
    ruleId: 'openai_legacy_key',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(sk-[A-Za-z0-9]{48})(?![A-Za-z0-9])/g,
    safePrefixLen: 3,
    secretGroup: 1,
    filter: isMixedCaseAlnumSecret,
  },
  {
    ruleId: 'google_api_key',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 4,
    secretGroup: 1,
  },
  {
    ruleId: 'npm_or_slack_token',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])((?:npm_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,255}))(?![A-Za-z0-9_-])/g,
    safePrefixLen: 5,
    secretGroup: 1,
  },
  {
    ruleId: 'bearer_or_raw_jwt',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])((?:Bearer[ \t]{1,4})?eyJ[A-Za-z0-9_-]{10,512}\.eyJ[A-Za-z0-9_-]{10,8192}\.[A-Za-z0-9_-]{16,1024})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 6,
    secretGroup: 1,
  },
  {
    ruleId: 'authorization_header_credential',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])Authorization[ \t]{0,4}:[ \t]{0,4}(?:Bearer|Basic|Token)[ \t]{1,4}([A-Za-z0-9._~+/=-]{16,8192})/gi,
    safePrefixLen: 0,
    secretGroup: 1,
  },
];

const FORBIDDEN_SECRET_FIELD_NAMES = new Set<string>([
  'rawsecret',
  'secretvalue',
  'privatekey',
  'privatekeypem',
  'privatekeyjwk',
  'awssecretaccesskey',
  'secretaccesskey',
  'cloudflareapitoken',
  'cfapitoken',
  'cftoken',
  'accesstoken',
  'refreshtoken',
  'clientsecret',
  'apikey',
  'xapikey',
  'bearertoken',
  'password',
  'passwd',
  'ghpat',
  'githubpat',
  'githubtoken',
  'stripesecretkey',
  'openaiapikey',
  'anthropicapikey',
  'webhooksecret',
  'npmtoken',
  'pypitoken',
  'slacktoken',
]);

/**
 * Normalized field names that carry customer source code, diffs, prompts, or raw PII
 * and MUST NEVER enter MergeNotary's hosted control plane (HTTP 422).
 */
const FORBIDDEN_CUSTOMER_PAYLOAD_FIELDS = new Set<string>([
  'sourcecode',
  'filecontent',
  'filecontents',
  'rawdiff',
  'diff',
  'patch',
  'rawpatch',
  'unifieddiff',
  'hunk',
  'hunks',
  'prompt',
  'rawprompt',
  'prompttext',
  'systemprompt',
  'userprompt',
  'conversation',
  'transcript',
  'messages',
  'prbody',
  'prdescription',
  'commitmessage',
  'rawcommitmessage',
  'issuebody',
  'commentbody',
  'codesnippet',
  'snippet',
  'blobs',
  'rawfiles',
  'email',
  'useremail',
  'authoremail',
  'committeremail',
]);

const AUTH_SCHEME_VALUE_RE = /^[ \t]*(?:Bearer|Basic|Token)[ \t]{1,4}[A-Za-z0-9._~+/=-]{8,8192}[ \t]*$/i;
const GITHUB_SECRET_REF_RE = /^\$\{\{[ \t]*secrets\.[A-Za-z0-9_]{1,80}[ \t]*\}\}$/;
const ENV_VAR_REF_RE = /^\$(?:[A-Z_][A-Z0-9_]{0,79}|\{[A-Z_][A-Z0-9_]{0,79}\})$/;

const DIFF_CONTENT_RE = /(?:^|\r?\n)(?:diff --git a\/[^\r\n]+ b\/[^\r\n]+|@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@|\+\+\+ b\/[^\r\n]+|--- a\/[^\r\n]+)/;
const FENCED_CODE_OPEN_RE = /```[a-zA-Z0-9_+#.-]{0,24}\r?\n/;
const MULTILINE_CODE_RE = /(?:^|\r?\n)[ \t]{0,8}(?:export\s+(?:async\s+)?(?:function|const|class|interface|type)\s+|import\s+[\w*{][^;\r\n]{1,120}\s+from\s+['"]|def\s+[a-zA-Z_]\w*\s*\(|func\s+[a-zA-Z_]\w*\s*\()/;
const EMAIL_RE = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,24}/;

function hasFencedCodeBlock(text: string): boolean {
  const m = FENCED_CODE_OPEN_RE.exec(text);
  if (!m) return false;
  const openEnd = m.index + m[0].length;
  return text.indexOf('```', openEnd) !== -1;
}

function normalizeFieldName(key: string): string {
  return key.toLowerCase().replace(/[-_.\s/]+/g, '');
}

function isSafeRedacted(value: string): boolean {
  const t = value.trim();
  if (t.length === 0) return true;
  if (t === '[REDACTED]' || /^\[REDACTED:[a-z0-9_]+\]$/i.test(t)) return true;
  if (GITHUB_SECRET_REF_RE.test(t) || ENV_VAR_REF_RE.test(t)) return true;
  return false;
}

function isJwkPrivateKeyObject(value: unknown): boolean {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return false;
  const rec = value as Record<string, unknown>;
  if (rec['kty'] !== 'OKP' && rec['kty'] !== 'RSA' && rec['kty'] !== 'EC' && rec['kty'] !== 'oct') {
    return false;
  }
  const hasD = typeof rec['d'] === 'string' && rec['d'].trim().length > 0 && !isSafeRedacted(rec['d']);
  const hasK = typeof rec['k'] === 'string' && rec['k'].trim().length > 0 && !isSafeRedacted(rec['k']);
  return hasD || hasK;
}

function makeSafePreview(matched: string, safePrefixLen: number): string {
  if (safePrefixLen <= 0) return '***[redacted]';
  return `${matched.slice(0, Math.min(safePrefixLen, matched.length))}***[redacted]`;
}

interface MatchSpan {
  readonly start: number;
  readonly end: number;
  readonly priority: number;
  readonly ruleId: string;
  readonly matched: string;
  readonly safePrefixLen: number;
}

function findStringSecretSpans(text: string, maxLength: number, maxMatches = Infinity): MatchSpan[] {
  const bounded = text.length > maxLength ? text.slice(0, maxLength) : text;
  const rawSpans: MatchSpan[] = [];
  const cap = Number.isFinite(maxMatches) ? Math.max(1, maxMatches) : Infinity;

  for (let rIdx = 0; rIdx < SECRET_RULES.length; rIdx++) {
    const rule = SECRET_RULES[rIdx]!;
    rule.pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    let count = 0;

    while ((match = rule.pattern.exec(bounded)) !== null) {
      const fullMatch = match[0] ?? '';
      if (fullMatch.length === 0) {
        rule.pattern.lastIndex += 1;
        continue;
      }
      let start = match.index;
      let end = start + fullMatch.length;
      let matched = fullMatch;

      if (rule.secretGroup !== undefined) {
        const captured = match[rule.secretGroup];
        if (!captured || isSafeRedacted(captured)) continue;
        const offset = fullMatch.lastIndexOf(captured);
        if (offset >= 0) {
          start = match.index + offset;
          end = start + captured.length;
          matched = captured;
        }
      }

      if (rule.filter && !rule.filter(matched)) continue;

      rawSpans.push({
        start,
        end,
        priority: rIdx,
        ruleId: rule.ruleId,
        matched,
        safePrefixLen: rule.safePrefixLen,
      });
      count += 1;
      if (count >= cap) break;
    }
    if (rawSpans.length >= cap * 2) break;
  }

  if (rawSpans.length <= 1) return rawSpans;
  rawSpans.sort((a, b) => a.start - b.start || b.end - a.end || a.priority - b.priority);

  const out: MatchSpan[] = [];
  let maxEnd = -1;
  for (const span of rawSpans) {
    if (span.end <= maxEnd) continue;
    out.push(span);
    maxEnd = span.end;
    if (out.length >= cap) break;
  }
  return out;
}

function redactPemBlocks(input: string): string {
  const complete = input.replace(
    /-----BEGIN ([A-Za-z0-9 ]{0,40}PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----[\s\S]{0,65536}?-----END \1-----/gi,
    '[REDACTED:pem_private_key]',
  );
  // Also redact truncated PEM private keys lacking a closing -----END line
  return complete.replace(
    /-----BEGIN (?:[A-Za-z0-9 ]{0,40}PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----(?:\r?\n[A-Za-z0-9+/=\s]{1,65536})?/gi,
    '[REDACTED:pem_private_key]',
  );
}

/**
 * Redacts all recognized raw secrets from diagnostic strings before printing to terminal/logs.
 */
export function redactSecrets(text: string): string {
  if (typeof text !== 'string' || text.length === 0) return text;
  const output = redactPemBlocks(text);
  const spans = findStringSecretSpans(output, Math.max(output.length, DEFAULT_OPTIONS.maxStringLength));
  if (spans.length === 0) return output;

  let rebuilt = '';
  let lastIndex = 0;
  for (const span of spans) {
    if (span.start < lastIndex) continue;
    rebuilt += output.slice(lastIndex, span.start);
    rebuilt += `[REDACTED:${span.ruleId}]`;
    lastIndex = span.end;
  }
  rebuilt += output.slice(lastIndex);
  return rebuilt;
}

/**
 * Scans an arbitrary parsed JSON value for raw secrets AND (optionally) customer code/diffs/prompts/emails.
 */
export function scanPayloadFirewall(
  input: unknown,
  options?: FirewallScanOptions & { readonly checkCustomerPayload?: boolean },
): { readonly secretDetections: FirewallDetection[]; readonly customerDetections: FirewallDetection[] } {
  const opts: Required<FirewallScanOptions> = {
    maxDepth: options?.maxDepth ?? DEFAULT_OPTIONS.maxDepth,
    maxNodes: options?.maxNodes ?? DEFAULT_OPTIONS.maxNodes,
    maxStringLength: options?.maxStringLength ?? DEFAULT_OPTIONS.maxStringLength,
    maxDetections: options?.maxDetections ?? DEFAULT_OPTIONS.maxDetections,
    strictLimits: options?.strictLimits ?? DEFAULT_OPTIONS.strictLimits,
    rejectEmails: options?.rejectEmails ?? DEFAULT_OPTIONS.rejectEmails,
  };
  const checkCustomer = options?.checkCustomerPayload ?? true;

  const secretDetections: FirewallDetection[] = [];
  const customerDetections: FirewallDetection[] = [];
  const seen = new WeakSet<object>();
  let visited = 0;

  function scanStringForSecrets(str: string, path: string): void {
    if (str.length > opts.maxStringLength && opts.strictLimits) {
      throw new SecretScanLimitError('maxStringLength', path, opts.maxStringLength);
    }
    if (str.length < 8) return;
    const rem = opts.maxDetections - secretDetections.length;
    if (rem <= 0) return;
    for (const span of findStringSecretSpans(str, opts.maxStringLength, rem)) {
      secretDetections.push({
        kind: 'secret',
        ruleId: span.ruleId,
        path,
        length: span.matched.length,
        preview: makeSafePreview(span.matched, span.safePrefixLen),
      });
    }
  }

  function scanStringForCustomerContent(str: string, path: string): void {
    if (!checkCustomer || customerDetections.length >= opts.maxDetections) return;
    const bounded = str.length > opts.maxStringLength ? str.slice(0, opts.maxStringLength) : str;
    if (DIFF_CONTENT_RE.test(bounded)) {
      customerDetections.push({
        kind: 'raw_diff',
        ruleId: 'unified_git_diff',
        path,
        length: str.length,
        preview: '***[diff-rejected]',
      });
      return;
    }
    if (hasFencedCodeBlock(bounded)) {
      customerDetections.push({
        kind: 'source_code',
        ruleId: 'fenced_code_block',
        path,
        length: str.length,
        preview: '***[code-rejected]',
      });
      return;
    }
    if (bounded.includes('\n') && MULTILINE_CODE_RE.test(bounded)) {
      customerDetections.push({
        kind: 'source_code',
        ruleId: 'multiline_source_code',
        path,
        length: str.length,
        preview: '***[code-rejected]',
      });
      return;
    }
    if (opts.rejectEmails && EMAIL_RE.test(bounded)) {
      customerDetections.push({
        kind: 'pii_email',
        ruleId: 'plaintext_email_address',
        path,
        length: str.length,
        preview: '***[email-rejected]',
      });
    }
  }

  function walk(val: unknown, path: string, depth: number, propKey?: string): void {
    if (secretDetections.length >= opts.maxDetections && customerDetections.length >= opts.maxDetections) {
      return;
    }
    visited += 1;
    if (visited > opts.maxNodes) {
      if (opts.strictLimits) throw new SecretScanLimitError('maxNodes', path, opts.maxNodes);
      return;
    }
    if (depth > opts.maxDepth) {
      if (opts.strictLimits) throw new SecretScanLimitError('maxDepth', path, opts.maxDepth);
      return;
    }

    if (propKey !== undefined) {
      const normKey = normalizeFieldName(propKey);

      if (FORBIDDEN_SECRET_FIELD_NAMES.has(normKey)) {
        if (typeof val === 'string') {
          const before = secretDetections.length;
          scanStringForSecrets(val, path);
          if (secretDetections.length === before && !isSafeRedacted(val)) {
            secretDetections.push({
              kind: 'secret',
              ruleId: 'forbidden_secret_field',
              path,
              length: val.length,
              preview: '***[redacted]',
            });
          }
          return;
        }
        if (val !== null && val !== undefined) {
          secretDetections.push({
            kind: 'secret',
            ruleId: 'forbidden_secret_field',
            path,
            length: 1,
            preview: '***[redacted]',
          });
          return;
        }
      }

      if (normKey === 'authorization' && typeof val === 'string') {
        const before = secretDetections.length;
        scanStringForSecrets(val, path);
        if (secretDetections.length === before && !isSafeRedacted(val) && AUTH_SCHEME_VALUE_RE.test(val)) {
          secretDetections.push({
            kind: 'secret',
            ruleId: 'authorization_header_credential',
            path,
            length: val.length,
            preview: '***[redacted]',
          });
        }
        return;
      }

      if (checkCustomer && FORBIDDEN_CUSTOMER_PAYLOAD_FIELDS.has(normKey)) {
        const nonEmpty =
          (typeof val === 'string' && val.trim().length > 0) ||
          (Array.isArray(val) && val.length > 0) ||
          (val !== null && typeof val === 'object' && Object.keys(val as Record<string, unknown>).length > 0);
        if (nonEmpty) {
          const kind =
            normKey.includes('prompt') || normKey === 'messages' || normKey === 'conversation' || normKey === 'transcript'
              ? 'raw_prompt'
              : normKey.includes('diff') || normKey.includes('patch') || normKey.includes('hunk')
                ? 'raw_diff'
                : normKey.includes('email')
                  ? 'pii_email'
                  : 'forbidden_field';
          customerDetections.push({
            kind,
            ruleId: `forbidden_customer_field:${normKey}`,
            path,
            length: typeof val === 'string' ? val.length : 1,
            preview: `***[${kind}-rejected]`,
          });
          return;
        }
      }
    }

    if (typeof val === 'string') {
      scanStringForSecrets(val, path);
      scanStringForCustomerContent(val, path);
      return;
    }

    if (val === null || typeof val !== 'object') return;
    if (seen.has(val)) return;
    seen.add(val);

    if (isJwkPrivateKeyObject(val)) {
      secretDetections.push({
        kind: 'secret',
        ruleId: 'jwk_private_key',
        path,
        length: Object.keys(val as Record<string, unknown>).length,
        preview: '***[redacted]',
      });
      return;
    }

    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) {
        walk(val[i], `${path}[${i}]`, depth + 1);
      }
      return;
    }

    const record = val as Record<string, unknown>;
    const keys = Object.keys(record);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i]!;
      scanStringForSecrets(k, `${path}.<key#${i}>`);
      scanStringForCustomerContent(k, `${path}.<key#${i}>`);
      walk(record[k], path === '$' ? `$.${k}` : `${path}.${k}`, depth + 1, k);
    }
  }

  walk(input, '$', 0);
  return { secretDetections, customerDetections };
}

export function detectRawSecrets(input: unknown, options?: FirewallScanOptions): FirewallDetection[] {
  return scanPayloadFirewall(input, { ...options, checkCustomerPayload: false }).secretDetections;
}

export function assertZeroRawSecrets(
  input: unknown,
  context?: string,
  options?: FirewallScanOptions,
): void {
  const { secretDetections } = scanPayloadFirewall(input, {
    ...options,
    strictLimits: options?.strictLimits ?? true,
    checkCustomerPayload: false,
  });
  if (secretDetections.length > 0) {
    throw new RawSecretDetectedError(secretDetections, context);
  }
}

/**
 * Enforces MergeNotary's Zero-Secret + Zero-Source-Code + Zero-Diff + Zero-Prompt + Zero-PII
 * HTTP 422 firewall before accepting or transmitting any notarization/evaluation payload.
 */
export function assertZeroCustomerPayload(
  input: unknown,
  context?: string,
  options?: FirewallScanOptions,
): void {
  const { secretDetections, customerDetections } = scanPayloadFirewall(input, {
    ...options,
    strictLimits: options?.strictLimits ?? true,
    checkCustomerPayload: true,
  });
  if (secretDetections.length > 0) {
    throw new RawSecretDetectedError(secretDetections, context);
  }
  if (customerDetections.length > 0) {
    throw new CustomerPayloadRejectedError(customerDetections, context);
  }
}
