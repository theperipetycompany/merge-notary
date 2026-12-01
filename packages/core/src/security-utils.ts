/**
 * Shared Zero-Dependency Security Utilities for MergeNotary (`core`, `cli`, `action`, `worker`).
 * - `validateOutboundUrl`: Strict HTTPS + SSRF guard (with optional localhost opt-in for local CLI dev)
 * - `assertNoPrototypePollution`: Bounded-depth, cycle-safe prototype pollution guard
 * - `sanitizeMarkdownInline`: Neutralizes HTML/backticks/link injection in Markdown reports
 * - `escapeCsvCell` / `generateCsvExport`: RFC-4180 + OWASP CSV formula injection protection
 * - `readBoundedStream`: Streaming byte-capped reader
 */

export class SsrfBlockedError extends Error {
  readonly statusCode = 400;
  readonly code = 'SSRF_URL_BLOCKED';

  constructor(reason: string) {
    super(`Outbound URL blocked by SSRF policy: ${reason}`);
    this.name = 'SsrfBlockedError';
  }
}

export interface OutboundUrlOptions {
  readonly allowInsecureLocalhost?: boolean;
  readonly allowedHosts?: readonly string[];
  readonly allowedPorts?: readonly string[];
}

const BLOCKED_HOSTNAMES = new Set<string>([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);

const BLOCKED_SUFFIXES: readonly string[] = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
  '.lan',
];

function isBlockedIpv4Int(ip: number): boolean {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  const c = (ip >>> 8) & 0xff;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

function tryParseNumericIpv4(host: string): { readonly isNumericLike: boolean; readonly ip: number | null } {
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) return { isNumericLike: false, ip: null };
  const parsedParts: number[] = [];
  for (const part of parts) {
    if (part.length === 0) return { isNumericLike: false, ip: null };
    let val: number;
    if (/^0x[0-9a-f]+$/i.test(part)) val = Number.parseInt(part.slice(2), 16);
    else if (/^0[0-7]+$/.test(part)) val = Number.parseInt(part, 8);
    else if (/^[0-9]+$/.test(part)) val = Number.parseInt(part, 10);
    else return { isNumericLike: false, ip: null };
    if (!Number.isFinite(val) || val < 0) return { isNumericLike: true, ip: null };
    parsedParts.push(val);
  }
  if (parts.length === 1) {
    const n = parsedParts[0]!;
    return n > 0xffffffff ? { isNumericLike: true, ip: null } : { isNumericLike: true, ip: n >>> 0 };
  }
  let ip = 0;
  for (let i = 0; i < parsedParts.length - 1; i++) {
    const octet = parsedParts[i]!;
    if (octet > 255) return { isNumericLike: true, ip: null };
    ip = (ip << 8) | octet;
  }
  const last = parsedParts[parsedParts.length - 1]!;
  const rem = 5 - parsedParts.length;
  const maxLast = rem === 1 ? 0xff : rem === 2 ? 0xffff : 0xffffff;
  if (last > maxLast) return { isNumericLike: true, ip: null };
  return { isNumericLike: true, ip: ((ip << (rem * 8)) | last) >>> 0 };
}

function expandIpv6Groups(rawHost: string): number[] | null {
  let host = rawHost.toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (host.includes('%') || !host.includes(':')) return null;

  const lastColon = host.lastIndexOf(':');
  const tail = host.slice(lastColon + 1);
  if (tail.includes('.')) {
    const ipv4 = tryParseNumericIpv4(tail);
    if (!ipv4.isNumericLike || ipv4.ip === null) return null;
    host = `${host.slice(0, lastColon + 1)}${((ipv4.ip >>> 16) & 0xffff).toString(16)}:${(ipv4.ip & 0xffff).toString(16)}`;
  }

  const halves = host.split('::');
  if (halves.length > 2) return null;
  const parseSide = (side: string): number[] | null => {
    if (side === '') return [];
    const out: number[] = [];
    for (const tok of side.split(':')) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      out.push(Number.parseInt(tok, 16));
    }
    return out;
  };
  const left = parseSide(halves[0] ?? '');
  const right = halves.length === 2 ? parseSide(halves[1] ?? '') : [];
  if (!left || !right) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const missing = 8 - (left.length + right.length);
  return missing < 0 ? null : [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isBlockedIpv6(rawHost: string): boolean {
  if (rawHost.includes('%')) return true;
  const groups = expandIpv6Groups(rawHost);
  if (!groups || groups.length !== 8) return true;
  const [g0, g1, g2] = groups as [number, number, number, number, number, number, number, number];
  if ((g0 & 0xe000) !== 0x2000) return true;
  if (g0 === 0x2001 && g1 === 0x0000) return true;
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0x0000) return true;
  if (g0 === 0x2001 && ((g1 & 0xfff0) === 0x0010 || (g1 & 0xfff0) === 0x0020)) return true;
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  if (g0 === 0x2002) return true;
  if (g0 === 0x3fff && (g1 & 0xf000) === 0x0000) return true;
  return false;
}

function isExactLoopbackHost(normalizedHost: string, rawHostLower: string): boolean {
  return (
    (normalizedHost === 'localhost' && rawHostLower === 'localhost') ||
    (normalizedHost === '127.0.0.1' && rawHostLower === '127.0.0.1') ||
    ((normalizedHost === '[::1]' || normalizedHost === '::1') &&
      (rawHostLower === '[::1]' || rawHostLower === '::1'))
  );
}

export function validateOutboundUrl(rawUrl: string, options?: OutboundUrlOptions): URL {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw new SsrfBlockedError('URL must be a non-empty string');
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length > 2048 || /[\u0000-\u001F\u007F]/.test(trimmed)) {
    throw new SsrfBlockedError('URL contains control characters or exceeds max length');
  }
  if (trimmed.includes('\\')) throw new SsrfBlockedError('URL must not contain backslashes');

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#\\]+)/.exec(trimmed);
  if (!schemeMatch) throw new SsrfBlockedError('URL must use explicit https:// origin syntax');
  const rawScheme = (schemeMatch[1] ?? '').toLowerCase();
  const rawAuthority = schemeMatch[2] ?? '';
  if (rawAuthority.includes('@')) throw new SsrfBlockedError('URL credentials are forbidden');

  const rawHostNoPort = rawAuthority.startsWith('[')
    ? rawAuthority.replace(/\]:\d*$/, ']')
    : rawAuthority.replace(/:\d*$/, '');

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SsrfBlockedError('Malformed URL');
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new SsrfBlockedError('URL credentials are forbidden');
  }

  const normalizedHost = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  const rawHostLower = rawHostNoPort.toLowerCase().replace(/\.+$/, '');
  if (!normalizedHost || normalizedHost.includes('..') || rawHostLower.includes('..')) {
    throw new SsrfBlockedError('Invalid hostname');
  }

  const allowLoopback =
    options?.allowInsecureLocalhost === true && isExactLoopbackHost(normalizedHost, rawHostLower);

  if (rawScheme === 'http' || parsed.protocol === 'http:') {
    if (!allowLoopback) throw new SsrfBlockedError('scheme "http:" is forbidden (https: required)');
  } else if (rawScheme !== 'https' || parsed.protocol !== 'https:') {
    throw new SsrfBlockedError(`scheme "${rawScheme}:" is forbidden (https: required)`);
  }

  if (!allowLoopback) {
    const allowedPorts = options?.allowedPorts ?? ['', '443'];
    if (!allowedPorts.includes(parsed.port)) {
      throw new SsrfBlockedError(`non-standard port "${parsed.port}" is forbidden`);
    }
    if (BLOCKED_HOSTNAMES.has(normalizedHost) || BLOCKED_HOSTNAMES.has(rawHostLower)) {
      throw new SsrfBlockedError(`hostname "${normalizedHost}" is blocked`);
    }
    for (const suffix of BLOCKED_SUFFIXES) {
      if (normalizedHost.endsWith(suffix) || rawHostLower.endsWith(suffix)) {
        throw new SsrfBlockedError(`internal domain suffix "${suffix}" is blocked`);
      }
    }
    const isIpv6 = normalizedHost.includes(':') || rawHostLower.includes(':') || rawHostLower.startsWith('[');
    if (isIpv6 && (isBlockedIpv6(normalizedHost) || isBlockedIpv6(rawHostLower))) {
      throw new SsrfBlockedError(`IPv6 address "${normalizedHost}" is in a blocked range`);
    }
    const rawIpv4 = tryParseNumericIpv4(rawHostLower);
    if (rawIpv4.isNumericLike) {
      const isStandardQuad = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(rawHostLower);
      if (!isStandardQuad || rawIpv4.ip === null || isBlockedIpv4Int(rawIpv4.ip)) {
        throw new SsrfBlockedError(`IPv4 address "${rawHostLower}" is blocked`);
      }
    }
    const parsedIpv4 = tryParseNumericIpv4(normalizedHost);
    if (parsedIpv4.isNumericLike && (parsedIpv4.ip === null || isBlockedIpv4Int(parsedIpv4.ip))) {
      throw new SsrfBlockedError(`IPv4 address "${normalizedHost}" is blocked`);
    }
    if (!isIpv6 && !rawIpv4.isNumericLike && !parsedIpv4.isNumericLike && !normalizedHost.includes('.')) {
      throw new SsrfBlockedError(`single-label hostname "${normalizedHost}" is forbidden`);
    }
  }

  if (options?.allowedHosts && options.allowedHosts.length > 0) {
    const allowed = options.allowedHosts.some((rawPattern) => {
      const pattern = rawPattern.trim().toLowerCase().replace(/\.+$/, '');
      if (pattern.startsWith('*.')) {
        const suffix = pattern.slice(1);
        return normalizedHost.endsWith(suffix) && normalizedHost.length > suffix.length;
      }
      return normalizedHost === pattern;
    });
    if (!allowed) throw new SsrfBlockedError(`host "${normalizedHost}" is not in allowedHosts`);
  }

  if (parsed.hostname !== normalizedHost && !normalizedHost.includes(':')) {
    parsed.hostname = normalizedHost;
  }
  return parsed;
}

// ---------------------------------------------------------------------------
// Prototype Pollution Guard
// ---------------------------------------------------------------------------

export class PrototypePollutionError extends Error {
  readonly statusCode = 400;
  readonly code = 'PROTOTYPE_POLLUTION_REJECTED';
  readonly path: string;

  constructor(message: string, path: string) {
    super(message);
    this.name = 'PrototypePollutionError';
    this.path = path;
  }
}

const FORBIDDEN_PROTO_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

export function assertNoPrototypePollution(
  value: unknown,
  options?: { readonly maxDepth?: number; readonly maxNodes?: number },
): void {
  const maxDepth = options?.maxDepth ?? 32;
  const maxNodes = options?.maxNodes ?? 50_000;
  const visited = new WeakSet<object>();
  let nodes = 0;

  function walk(val: unknown, path: string, depth: number): void {
    nodes += 1;
    if (nodes > maxNodes) throw new PrototypePollutionError(`Payload exceeded max nodes (${maxNodes})`, path);
    if (depth > maxDepth) throw new PrototypePollutionError(`Payload exceeded max depth (${maxDepth})`, path);
    if (val === null || typeof val !== 'object') return;
    if (visited.has(val)) return;
    visited.add(val);

    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) walk(val[i], `${path}[${i}]`, depth + 1);
      return;
    }
    const record = val as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      if (FORBIDDEN_PROTO_KEYS.has(key)) {
        throw new PrototypePollutionError(`Forbidden key "${key}" rejected at ${path}`, path);
      }
      walk(record[key], `${path}.${key}`, depth + 1);
    }
  }

  walk(value, '$', 0);
}

// ---------------------------------------------------------------------------
// Markdown & OWASP Formula-Safe RFC-4180 CSV Sanitizers
// ---------------------------------------------------------------------------

export function sanitizeMarkdownInline(text: string): string {
  return String(text)
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .replace(/[`<>]/g, '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .trim();
}

export function escapeCsvCell(raw: string | number | boolean | null | undefined): string {
  if (raw === null || raw === undefined) return '';
  let s = String(raw).replace(/\r\n/g, ' ').replace(/[\r\n\u0000]/g, ' ');
  // OWASP CSV Formula Injection neutralization
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (s.includes('"') || s.includes(',')) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export interface CsvColumn<T> {
  readonly header: string;
  readonly getValue: (row: T) => string | number | boolean | null | undefined;
}

export function generateCsvExport<T>(
  columns: readonly CsvColumn<T>[],
  rows: readonly T[],
): { readonly content: string; readonly rowCount: number } {
  const headerLine = columns.map((c) => escapeCsvCell(c.header)).join(',');
  const dataLines = rows.map((row) => columns.map((c) => escapeCsvCell(c.getValue(row))).join(','));
  return {
    content: `${[headerLine, ...dataLines].join('\n')}\n`,
    rowCount: rows.length,
  };
}

// ---------------------------------------------------------------------------
// Bounded Streaming Reader
// ---------------------------------------------------------------------------

const MAX_STREAM_CHUNKS = 16_384;

export async function readBoundedStream(
  stream: ReadableStream<Uint8Array>,
  maxBytes = 524_288,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!Number.isInteger(maxBytes) || maxBytes < 0) {
    throw new RangeError('maxBytes must be a non-negative integer');
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let chunkCount = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunkCount += 1;
      if (chunkCount > MAX_STREAM_CHUNKS) {
        await reader.cancel('Stream exceeded chunk cap').catch(() => undefined);
        throw new RangeError(`Stream exceeded max chunk count (${MAX_STREAM_CHUNKS})`);
      }
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('Stream exceeded byte cap').catch(() => undefined);
        throw new RangeError(`Stream exceeded max size (${maxBytes} bytes)`);
      }
      const copy = new Uint8Array(new ArrayBuffer(value.byteLength));
      copy.set(value);
      chunks.push(copy);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
  const merged = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}
