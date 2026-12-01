/**
 * Security Headers Middleware, CSP Nonce Generation, HTML/JSON Escapers & Response Builders.
 */

import { bytesToBase64, redactSecrets } from '../../core/src/index.ts';

export type ResponseKind = 'html' | 'api' | 'svg' | 'text';

export function generateCspNonce(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToBase64(bytes);
}

export function buildCspHeader(kind: ResponseKind, nonce?: string): string {
  switch (kind) {
    case 'html': {
      const scriptDirective = nonce ? `script-src 'nonce-${nonce}' 'strict-dynamic'` : "script-src 'none'";
      return [
        "default-src 'none'",
        scriptDirective,
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "font-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'self'",
      ].join('; ');
    }
    case 'svg':
      return "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox";
    case 'api':
    case 'text':
      return "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";
  }
}

const RESERVED_EXTRA_HEADERS = new Set<string>([
  'content-type',
  'set-cookie',
  'content-security-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
  'cache-control',
]);

export function applySecurityHeaders(
  response: Response,
  options: {
    readonly kind: ResponseKind;
    readonly nonce?: string;
    readonly noStore?: boolean;
    readonly cacheControl?: string;
    readonly extraHeaders?: Readonly<Record<string, string>>;
  },
): Response {
  const headers = new Headers(response.headers);
  if (options.extraHeaders) {
    for (const [k, v] of Object.entries(options.extraHeaders)) {
      if (!RESERVED_EXTRA_HEADERS.has(k.trim().toLowerCase())) {
        headers.set(k, v);
      }
    }
  }
  headers.set('Content-Security-Policy', buildCspHeader(options.kind, options.nonce));
  headers.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');

  if (options.noStore) {
    headers.set('Cache-Control', 'no-store');
  } else if (options.kind === 'html' && options.nonce) {
    headers.set('Cache-Control', 'private, no-store');
  } else if (options.cacheControl) {
    headers.set('Cache-Control', options.cacheControl);
  } else {
    headers.set('Cache-Control', options.kind === 'api' ? 'no-store' : 'public, max-age=60');
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Readonly<Record<string, string>>,
  cacheControl?: string,
): Response {
  const base = new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
  return applySecurityHeaders(base, {
    kind: 'api',
    noStore: cacheControl === undefined,
    cacheControl,
    extraHeaders,
  });
}

export function errorResponse(
  status: number,
  code: string,
  message: string,
  extra?: Readonly<Record<string, unknown>>,
  extraHeaders?: Readonly<Record<string, string>>,
): Response {
  return jsonResponse(
    {
      ok: false,
      error: {
        code,
        message: redactSecrets(message),
        ...(extra ?? {}),
      },
    },
    status,
    extraHeaders,
  );
}

export function htmlResponse(
  html: string,
  options: {
    readonly status?: number;
    readonly nonce?: string;
    readonly noStore?: boolean;
    readonly cacheControl?: string;
    readonly extraHeaders?: Readonly<Record<string, string>>;
    readonly setCookies?: readonly string[];
  } = {},
): Response {
  const headers = new Headers({ 'Content-Type': 'text/html; charset=utf-8' });
  if (options.setCookies) {
    for (const c of options.setCookies) headers.append('Set-Cookie', c);
  }
  const base = new Response(html, { status: options.status ?? 200, headers });
  return applySecurityHeaders(base, {
    kind: 'html',
    nonce: options.nonce,
    noStore: options.noStore,
    cacheControl: options.cacheControl,
    extraHeaders: options.extraHeaders,
  });
}

export function svgResponse(
  svg: string,
  status = 200,
  cacheControl = 'public, max-age=120, stale-while-revalidate=300',
): Response {
  const base = new Response(svg, {
    status,
    headers: { 'Content-Type': 'image/svg+xml; charset=utf-8' },
  });
  return applySecurityHeaders(base, { kind: 'svg', cacheControl });
}

export function textResponse(
  text: string,
  status = 200,
  contentType = 'text/plain; charset=utf-8',
  cacheControl = 'public, max-age=300',
): Response {
  const base = new Response(text, { status, headers: { 'Content-Type': contentType } });
  return applySecurityHeaders(base, { kind: 'text', cacheControl });
}

export function escapeHtml(raw: string | number | boolean | null | undefined): string {
  if (raw === null || raw === undefined) return '';
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function safeJsonForScript(data: unknown): string {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export function safeUrl(raw: string | null | undefined, fallback = '#'): string {
  if (!raw) return fallback;
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.toString() : fallback;
  } catch {
    return fallback;
  }
}

export function isHttpsRequest(request: Request): boolean {
  try {
    return new URL(request.url).protocol === 'https:';
  } catch {
    return false;
  }
}
