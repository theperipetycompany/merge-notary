/**
 * SSRF-Protected Outbound Fetch for RFC-3161 TSA, Polar API, GitHub API & Vanta/Drata Sync.
 */

import { SsrfBlockedError, validateOutboundUrl } from '../../core/src/index.ts';
import type { OutboundUrlOptions } from '../../core/src/index.ts';

export { SsrfBlockedError };

export function assertSafeOutboundUrl(rawUrl: string, options?: OutboundUrlOptions): URL {
  return validateOutboundUrl(rawUrl, options);
}

export async function safeFetch(
  rawUrl: string,
  init: RequestInit = {},
  options?: OutboundUrlOptions & { readonly timeoutMs?: number },
): Promise<Response> {
  const safeUrl = assertSafeOutboundUrl(rawUrl, options);
  const timeoutMs = options?.timeoutMs ?? 8_000;
  return fetch(safeUrl.toString(), {
    ...init,
    redirect: 'error',
    signal: init.signal ?? AbortSignal.timeout(timeoutMs),
  });
}
