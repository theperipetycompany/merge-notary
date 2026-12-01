/**
 * Non-interactive GitHub Auth Token Resolver for zero-auth `npx @mergenotary/cli audit`.
 * Priority:
 *  1. Explicit `--token-env <VAR>`
 *  2. `MERGENOTARY_GITHUB_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`
 *  3. `~/.config/gh/hosts.yml` (or `$GH_CONFIG_DIR/hosts.yml`) scoped to target host
 *  4. `gh auth token --hostname <host>` (strictly `execFileSync` with `shell: false`)
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface GitHubTokenResolution {
  readonly token: string | null;
  readonly source: string;
}

export function deriveGitHubHostFromApiUrl(apiBaseUrl?: string): string {
  if (!apiBaseUrl || !apiBaseUrl.trim()) return 'github.com';
  try {
    const u = new URL(apiBaseUrl.trim());
    const h = u.hostname.toLowerCase();
    if (h === 'api.github.com' || h === 'github.com' || h === '127.0.0.1' || h === 'localhost') {
      return 'github.com';
    }
    return h;
  } catch {
    return 'github.com';
  }
}

export function parseGhHostsYmlToken(yamlText: string, host = 'github.com'): string | null {
  const lines = yamlText.split(/\r?\n/);
  let inHost = false;
  let activeUser: string | null = null;
  let inUsers = false;
  let currentSubUser: string | null = null;
  let fallbackToken: string | null = null;

  for (const line of lines) {
    if (/^[A-Za-z0-9.-]+:\s*(?:#.*)?$/.test(line)) {
      const sectionHost = line.slice(0, line.indexOf(':')).trim().toLowerCase();
      inHost = sectionHost === host.toLowerCase();
      activeUser = null;
      inUsers = false;
      currentSubUser = null;
      continue;
    }
    if (!inHost) continue;

    const topUser = /^  user:\s*["']?([^"'\s#]+)["']?/.exec(line);
    if (topUser?.[1]) {
      activeUser = topUser[1];
      continue;
    }
    if (/^  users:\s*(?:#.*)?$/.test(line)) {
      inUsers = true;
      currentSubUser = null;
      continue;
    }
    if (inUsers) {
      const subUser = /^    ([A-Za-z0-9_.-]+):\s*(?:#.*)?$/.exec(line);
      if (subUser?.[1]) {
        currentSubUser = subUser[1];
        continue;
      }
      const subTok = /^      oauth_token:\s*["']?([^"'\s#]+)["']?/.exec(line);
      if (subTok?.[1]) {
        if (!activeUser || currentSubUser === activeUser) return subTok[1];
        if (!fallbackToken) fallbackToken = subTok[1];
        continue;
      }
    }
    const topTok = /^  oauth_token:\s*["']?([^"'\s#]+)["']?/.exec(line);
    if (topTok?.[1]) return topTok[1];
  }
  return fallbackToken;
}

export function resolveGitHubToken(
  env: Readonly<Record<string, string | undefined>>,
  options?: {
    readonly tokenEnvName?: string;
    readonly apiBaseUrl?: string;
    readonly ghAuthFallback?: () => string | null;
  },
): GitHubTokenResolution {
  if (options?.tokenEnvName) {
    const val = env[options.tokenEnvName]?.trim();
    if (val) return { token: val, source: `env:${options.tokenEnvName}` };
  }

  for (const key of ['MERGENOTARY_GITHUB_TOKEN', 'GITHUB_TOKEN', 'GH_TOKEN']) {
    const val = env[key]?.trim();
    if (val) return { token: val, source: `env:${key}` };
  }

  const host = deriveGitHubHostFromApiUrl(options?.apiBaseUrl);
  const ghConfigDir = env.GH_CONFIG_DIR?.trim() || path.join(os.homedir(), '.config', 'gh');
  const hostsFile = path.join(ghConfigDir, 'hosts.yml');
  try {
    if (fs.existsSync(hostsFile)) {
      const content = fs.readFileSync(hostsFile, 'utf8');
      const token = parseGhHostsYmlToken(content, host);
      if (token) return { token, source: 'gh_hosts_yml' };
    }
  } catch {
    // ignore file read error
  }

  if (options?.ghAuthFallback) {
    const fallback = options.ghAuthFallback();
    if (fallback) return { token: fallback.trim(), source: 'gh_cli_mock' };
    return { token: null, source: 'none' };
  }

  try {
    const out = execFileSync('gh', ['auth', 'token', '--hostname', host], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 3000,
      shell: false,
    }).trim();
    if (out.length > 0) {
      return { token: out, source: 'gh_auth_token' };
    }
  } catch {
    // gh not installed or not logged in
  }

  return { token: null, source: 'none' };
}
