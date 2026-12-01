/**
 * Non-interactive GitHub Auth Token Resolver for zero-auth `npx mergenotary audit`.
 * Priority:
 *  1. Explicit `--token-env <VAR>`
 *  2. `MERGENOTARY_GITHUB_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`
 *  3. `~/.config/gh/hosts.yml` (or `$GH_CONFIG_DIR/hosts.yml`)
 *  4. `gh auth token` (strictly `execFileSync` with `shell: false` — never shell interpolation)
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface GitHubTokenResolution {
  readonly token: string | null;
  readonly source: string;
}

export function parseGhHostsYmlToken(yamlText: string, host = 'github.com'): string | null {
  const lines = yamlText.split(/\r?\n/);
  let inHost = false;
  for (const line of lines) {
    if (/^[A-Za-z0-9.-]+:\s*$/.test(line)) {
      const sectionHost = line.slice(0, line.indexOf(':')).trim().toLowerCase();
      inHost = sectionHost === host.toLowerCase();
      continue;
    }
    if (inHost) {
      const m = /^\s+oauth_token:\s*["']?([^"'\s#]+)["']?/.exec(line);
      if (m?.[1]) return m[1];
    }
  }
  return null;
}

export function resolveGitHubToken(
  env: Readonly<Record<string, string | undefined>>,
  options?: {
    readonly tokenEnvName?: string;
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

  const ghConfigDir = env.GH_CONFIG_DIR?.trim() || path.join(os.homedir(), '.config', 'gh');
  const hostsFile = path.join(ghConfigDir, 'hosts.yml');
  try {
    if (fs.existsSync(hostsFile)) {
      const content = fs.readFileSync(hostsFile, 'utf8');
      const token = parseGhHostsYmlToken(content);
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
    const out = execFileSync('gh', ['auth', 'token', '--hostname', 'github.com'], {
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
