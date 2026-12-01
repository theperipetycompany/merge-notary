/**
 * Local Git Repository Introspection, Contained File I/O, and Zero-Code Hook Installer.
 *
 * SECURITY INVARIANTS:
 * - Zero shell execution (`child_process` prohibited).
 * - Strict path containment & symlink rejection (`lstatSync` / `realpathSync` / `O_NOFOLLOW`).
 * - Private signing keys for local session digests live inside `.git/mergenotary-key.jwk` (`0o600`),
 *   NEVER inside tracked repository directories.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  assertNoPrototypePollution,
  generateEd25519KeyPair,
  sha256Hex,
} from '../../core/src/index.ts';
import type { AgentSessionDigest } from '../../core/src/index.ts';

const O_NOFOLLOW_FLAG = typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0;
const O_NONBLOCK_FLAG = typeof fs.constants.O_NONBLOCK === 'number' ? fs.constants.O_NONBLOCK : 0;

export function isWithinRoot(canonicalRoot: string, candidate: string): boolean {
  if (candidate === canonicalRoot) return true;
  const prefix = canonicalRoot.endsWith(path.sep) ? canonicalRoot : `${canonicalRoot}${path.sep}`;
  return candidate.startsWith(prefix);
}

export function resolveSafeInputFile(targetPath: string, cwd: string): string {
  if (!targetPath || targetPath.includes('\0')) {
    throw new Error('Invalid file path');
  }
  const abs = path.isAbsolute(targetPath) ? path.resolve(targetPath) : path.resolve(cwd, targetPath);
  const stat = fs.lstatSync(abs);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to read symbolic link "${targetPath}"`);
  }
  if (!stat.isFile()) {
    throw new Error(`Path "${targetPath}" is not a regular file`);
  }
  return abs;
}

export function readBoundedFile(filePath: string, maxBytes = 10 * 1024 * 1024): string {
  const preStat = fs.lstatSync(filePath);
  if (preStat.isSymbolicLink() || !preStat.isFile()) {
    throw new Error(`Refusing to read non-regular file "${filePath}"`);
  }
  if (preStat.size > maxBytes) {
    throw new Error(`File "${filePath}" exceeds max size of ${maxBytes} bytes`);
  }
  const fd = fs.openSync(filePath, fs.constants.O_RDONLY | O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new Error(`"${filePath}" is not a regular file`);
    if (stat.size > maxBytes) throw new Error(`File "${filePath}" exceeds max size`);
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

export function writeContainedRegularFile(
  rootDir: string,
  relOrAbsTarget: string,
  content: string,
  mode = 0o644,
): string {
  if (relOrAbsTarget.includes('\0')) throw new Error('Invalid output path');
  const root = fs.realpathSync(rootDir);
  const lexicalRoot = path.resolve(rootDir);
  let relCandidate = relOrAbsTarget;
  if (path.isAbsolute(relOrAbsTarget)) {
    const resolvedInput = path.resolve(relOrAbsTarget);
    if (isWithinRoot(root, resolvedInput)) {
      relCandidate = path.relative(root, resolvedInput);
    } else if (isWithinRoot(lexicalRoot, resolvedInput)) {
      relCandidate = path.relative(lexicalRoot, resolvedInput);
    } else {
      throw new Error(`Output path "${relOrAbsTarget}" escapes containment root`);
    }
  }
  const abs = path.resolve(root, relCandidate);
  if (!isWithinRoot(root, abs)) {
    throw new Error(`Output path "${relOrAbsTarget}" escapes containment root`);
  }
  const rel = path.relative(root, abs);
  const segments = rel.split(path.sep).filter(Boolean);
  let cur = root;
  for (let i = 0; i < segments.length - 1; i++) {
    const seg = segments[i]!;
    if (seg === '.' || seg === '..') throw new Error('Invalid directory traversal segment');
    cur = path.join(cur, seg);
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Refusing to traverse symlink/non-directory "${seg}"`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        fs.mkdirSync(cur, { mode: 0o755 });
      } else {
        throw err;
      }
    }
  }
  try {
    const leafStat = fs.lstatSync(abs);
    if (leafStat.isSymbolicLink() || leafStat.isDirectory()) {
      throw new Error(`Refusing to overwrite symlink or directory "${relOrAbsTarget}"`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }

  const fd = fs.openSync(abs, fs.constants.O_WRONLY | fs.constants.O_CREAT | O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG, mode);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error('Target is not a regular file');
    fs.ftruncateSync(fd, 0);
    fs.writeFileSync(fd, content, 'utf8');
    fs.fchmodSync(fd, mode);
  } finally {
    fs.closeSync(fd);
  }
  return abs;
}

export function findGitRoot(startDir: string): string | null {
  let cur = path.resolve(startDir);
  for (let depth = 0; depth < 16; depth++) {
    const dotGit = path.join(cur, '.git');
    try {
      const st = fs.lstatSync(dotGit);
      if (st.isDirectory() || st.isFile()) return fs.realpathSync(cur);
    } catch {
      // walk up
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return null;
}

export function parseGitHubRemoteSlug(remoteUrl: string): string | null {
  const trimmed = remoteUrl.trim();
  // Match https://github.com/owner/repo(.git), ssh://git@github.com/owner/repo(.git), git@github.com:owner/repo(.git)
  const httpsMatch = /^https?:\/\/(?:[^@/\s]+@)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i.exec(trimmed);
  if (httpsMatch?.[1] && httpsMatch[2]) {
    return `${httpsMatch[1]}/${httpsMatch[2]}`;
  }
  const sshMatch = /^(?:ssh:\/\/)?git@github\.com[:/]([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i.exec(trimmed);
  if (sshMatch?.[1] && sshMatch[2]) {
    return `${sshMatch[1]}/${sshMatch[2]}`;
  }
  return null;
}

export function detectRepoSlugFromGitDir(startDir: string): string | null {
  const gitRoot = findGitRoot(startDir);
  if (!gitRoot) return null;
  const configPath = path.join(gitRoot, '.git', 'config');
  try {
    const content = readBoundedFile(configPath, 512 * 1024);
    const lines = content.split(/\r?\n/);
    let inOrigin = false;
    let firstRemoteUrl: string | null = null;
    for (const line of lines) {
      const sectionMatch = /^\s*\[([^\]]+)\]\s*$/.exec(line);
      if (sectionMatch) {
        inOrigin = sectionMatch[1]!.trim().toLowerCase() === 'remote "origin"';
        continue;
      }
      const urlMatch = /^\s*url\s*=\s*(.+?)\s*$/.exec(line);
      if (urlMatch?.[1]) {
        const slug = parseGitHubRemoteSlug(urlMatch[1]);
        if (inOrigin && slug) return slug;
        if (!firstRemoteUrl && slug) firstRemoteUrl = slug;
      }
    }
    return firstRemoteUrl;
  } catch {
    return null;
  }
}

export interface LocalHookKeyFile {
  readonly keyId: string;
  readonly publicKeyJwk: JsonWebKey;
  readonly privateKeyJwk: JsonWebKey;
  readonly createdAt: string;
}

export async function ensureLocalHookSigningKey(
  gitRoot: string,
  dryRun = false,
): Promise<{ readonly keyPath: string; readonly keyPair: LocalHookKeyFile; readonly created: boolean }> {
  const keyPath = path.join(gitRoot, '.git', 'mergenotary-key.jwk');
  if (fs.existsSync(keyPath)) {
    const parsed = JSON.parse(readBoundedFile(keyPath, 64 * 1024)) as LocalHookKeyFile;
    return { keyPath, keyPair: parsed, created: false };
  }
  const generated = await generateEd25519KeyPair('mn-local');
  const keyPair: LocalHookKeyFile = {
    keyId: generated.keyId,
    publicKeyJwk: generated.publicKeyJwk,
    privateKeyJwk: generated.privateKeyJwk,
    createdAt: new Date().toISOString(),
  };
  if (!dryRun) {
    writeContainedRegularFile(gitRoot, keyPath, `${JSON.stringify(keyPair, null, 2)}\n`, 0o600);
  }
  return { keyPath, keyPair, created: true };
}

export function buildPrepareCommitMsgHookScript(): string {
  return [
    '#!/usr/bin/env sh',
    '# MergeNotary opt-in zero-code AI session trailer hook (MIT)',
    '# Emits ONLY SHA-256 prompt/diff digests + operator_id; zero source code leaves your machine.',
    'MSG_FILE="$1"',
    'COMMIT_SRC="${2:-}"',
    'if [ "$COMMIT_SRC" = "merge" ]; then exit 0; fi',
    'AGENT="${MERGENOTARY_AGENT:-}"',
    'if [ -z "$AGENT" ]; then',
    '  if [ -n "${CLAUDE_CODE:-}${CLAUDE_SESSION_ID:-}" ]; then AGENT="claude-code";',
    '  elif [ -n "${CODEX_SESSION_ID:-}${OPENAI_CODEX:-}" ]; then AGENT="codex";',
    '  elif [ -n "${CURSOR_TRACE_ID:-}${CURSOR_AGENT:-}" ]; then AGENT="cursor";',
    '  fi',
    'fi',
    'if [ -z "$AGENT" ]; then exit 0; fi',
    'if grep -q "^MergeNotary-Agent:" "$MSG_FILE" 2>/dev/null; then exit 0; fi',
    'OPERATOR="${MERGENOTARY_OPERATOR:-$(git config user.name 2>/dev/null || echo local-operator)}"',
    'MODEL="${MERGENOTARY_MODEL:-unspecified}"',
    'if command -v sha256sum >/dev/null 2>&1; then',
    '  DIFF_HASH="$(git diff --cached --no-ext-diff 2>/dev/null | sha256sum | awk \'{print $1}\')"',
    'elif command -v shasum >/dev/null 2>&1; then',
    '  DIFF_HASH="$(git diff --cached --no-ext-diff 2>/dev/null | shasum -a 256 | awk \'{print $1}\')"',
    'else',
    '  DIFF_HASH=""',
    'fi',
    '[ -z "$DIFF_HASH" ] && DIFF_HASH="' + '0'.repeat(64) + '"',
    'PROMPT_HASH="${MERGENOTARY_PROMPT_SHA256:-' + '0'.repeat(64) + '}"',
    '{',
    '  echo ""',
    '  echo "MergeNotary-Operator: $OPERATOR"',
    '  echo "MergeNotary-Agent: $AGENT"',
    '  echo "MergeNotary-Model: $MODEL"',
    '  echo "MergeNotary-Prompt-SHA256: $PROMPT_HASH"',
    '  echo "MergeNotary-Diff-SHA256: $DIFF_HASH"',
    '} >> "$MSG_FILE"',
    '',
  ].join('\n');
}

export function buildPostCommitHookScript(): string {
  return [
    '#!/usr/bin/env sh',
    '# MergeNotary opt-in zero-code post-commit signed Session Digest recorder (MIT)',
    'AGENT="${MERGENOTARY_AGENT:-}"',
    'if [ -z "$AGENT" ]; then',
    '  if [ -n "${CLAUDE_CODE:-}${CLAUDE_SESSION_ID:-}" ]; then AGENT="claude-code";',
    '  elif [ -n "${CODEX_SESSION_ID:-}${OPENAI_CODEX:-}" ]; then AGENT="codex";',
    '  elif [ -n "${CURSOR_TRACE_ID:-}${CURSOR_AGENT:-}" ]; then AGENT="cursor";',
    '  fi',
    'fi',
    'if [ -z "$AGENT" ]; then exit 0; fi',
    'COMMIT_SHA="$(git rev-parse HEAD 2>/dev/null || true)"',
    '[ -z "$COMMIT_SHA" ] && exit 0',
    'DIFF_HASH="$(git log -1 --pretty=%B "$COMMIT_SHA" 2>/dev/null | awk -F": " \'/^MergeNotary-Diff-SHA256:/ {print $2; exit}\')"',
    'PROMPT_HASH="$(git log -1 --pretty=%B "$COMMIT_SHA" 2>/dev/null | awk -F": " \'/^MergeNotary-Prompt-SHA256:/ {print $2; exit}\')"',
    'EXTRA_ARGS=""',
    '[ -n "$DIFF_HASH" ] && EXTRA_ARGS="$EXTRA_ARGS --diff-hash $DIFF_HASH"',
    '[ -n "$PROMPT_HASH" ] && EXTRA_ARGS="$EXTRA_ARGS --prompt-hash $PROMPT_HASH"',
    'if command -v mergenotary >/dev/null 2>&1; then',
    '  mergenotary hook record --commit "$COMMIT_SHA" --agent "$AGENT" $EXTRA_ARGS --quiet >/dev/null 2>&1 || true',
    'elif command -v npx >/dev/null 2>&1; then',
    '  npx --no-install @mergenotary/cli hook record --commit "$COMMIT_SHA" --agent "$AGENT" $EXTRA_ARGS --quiet >/dev/null 2>&1 || true',
    'fi',
    '',
  ].join('\n');
}

export function loadLocalSessionDigests(gitRoot: string): AgentSessionDigest[] {
  const digestsDir = path.join(gitRoot, '.mergenotary', 'digests');
  if (!fs.existsSync(digestsDir)) return [];
  const out: AgentSessionDigest[] = [];
  for (const entry of fs.readdirSync(digestsDir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.json')) continue;
    try {
      const raw = readBoundedFile(path.join(digestsDir, entry.name), 256 * 1024);
      const parsed = JSON.parse(raw) as AgentSessionDigest;
      assertNoPrototypePollution(parsed);
      if (parsed && parsed.schemaVersion === 'mergenotary.session-digest.v1') {
        out.push(parsed);
      }
    } catch {
      // skip malformed local digest file
    }
  }
  return out;
}

export function computeLocalContentSha256(content: string): string {
  return sha256Hex(content);
}
