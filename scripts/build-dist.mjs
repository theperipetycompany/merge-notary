#!/usr/bin/env node
/**
 * Zero-dependency pure-ESM (.mjs) distribution builder for @mergenotary/cli and @mergenotary/action.
 * Syncs compiled Action bundle + action.yml + LICENSE + package.json into sibling ../merge-notary-action.
 */

import fs from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { tokenizeJsTs } from './js-lexer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CORE_SRC_DIR = path.join(ROOT_DIR, 'packages', 'core', 'src');
const ACTION_MIRROR_DIR = path.resolve(ROOT_DIR, '..', 'merge-notary-action');

const TARGET_PACKAGES = [
  {
    name: 'cli',
    srcDir: path.join(ROOT_DIR, 'packages', 'cli', 'src'),
    distDir: path.join(ROOT_DIR, 'packages', 'cli', 'dist'),
    executables: ['bin.mjs'],
  },
  {
    name: 'action',
    srcDir: path.join(ROOT_DIR, 'packages', 'action', 'src'),
    distDir: path.join(ROOT_DIR, 'packages', 'action', 'dist'),
    executables: ['index.mjs'],
  },
];

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === 'dist') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, out);
    else if (entry.isFile() && /\.(?:ts|mjs)$/.test(entry.name)) out.push(full);
  }
  return out;
}

function rewriteSpecifier(specifier, depthFromPkgSrc, isCoreFile) {
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) return specifier;
  let updated = specifier;
  if (!isCoreFile) {
    const expectedCorePrefix = `${'../'.repeat(depthFromPkgSrc + 2)}core/src/`;
    if (updated.startsWith(expectedCorePrefix)) {
      const rest = updated.slice(expectedCorePrefix.length);
      const localCorePrefix = depthFromPkgSrc === 0 ? './core/' : `${'../'.repeat(depthFromPkgSrc)}core/`;
      updated = `${localCorePrefix}${rest}`;
    }
  }
  if (updated.endsWith('.ts')) updated = `${updated.slice(0, -3)}.mjs`;
  return updated;
}

const NON_IMPORT_EXPORT_KEYWORDS = new Set([
  'function', 'class', 'const', 'let', 'var', 'default', 'async',
  'interface', 'enum', 'namespace', 'declare', 'abstract',
]);

function rewriteImportsInJs(jsCode, depthFromPkgSrc, isCoreFile) {
  const tokens = tokenizeJsTs(jsCode).filter((t) => t.type !== 'comment');
  const len = tokens.length;
  const edits = [];

  const maybeQueueEdit = (strTok) => {
    if (!strTok || strTok.type !== 'string') return;
    const rawInner = strTok.raw.slice(1, -1);
    const rewritten = rewriteSpecifier(rawInner, depthFromPkgSrc, isCoreFile);
    if (rewritten !== rawInner) {
      edits.push({ start: strTok.start, end: strTok.end, text: `${strTok.quote}${rewritten}${strTok.quote}` });
    }
  };

  for (let i = 0; i < len; i++) {
    const tok = tokens[i];
    if (tok.type !== 'identifier' || tok.isPropertyName) continue;
    const next = i + 1 < len ? tokens[i + 1] : null;

    if (tok.value === 'import') {
      if (next && next.type === 'punctuator' && next.raw === '(') {
        const argTok = i + 2 < len ? tokens[i + 2] : null;
        const afterArg = i + 3 < len ? tokens[i + 3] : null;
        if (argTok?.type === 'string' && afterArg?.type === 'punctuator' && (afterArg.raw === ')' || afterArg.raw === ',')) {
          maybeQueueEdit(argTok);
        }
        continue;
      }
      if (next?.type === 'punctuator' && next.raw === '.') continue;
      if (next?.type === 'string') {
        maybeQueueEdit(next);
        continue;
      }
      let j = i + 1;
      let braceDepth = 0;
      while (j < len) {
        const cur = tokens[j];
        if (cur.type === 'punctuator') {
          if (cur.raw === '{') braceDepth += 1;
          else if (cur.raw === '}') braceDepth = Math.max(0, braceDepth - 1);
          else if (braceDepth === 0 && (cur.raw === ';' || cur.raw === '=' || cur.raw === '(')) break;
        } else if (braceDepth === 0 && cur.type === 'identifier' && !cur.isPropertyName) {
          if (cur.value === 'from' && j + 1 < len && tokens[j + 1].type === 'string') {
            maybeQueueEdit(tokens[j + 1]);
            break;
          }
          if (NON_IMPORT_EXPORT_KEYWORDS.has(cur.value)) break;
        }
        j += 1;
      }
      continue;
    }

    if (tok.value === 'export') {
      let startIdx = i + 1;
      if (startIdx < len && tokens[startIdx].type === 'identifier' && !tokens[startIdx].isPropertyName && tokens[startIdx].value === 'type') {
        startIdx += 1;
      }
      const firstClause = startIdx < len ? tokens[startIdx] : null;
      if (!firstClause || firstClause.type !== 'punctuator' || (firstClause.raw !== '*' && firstClause.raw !== '{')) continue;
      let j = startIdx;
      let braceDepth = 0;
      while (j < len) {
        const cur = tokens[j];
        if (cur.type === 'punctuator') {
          if (cur.raw === '{') braceDepth += 1;
          else if (cur.raw === '}') braceDepth = Math.max(0, braceDepth - 1);
          else if (braceDepth === 0 && (cur.raw === ';' || cur.raw === '=' || cur.raw === '(')) break;
        } else if (braceDepth === 0 && cur.type === 'identifier' && !cur.isPropertyName && cur.value === 'from' && j + 1 < len && tokens[j + 1].type === 'string') {
          maybeQueueEdit(tokens[j + 1]);
          break;
        }
        j += 1;
      }
    }
  }

  if (edits.length === 0) return jsCode;
  edits.sort((a, b) => a.start - b.start);
  let out = '';
  let cursor = 0;
  for (const edit of edits) {
    if (edit.start < cursor) continue;
    out += jsCode.slice(cursor, edit.start) + edit.text;
    cursor = edit.end;
  }
  out += jsCode.slice(cursor);
  return out;
}

function transpileFileToMjs(filePath, depthFromPkgSrc, isCoreFile) {
  const raw = fs.readFileSync(filePath, 'utf8');
  let shebang = '';
  let body = raw;
  if (raw.startsWith('#!')) {
    const nl = raw.indexOf('\n');
    if (nl !== -1) {
      shebang = raw.slice(0, nl + 1);
      body = raw.slice(nl + 1);
    }
  }
  const jsBody = filePath.endsWith('.ts') ? stripTypeScriptTypes(body, { mode: 'strip' }) : body;
  return `${shebang}${rewriteImportsInJs(jsBody, depthFromPkgSrc, isCoreFile)}`;
}

function main() {
  const coreFiles = walkFiles(CORE_SRC_DIR).filter((f) => f.endsWith('.ts'));
  const compiledCore = coreFiles.map((file) => ({
    outRel: path.relative(CORE_SRC_DIR, file).replace(/\.ts$/, '.mjs'),
    code: transpileFileToMjs(file, 0, true),
  }));

  for (const pkg of TARGET_PACKAGES) {
    fs.rmSync(pkg.distDir, { recursive: true, force: true });
    fs.mkdirSync(path.join(pkg.distDir, 'core'), { recursive: true });
    let count = 0;
    for (const c of compiledCore) {
      const dest = path.join(pkg.distDir, 'core', c.outRel);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, c.code, 'utf8');
      count += 1;
    }
    for (const file of walkFiles(pkg.srcDir)) {
      const rel = path.relative(pkg.srcDir, file);
      const depth = rel.split(path.sep).length - 1;
      const dest = path.join(pkg.distDir, rel.replace(/\.ts$/, '.mjs'));
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, transpileFileToMjs(file, depth, false), 'utf8');
      count += 1;
    }
    for (const execRel of pkg.executables) {
      const execPath = path.join(pkg.distDir, execRel);
      if (fs.existsSync(execPath)) {
        const content = fs.readFileSync(execPath, 'utf8');
        if (!content.startsWith('#!/usr/bin/env node\n')) {
          fs.writeFileSync(execPath, `#!/usr/bin/env node\n${content}`, 'utf8');
        }
        fs.chmodSync(execPath, 0o755);
      }
    }
    console.log(`[PASS] Built packages/${pkg.name}/dist (${count} .mjs modules)`);
  }

  // Sync standalone ../merge-notary-action split-action repo
  fs.mkdirSync(ACTION_MIRROR_DIR, { recursive: true });
  const mirrorDist = path.join(ACTION_MIRROR_DIR, 'dist');
  fs.rmSync(mirrorDist, { recursive: true, force: true });
  fs.cpSync(path.join(ROOT_DIR, 'packages', 'action', 'dist'), mirrorDist, { recursive: true });
  fs.copyFileSync(path.join(ROOT_DIR, 'packages', 'action', 'action.yml'), path.join(ACTION_MIRROR_DIR, 'action.yml'));
  fs.copyFileSync(path.join(ROOT_DIR, 'LICENSE'), path.join(ACTION_MIRROR_DIR, 'LICENSE'));
  fs.writeFileSync(
    path.join(ACTION_MIRROR_DIR, 'package.json'),
    JSON.stringify(
      {
        name: 'merge-notary-action',
        version: '0.1.0',
        private: true,
        type: 'module',
        license: 'MIT',
        description: 'Zero-dependency Node 24 GitHub Action for AI-PR Segregation-of-Duties (SoD) enforcement and external Ed25519 + RFC-3161 notarization.',
        homepage: 'https://mergenotary.dev',
        repository: { type: 'git', url: 'https://github.com/theperipetycompany/merge-notary-action.git' },
        dependencies: {},
        devDependencies: {},
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
  console.log(`[PASS] Synced standalone split-action repo at ${ACTION_MIRROR_DIR}`);
}

main();
