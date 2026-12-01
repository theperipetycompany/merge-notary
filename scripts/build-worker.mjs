#!/usr/bin/env node
/**
 * Zero-dependency build verifier: enforces INV-1 (zero deps), INV-7 (containment),
 * verifies all TypeScript & compiled .mjs entrypoints load cleanly, and checks wrangler.jsonc.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { tokenizeJsTs } from './js-lexer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

let failures = 0;
function fail(msg) {
  failures += 1;
  console.error(`[FAIL] ${msg}`);
  process.exitCode = 1;
}
function pass(msg) {
  console.log(`[PASS] ${msg}`);
}

function walkSourceFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkSourceFiles(full, out);
    else if (entry.isFile() && /\.(?:ts|mts|js|mjs)$/.test(entry.name)) out.push(full);
  }
  return out;
}

function isAllowedSpecifier(spec) {
  return spec.startsWith('node:') || spec.startsWith('./') || spec.startsWith('../') || spec.startsWith('@mergenotary/');
}

function verifyZeroExternalDependencies() {
  const pkgPaths = [
    path.join(ROOT_DIR, 'package.json'),
    ...fs
      .readdirSync(path.join(ROOT_DIR, 'packages'), { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => path.join(ROOT_DIR, 'packages', d.name, 'package.json'))
      .filter((p) => fs.existsSync(p)),
  ];

  for (const p of pkgPaths) {
    const pkg = JSON.parse(fs.readFileSync(p, 'utf8'));
    for (const sec of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      if (pkg[sec] && Object.keys(pkg[sec]).length > 0) {
        fail(`INV-1 violation in ${path.relative(ROOT_DIR, p)}: "${sec}" must be empty`);
      }
    }
  }
  pass(`INV-1 zero external dependencies verified across ${pkgPaths.length} package.json file(s)`);
}

function verifyInvariants() {
  const files = [...walkSourceFiles(path.join(ROOT_DIR, 'packages')), ...walkSourceFiles(path.join(ROOT_DIR, 'scripts'))];
  for (const file of files) {
    const rel = path.relative(ROOT_DIR, file);
    const isTest = rel.includes(`${path.sep}test${path.sep}`) || rel.endsWith('.test.ts');
    const isSelf = rel === path.join('scripts', 'build-worker.mjs');
    const isCanary = rel === path.join('scripts', 'canary.mjs');
    const isCliGhAuth = rel.endsWith(path.join('cli', 'src', 'gh-auth.ts')) || rel.endsWith(path.join('cli', 'dist', 'gh-auth.mjs'));
    const allowChildProcess = isCliGhAuth || isCanary;
    if (isTest || isSelf) continue;

    const code = fs.readFileSync(file, 'utf8');
    const tokens = tokenizeJsTs(code).filter((t) => t.type !== 'comment');
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      const next = tokens[i + 1];
      if (tok.type === 'identifier' && !tok.isPropertyName && tok.value === 'import') {
        if (next?.type === 'punctuator' && next.raw === '(') {
          const arg = tokens[i + 2];
          if (arg?.type === 'string') {
            const spec = arg.stringValue;
            if (!isAllowedSpecifier(spec)) fail(`External import "${spec}" in ${rel}:${tok.line}`);
            if (!allowChildProcess && (spec === 'node:child_process' || spec === 'child_process')) {
              fail(`INV-7 child_process forbidden in ${rel}:${tok.line}`);
            }
          }
        } else if (next?.type !== 'punctuator' || next.raw !== '.') {
          for (let j = i + 1; j < tokens.length; j++) {
            const c = tokens[j];
            if (c.type === 'punctuator' && (c.raw === ';' || c.raw === '=')) break;
            if (c.type === 'identifier' && !c.isPropertyName && c.value === 'from' && tokens[j + 1]?.type === 'string') {
              const spec = tokens[j + 1].stringValue;
              if (!isAllowedSpecifier(spec)) fail(`External import "${spec}" in ${rel}:${tok.line}`);
              if (!allowChildProcess && (spec === 'node:child_process' || spec === 'child_process')) {
                fail(`INV-7 child_process forbidden in ${rel}:${tok.line}`);
              }
              break;
            }
          }
        }
      }
      if (tok.type === 'identifier' && !tok.isPropertyName && (tok.value === 'eval' || tok.value === 'Function')) {
        if (next?.type === 'punctuator' && next.raw === '(') {
          fail(`INV-7 ${tok.value}() forbidden in ${rel}:${tok.line}`);
        }
      }
    }
  }
  pass(`Static invariants verified across ${files.length} source/dist/script file(s)`);
}

async function verifyEntrypoints() {
  const candidates = [
    'packages/core/src/index.ts',
    'packages/cli/src/index.ts',
    'packages/action/src/index.ts',
    'packages/worker/src/index.ts',
    'packages/cli/dist/index.mjs',
    'packages/action/dist/index.mjs',
  ];
  for (const rel of candidates) {
    const full = path.join(ROOT_DIR, rel);
    if (!fs.existsSync(full)) {
      fail(`Missing expected entrypoint: ${rel}`);
      continue;
    }
    await import(pathToFileURL(full).href);
    pass(`Module verified: ${rel}`);
  }
}

function verifyWranglerConfig() {
  const cfgPath = path.join(ROOT_DIR, 'wrangler.jsonc');
  if (!fs.existsSync(cfgPath)) {
    fail('Missing wrangler.jsonc');
    return;
  }
  const raw = fs.readFileSync(cfgPath, 'utf8');
  if (!raw.includes('"packages/worker/src/index.ts"') || !raw.includes('"DB"') || !raw.includes('"ARTIFACTS"')) {
    fail('wrangler.jsonc missing expected main/DB/ARTIFACTS configuration');
    return;
  }
  pass('wrangler.jsonc configuration verified');
}

verifyZeroExternalDependencies();
verifyInvariants();
await verifyEntrypoints();
verifyWranglerConfig();

if (failures > 0) process.exit(1);
console.log('==> MergeNotary build & invariant verification PASSED.');
