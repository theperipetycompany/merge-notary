#!/usr/bin/env node
/**
 * Local Worker dev server backed by Node 22 `node:sqlite`, in-memory R2 & live Ed25519 keys.
 */

import crypto from 'node:crypto';
import http from 'node:http';
import { redactSecrets } from '../packages/core/src/index.ts';
import worker from '../packages/worker/src/index.ts';
import { createLocalEnv } from '../packages/worker/src/node-sqlite-adapter.ts';

const PORT = Number.parseInt(process.env.PORT ?? '8789', 10);
const HOST = (process.env.HOST ?? '127.0.0.1').trim();
const BASE_URL = (process.env.APP_BASE_URL ?? `http://${HOST}:${PORT}`).replace(/\/+$/, '');
const adminToken = process.env.ADMIN_DASHBOARD_TOKEN || `mn_admin_local_${crypto.randomBytes(24).toString('hex')}`;

const local = await createLocalEnv({ seedDemo: true, baseUrl: BASE_URL, adminToken });
const env = { ...local.env, APP_BASE_URL: BASE_URL, ADMIN_DASHBOARD_TOKEN: adminToken };

const server = http.createServer(async (req, res) => {
  try {
    const rawUrl = req.url ?? '/';
    if (!rawUrl.startsWith('/') || rawUrl.startsWith('//') || rawUrl.includes('\0')) {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: 'bad_request' }));
      return;
    }
    const reqUrl = new URL(rawUrl, BASE_URL);
    const method = (req.method ?? 'GET').toUpperCase();
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (Array.isArray(v)) for (const item of v) headers.append(k, item);
      else if (v !== undefined) headers.set(k, v);
    }
    const chunks = [];
    if (method !== 'GET' && method !== 'HEAD') {
      for await (const c of req) chunks.push(typeof c === 'string' ? Buffer.from(c) : c);
    }
    const webRes = await worker.fetch(
      new Request(reqUrl.toString(), {
        method,
        headers,
        body: chunks.length > 0 ? Buffer.concat(chunks) : undefined,
      }),
      env,
    );
    res.statusCode = webRes.status;
    webRes.headers.forEach((v, k) => {
      if (k.toLowerCase() !== 'set-cookie') res.setHeader(k, v);
    });
    res.end(Buffer.from(await webRes.arrayBuffer()));
  } catch (err) {
    res.statusCode = 500;
    res.end(JSON.stringify({ error: redactSecrets(err instanceof Error ? err.message : String(err)) }));
  }
});

server.listen(PORT, HOST, () => {
  console.log(`MergeNotary local Worker listening on ${BASE_URL}`);
  console.log(`  Landing & Evaluator: ${BASE_URL}/`);
  console.log(`  Trust Portal:        ${BASE_URL}/trust/acme-ai-eng`);
  console.log(`  Public JWKS:         ${BASE_URL}/.well-known/jwks.json`);
  console.log(`  llms.txt & SKILL:    ${BASE_URL}/llms.txt | ${BASE_URL}/SKILL.md`);
  console.log(`  Demo Org API Key:    ${local.demoOrgApiKey}`);
  console.log(`  Admin Token:         ${adminToken}`);
});
