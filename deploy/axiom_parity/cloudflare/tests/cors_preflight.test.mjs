// The 8 focused CORS regressions from the 2026-09-14 live repair workflow
// (foundry-forge-worker-cors-order-repair-20260914.yml at 71d5c8f, step "Run focused
// Worker contract regression before deployment"), ported to node:test. Requests, env
// shape and assertions are the workflow's; the error-token checks are added. The
// protocol digest is a synthetic value instead of the live one.

import test from 'node:test';
import assert from 'node:assert/strict';

import { DIGEST, EDGE_SCHEMA, worker } from './harness.mjs';

const env = { FORGE_PROTOCOL_DIGEST: DIGEST };
const base = 'https://forge.mftintelligence.com';

async function call(path, { method = 'GET', headers = {} } = {}) {
  return worker.fetch(new Request(base + path, { method, headers }), env);
}

async function errorOf(response) {
  const body = JSON.parse(await response.text());
  assert.equal(body.schema, EDGE_SCHEMA);
  return body.error;
}

test('cors 1/8: allowed preflight is 204 with the exact live CORS header set', async () => {
  const r = await call('/v1/field/assignments', {
    method: 'OPTIONS',
    headers: {
      Origin: 'https://mftintelligence.com',
      'Access-Control-Request-Method': 'GET',
      'Access-Control-Request-Headers': 'authorization, content-type, x-musitu-client-protocol',
    },
  });
  assert.equal(r.status, 204, 'allowed preflight status');
  assert.equal(await r.text(), '', 'allowed preflight body');
  assert.equal(r.headers.get('access-control-allow-origin'), 'https://mftintelligence.com', 'allow origin');
  assert.equal(r.headers.get('access-control-allow-methods'), 'GET, POST, PUT', 'allow methods');
  assert.equal(
    r.headers.get('access-control-allow-headers'),
    'authorization, content-type, x-musitu-client-protocol',
    'allow headers',
  );
  assert.equal(r.headers.get('access-control-max-age'), '600', 'max age');
  assert.equal(r.headers.get('cache-control'), 'no-store', 'cache control');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff', 'nosniff');
  assert.equal(r.headers.get('referrer-policy'), 'no-referrer', 'referrer');
  assert.equal(r.headers.get('vary'), 'Origin', 'vary');
  assert.equal(r.headers.get('content-length'), '0', 'content length');
});

test('cors 2/8: preflight without Origin is 400 cors_origin_required', async () => {
  const r = await call('/v1/field/assignments', { method: 'OPTIONS', headers: { 'Access-Control-Request-Method': 'GET' } });
  assert.equal(r.status, 400, 'missing origin');
  assert.equal(await errorOf(r), 'cors_origin_required');
});

test('cors 3/8: preflight from a foreign Origin is 403 cors_origin_denied', async () => {
  const r = await call('/v1/field/assignments', {
    method: 'OPTIONS',
    headers: { Origin: 'https://evil.invalid', 'Access-Control-Request-Method': 'GET' },
  });
  assert.equal(r.status, 403, 'bad origin');
  assert.equal(await errorOf(r), 'cors_origin_denied');
});

test('cors 4/8: preflight for DELETE is 405 cors_method_denied', async () => {
  const r = await call('/v1/field/assignments', {
    method: 'OPTIONS',
    headers: { Origin: 'https://mftintelligence.com', 'Access-Control-Request-Method': 'DELETE' },
  });
  assert.equal(r.status, 405, 'bad method');
  assert.equal(await errorOf(r), 'cors_method_denied');
});

test('cors 5/8: preflight for an unlisted header is 403 cors_header_denied', async () => {
  const r = await call('/v1/field/assignments', {
    method: 'OPTIONS',
    headers: {
      Origin: 'https://mftintelligence.com',
      'Access-Control-Request-Method': 'GET',
      'Access-Control-Request-Headers': 'x-evil',
    },
  });
  assert.equal(r.status, 403, 'bad header');
  assert.equal(await errorOf(r), 'cors_header_denied');
});

test('cors 6/8: an ordinary request is still protocol gated', async () => {
  const r = await call('/v1/field/assignments');
  assert.equal(r.status, 401, 'ordinary request still protocol gated');
  assert.ok((await r.text()).includes('protocol_digest_mismatch'), 'protocol gate body');
});

test('cors 7/8: the root path remains route_not_found', async () => {
  const r = await call('/');
  assert.equal(r.status, 404, 'root remains route-not-found');
});

test('cors 8/8: canonical-origin preflight returns sorted, lower-cased allow-headers', async () => {
  const r = await call('/v1/field/assignments', {
    method: 'OPTIONS',
    headers: {
      Origin: 'https://forge.mftintelligence.com',
      'Access-Control-Request-Method': 'PUT',
      'Access-Control-Request-Headers': 'X-MUSITU-CHUNK-SHA256, Accept',
    },
  });
  assert.equal(r.status, 204, 'canonical-origin preflight');
  assert.equal(r.headers.get('access-control-allow-headers'), 'accept, x-musitu-chunk-sha256', 'sorted allowed headers');
});
