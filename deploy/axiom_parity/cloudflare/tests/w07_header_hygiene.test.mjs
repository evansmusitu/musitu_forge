// W-07: upstream Modal/server headers never reach the caller, and caller-controlled
// edge or Cloudflare headers never reach the backend.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ALLOWED_ORIGIN,
  DIGEST,
  EDGE_MARKER,
  EDGE_VERSION,
  MODAL_KEY,
  MODAL_ORIGIN,
  MODAL_SECRET,
  edgeRequest,
  jsonResponse,
  makeEnv,
  patternBytes,
  withEdgeRuntime,
  workerFetch,
} from './harness.mjs';

test('W-07: modal-*, x-modal-*, server and via headers are stripped from responses', async () => {
  const responder = () =>
    jsonResponse({ schema: 'musitu.forge.test_echo.v1' }, 200, {
      'modal-function-call-id': 'fc-01TEST',
      'Modal-Input-Id': 'in-01TEST',
      'x-modal-trace-id': 'trace',
      'X-Modal-Region': 'us-east',
      server: 'uvicorn',
      via: '1.1 modal-proxy',
      'x-backend-kept': 'yes',
      'access-control-allow-origin': ALLOWED_ORIGIN,
      vary: 'Origin',
      'cache-control': 'public, max-age=3600',
    });
  await withEdgeRuntime({ responder }, async () => {
    const response = await workerFetch(edgeRequest('/v1/field/assignments', { headers: { origin: ALLOWED_ORIGIN } }), makeEnv());
    const names = [...response.headers.keys()];
    assert.deepEqual(names.filter((name) => name.startsWith('modal-') || name.startsWith('x-modal-')), []);
    assert.equal(response.headers.get('server'), null);
    assert.equal(response.headers.get('via'), null);
    assert.equal(response.headers.get('x-backend-kept'), 'yes');
    assert.equal(response.headers.get('content-type'), 'application/json; charset=utf-8');
    assert.equal(response.headers.get('access-control-allow-origin'), ALLOWED_ORIGIN);
    assert.equal(response.headers.get('vary'), 'Origin');
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(response.headers.get('x-musitu-edge'), EDGE_MARKER);
    assert.equal(response.headers.get('x-musitu-edge-version'), EDGE_VERSION);
  });
});

test('W-07: caller cf-*, x-musitu-edge, modal-* and host headers are not forwarded upstream', async () => {
  await withEdgeRuntime(async (upstream) => {
    const request = edgeRequest('/v1/field/assignments', {
      headers: {
        host: 'evil.example',
        'cf-connecting-ip': '198.51.100.99',
        'cf-ray': '0123456789abcdef-IAD',
        'cf-ipcountry': 'KE',
        'cf-visitor': '{"scheme":"https"}',
        'cf-worker': 'evil.example',
        'cf-access-jwt-assertion': 'forged',
        'x-musitu-edge': 'spoofed-by-caller',
        'modal-key': 'caller-key',
        'Modal-Secret': 'caller-secret',
        'modal-environment': 'caller-env',
        'x-modal-anything': 'caller',
      },
    });
    assert.equal((await workerFetch(request, makeEnv())).status, 200);
    const forwarded = upstream.last.headers;
    const names = [...forwarded.keys()];
    assert.deepEqual(names.filter((name) => name.startsWith('cf-')), []);
    assert.deepEqual(names.filter((name) => name.startsWith('x-modal-')), []);
    assert.deepEqual(names.filter((name) => name.startsWith('modal-')).sort(), ['modal-key', 'modal-secret']);
    assert.equal(forwarded.get('modal-key'), MODAL_KEY);
    assert.equal(forwarded.get('modal-secret'), MODAL_SECRET);
    assert.equal(forwarded.get('x-musitu-edge'), EDGE_MARKER);
    assert.equal(forwarded.get('host'), null, 'fetch() derives Host from the Modal origin');
    assert.equal(new URL(upstream.last.url).origin, MODAL_ORIGIN);
  });
});

test('W-07: contract headers reach the backend unchanged, with an exact Content-Length', async () => {
  await withEdgeRuntime(async (upstream) => {
    const chunk = patternBytes(4096);
    const headers = {
      origin: ALLOWED_ORIGIN,
      accept: 'application/json',
      authorization: 'Bearer field-device-token',
      'content-type': 'application/octet-stream',
      'x-musitu-chunk-sha256': 'ab'.repeat(32),
      'user-agent': 'MUSITU-FORGE-client/test',
    };
    const response = await workerFetch(
      edgeRequest('/v1/custody/uploads/S-9/chunks/3', { method: 'PUT', headers, body: chunk }),
      makeEnv(),
    );
    assert.equal(response.status, 200);
    const call = upstream.last;
    assert.equal(call.method, 'PUT');
    assert.equal(call.url, `${MODAL_ORIGIN}/v1/custody/uploads/S-9/chunks/3`);
    for (const [name, value] of Object.entries(headers)) assert.equal(call.headers.get(name), value, name);
    assert.equal(call.headers.get('x-musitu-client-protocol'), DIGEST);
    assert.equal(call.headers.get('content-length'), '4096');
    assert.ok(call.body.equals(Buffer.from(chunk)));
    assert.equal(call.redirect, 'manual');
  });
});

test('W-07: redirects are not followed and backend status codes pass through', async () => {
  const responder = (call) =>
    call.url.endsWith('/redirect')
      ? new Response(null, { status: 302, headers: { location: '/v1/health' } })
      : jsonResponse({ error: 'bearer_session_unknown', schema: 'musitu.forge.api_error.v1' }, 401);
  await withEdgeRuntime({ responder }, async (upstream) => {
    const redirect = await workerFetch(edgeRequest('/v1/redirect'), makeEnv());
    assert.equal(redirect.status, 302);
    assert.equal(redirect.headers.get('location'), '/v1/health');
    const denied = await workerFetch(edgeRequest('/v1/field/assignments', { headers: { authorization: 'Bearer nope' } }), makeEnv());
    assert.equal(denied.status, 401);
    assert.deepEqual(JSON.parse(await denied.text()), { error: 'bearer_session_unknown', schema: 'musitu.forge.api_error.v1' });
    assert.equal(upstream.calls.length, 2);
  });
});
