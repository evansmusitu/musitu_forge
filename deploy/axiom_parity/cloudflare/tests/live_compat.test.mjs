// Compatibility with the live edge as observed on 2026-11-30 (LIVE_BOUNDARY_PROBE_RECEIPT,
// 13/13 cases against https://forge.mftintelligence.com). Expected body hashes and
// lengths below are copied from that receipt.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ALLOWED_ORIGIN,
  DIGEST,
  EDGE_MARKER,
  EDGE_VERSION,
  FOREIGN_ORIGIN,
  MODAL_ORIGIN,
  edgeRequest,
  jsonResponse,
  makeEnv,
  sha256Hex,
  withEdgeRuntime,
  workerFetch,
} from './harness.mjs';

async function bodyFingerprint(response) {
  const bytes = Buffer.from(await response.arrayBuffer());
  return { sha256: sha256Hex(bytes), length: bytes.length };
}

test('live: edge error bodies are byte-identical to the live receipt', async () => {
  await withEdgeRuntime(async () => {
    const cases = [
      {
        name: 'missing_protocol_digest_denied_at_edge',
        request: edgeRequest('/v1/field/assignments', { digest: null, headers: { accept: 'application/json' } }),
        status: 401,
        sha256: 'c28dd31351bc1bd79f468a2fd4604bef32c2b901ab77c73b91761d13413a6fbd',
        length: 80,
      },
      {
        name: 'wrong_protocol_digest_denied_at_edge',
        request: edgeRequest('/v1/field/assignments', { digest: '0'.repeat(64) }),
        status: 401,
        sha256: 'c28dd31351bc1bd79f468a2fd4604bef32c2b901ab77c73b91761d13413a6fbd',
        length: 80,
      },
      {
        name: 'unsupported_method_denied_at_edge',
        request: edgeRequest('/v1/field/assignments', { method: 'DELETE' }),
        status: 405,
        sha256: '815555c501b12109d56794c427ccb0747c8851571dd92e405f9b8454b77b99a4',
        length: 74,
      },
      {
        name: 'non_v1_path_not_found_at_edge',
        request: edgeRequest('/admin', { digest: null }),
        status: 404,
        sha256: '34e4e2d942abb891deda606a661a4c396f860dc55e7b8932e6e552cef5ee25f2',
        length: 71,
      },
      {
        name: 'preflight_foreign_origin_denied',
        request: edgeRequest('/v1/field/assignments', {
          method: 'OPTIONS',
          digest: null,
          headers: { origin: FOREIGN_ORIGIN, 'access-control-request-method': 'GET', 'access-control-request-headers': 'authorization' },
        }),
        status: 403,
        sha256: '51f6c82d5ef482a8290c44e971e860123014609ed3d265152281f9b1b63bbf08',
        length: 74,
      },
    ];
    for (const { name, request, status, sha256, length } of cases) {
      const response = await workerFetch(request, makeEnv());
      assert.equal(response.status, status, name);
      assert.equal(response.headers.get('access-control-allow-origin'), null, name);
      assert.deepEqual(await bodyFingerprint(response), { sha256, length }, name);
    }
  });
});

test('live: the allowed preflight keeps the live 204 header set and empty body', async () => {
  const response = await workerFetch(
    edgeRequest('/v1/field/assignments', {
      method: 'OPTIONS',
      digest: null,
      headers: {
        origin: ALLOWED_ORIGIN,
        'access-control-request-method': 'GET',
        'access-control-request-headers': 'authorization, content-type, x-musitu-client-protocol',
      },
    }),
    makeEnv(),
  );
  assert.equal(response.status, 204);
  assert.deepEqual(await bodyFingerprint(response), {
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    length: 0,
  });
  const expected = {
    'access-control-allow-headers': 'authorization, content-type, x-musitu-client-protocol',
    'access-control-allow-methods': 'GET, POST, PUT',
    'access-control-allow-origin': ALLOWED_ORIGIN,
    'access-control-max-age': '600',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    vary: 'Origin',
    'x-content-type-options': 'nosniff',
  };
  for (const [name, value] of Object.entries(expected)) assert.equal(response.headers.get(name), value, name);
});

test('live: health with an allowed Origin passes the backend ACAO through and is marked', async () => {
  await withEdgeRuntime(async (upstream) => {
    const response = await workerFetch(
      edgeRequest('/v1/health', { digest: null, headers: { origin: ALLOWED_ORIGIN, accept: 'application/json' } }),
      makeEnv(),
    );
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('access-control-allow-origin'), ALLOWED_ORIGIN);
    assert.equal(response.headers.get('x-musitu-edge'), EDGE_MARKER);
    assert.equal(response.headers.get('modal-function-call-id'), null, 'the live leak is gone');
    assert.equal(upstream.last.headers.get('origin'), ALLOWED_ORIGIN, 'Origin reaches the backend');
  });
});

test('live: the health query string is forwarded unchanged', async () => {
  await withEdgeRuntime(async (upstream) => {
    const response = await workerFetch(edgeRequest('/v1/health?probe=1', { digest: null }), makeEnv());
    assert.equal(response.status, 200);
    assert.equal(upstream.last.url, `${MODAL_ORIGIN}/v1/health?probe=1`);
  });
});

test('live: backend denials (bearer, activation code) pass through unchanged', async () => {
  const responder = (call) => {
    const path = new URL(call.url).pathname;
    const error = path === '/v1/device/session' ? 'activation_code_not_authorized' : 'bearer_session_unknown';
    return jsonResponse({ error, schema: 'musitu.forge.api_error.v1' }, 401);
  };
  await withEdgeRuntime({ responder }, async () => {
    const bearer = await workerFetch(
      edgeRequest('/v1/custody/uploads', {
        method: 'POST',
        headers: { authorization: 'Bearer invalid', 'content-type': 'application/json' },
        body: '{"schema":"musitu.forge.custody_upload_intent.v1"}',
      }),
      makeEnv(),
    );
    assert.equal(bearer.status, 401);
    assert.equal(JSON.parse(await bearer.text()).error, 'bearer_session_unknown');
    const activation = await workerFetch(
      edgeRequest('/v1/device/session', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ schema: 'musitu.forge.device_activation_request.v1', protocol_digest: DIGEST }),
      }),
      makeEnv(),
    );
    assert.equal(activation.status, 401);
    assert.equal(JSON.parse(await activation.text()).error, 'activation_code_not_authorized');
  });
});

test('version: x-musitu-edge-version is on edge errors, preflights and proxied responses', async () => {
  await withEdgeRuntime(async () => {
    const responses = [
      await workerFetch(edgeRequest('/admin'), makeEnv()),
      await workerFetch(edgeRequest('/v1/x', { digest: null }), makeEnv()),
      await workerFetch(
        edgeRequest('/v1/x', { method: 'OPTIONS', headers: { origin: ALLOWED_ORIGIN, 'access-control-request-method': 'GET' } }),
        makeEnv(),
      ),
      await workerFetch(edgeRequest('/v1/health', { digest: null }), makeEnv()),
      await workerFetch(edgeRequest('/v1/field/assignments'), makeEnv()),
    ];
    for (const response of responses) assert.equal(response.headers.get('x-musitu-edge-version'), EDGE_VERSION);
    assert.equal(EDGE_VERSION, 'forge-edge-v2-20261130');
  });
});
