// W-08: edge-generated JSON errors carry CORS headers for allowed origins only, so
// browser code on those origins can read them.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ALLOWED_ORIGIN,
  CANONICAL_ORIGIN,
  EDGE_SCHEMA,
  FOREIGN_ORIGIN,
  MAX_BODY_BYTES,
  edgeRequest,
  jsonResponse,
  makeEnv,
  readJson,
  withEdgeRuntime,
  workerFetch,
} from './harness.mjs';

const failingResponder = () => {
  throw new TypeError('fetch failed');
};

// Every Worker-generated error that is not decided by the Origin itself.
// Each case: { status, error, send(originHeaders) => Promise<Response> }.
const NON_PREFLIGHT_ERRORS = [
  { status: 405, error: 'method_not_allowed', send: (h) => workerFetch(edgeRequest('/v1/x', { method: 'DELETE', headers: h }), makeEnv()) },
  { status: 404, error: 'route_not_found', send: (h) => workerFetch(edgeRequest('/admin', { headers: h }), makeEnv()) },
  { status: 401, error: 'protocol_digest_mismatch', send: (h) => workerFetch(edgeRequest('/v1/x', { digest: null, headers: h }), makeEnv()) },
  {
    status: 411,
    error: 'content_length_required',
    send: (h) =>
      workerFetch(
        edgeRequest('/v1/x', {
          method: 'POST',
          contentLength: null,
          body: new ReadableStream({ start(c) { c.enqueue(new Uint8Array(4)); c.close(); } }),
          headers: h,
        }),
        makeEnv(),
      ),
  },
  {
    status: 413,
    error: 'request_too_large',
    send: (h) => workerFetch(edgeRequest('/v1/x', { method: 'PUT', contentLength: MAX_BODY_BYTES + 1, headers: h }), makeEnv()),
  },
  {
    status: 400,
    error: 'transfer_encoding_not_supported',
    send: (h) => workerFetch(edgeRequest('/v1/x', { headers: { ...h, 'transfer-encoding': 'chunked' } }), makeEnv()),
  },
  {
    status: 503,
    error: 'forge_db_not_configured',
    send: (h) => workerFetch(edgeRequest('/v1/x', { headers: h }), makeEnv({ FORGE_DB: undefined })),
  },
  {
    status: 503,
    error: 'edge_rate_state_unavailable',
    send: (h) => {
      const env = makeEnv();
      env.FORGE_DB.failWhen(() => true);
      return workerFetch(edgeRequest('/v1/x', { headers: h }), env);
    },
  },
  {
    status: 429,
    error: 'edge_rate_limit_exceeded',
    send: async (h) => {
      const env = makeEnv({ FORGE_EDGE_RPM_LIMIT: '1' });
      await (await workerFetch(edgeRequest('/v1/x', { headers: h }), env)).arrayBuffer();
      return workerFetch(edgeRequest('/v1/x', { headers: h }), env);
    },
  },
  {
    status: 503,
    error: 'private_runtime_not_configured',
    send: (h) => workerFetch(edgeRequest('/v1/x', { headers: h }), makeEnv({ MODAL_ORIGIN: undefined })),
  },
  {
    status: 503,
    error: 'private_runtime_unavailable',
    send: (h) => withEdgeRuntime({ responder: failingResponder }, () => workerFetch(edgeRequest('/v1/x', { headers: h }), makeEnv())),
  },
];

// Preflight denials that are only reachable once the Origin has been accepted.
const PREFLIGHT_ERRORS_FOR_ALLOWED_ORIGIN = [
  {
    status: 405,
    error: 'cors_method_denied',
    send: (h) =>
      workerFetch(edgeRequest('/v1/x', { method: 'OPTIONS', headers: { ...h, 'access-control-request-method': 'DELETE' } }), makeEnv()),
  },
  {
    status: 403,
    error: 'cors_header_denied',
    send: (h) =>
      workerFetch(
        edgeRequest('/v1/x', {
          method: 'OPTIONS',
          headers: { ...h, 'access-control-request-method': 'GET', 'access-control-request-headers': 'x-evil' },
        }),
        makeEnv(),
      ),
  },
];

const LOOKALIKE_ORIGINS = [
  FOREIGN_ORIGIN,
  '*',
  'null',
  'http://mftintelligence.com',
  'https://mftintelligence.com.attacker.example',
  'https://evil.mftintelligence.com',
  'https://MFTINTELLIGENCE.com',
  'https://mftintelligence.com/',
  'https://mftintelligence.com, https://mftintelligence.com',
];

test('W-08: edge errors for an allowed Origin carry that origin and Vary: Origin', async () => {
  await withEdgeRuntime(async () => {
    for (const origin of [ALLOWED_ORIGIN, CANONICAL_ORIGIN]) {
      for (const { status, error, send } of [...NON_PREFLIGHT_ERRORS, ...PREFLIGHT_ERRORS_FOR_ALLOWED_ORIGIN]) {
        const response = await send({ origin });
        assert.equal(response.status, status, error);
        assert.equal(response.headers.get('access-control-allow-origin'), origin, `${error} ACAO`);
        assert.equal(response.headers.get('vary'), 'Origin', `${error} Vary`);
        assert.deepEqual(await readJson(response), { schema: EDGE_SCHEMA, error });
      }
    }
  });
});

test('W-08: edge errors never carry CORS headers for other, look-alike or absent origins', async () => {
  await withEdgeRuntime(async () => {
    for (const headers of [...LOOKALIKE_ORIGINS.map((origin) => ({ origin })), {}]) {
      for (const { status, error, send } of NON_PREFLIGHT_ERRORS) {
        const label = `${error} for ${headers.origin ?? '(no Origin)'}`;
        const response = await send(headers);
        assert.equal(response.status, status, label);
        assert.equal(response.headers.get('access-control-allow-origin'), null, label);
        assert.equal(response.headers.get('vary'), null, label);
        assert.deepEqual(await readJson(response), { schema: EDGE_SCHEMA, error }, label);
      }
    }
  });
});

test('W-08: preflights from other or absent origins are denied without CORS headers', async () => {
  await withEdgeRuntime(async () => {
    const missing = await workerFetch(edgeRequest('/v1/x', { method: 'OPTIONS', headers: { 'access-control-request-method': 'GET' } }), makeEnv());
    assert.equal(missing.status, 400);
    assert.equal(missing.headers.get('access-control-allow-origin'), null);
    for (const origin of LOOKALIKE_ORIGINS) {
      const response = await workerFetch(
        edgeRequest('/v1/x', { method: 'OPTIONS', headers: { origin, 'access-control-request-method': 'GET' } }),
        makeEnv(),
      );
      assert.equal(response.status, 403, origin);
      assert.deepEqual(await readJson(response), { schema: EDGE_SCHEMA, error: 'cors_origin_denied' });
      assert.equal(response.headers.get('access-control-allow-origin'), null, origin);
      assert.equal(response.headers.get('vary'), null, origin);
    }
  });
});

test('W-08: proxied responses keep the backend CORS decision; the Worker adds none', async () => {
  const noCors = () => jsonResponse({ schema: 'musitu.forge.test_echo.v1' }, 200);
  await withEdgeRuntime({ responder: noCors }, async () => {
    const response = await workerFetch(edgeRequest('/v1/field/assignments', { headers: { origin: ALLOWED_ORIGIN } }), makeEnv());
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('access-control-allow-origin'), null);
  });
  await withEdgeRuntime(async () => {
    const response = await workerFetch(edgeRequest('/v1/field/assignments', { headers: { origin: ALLOWED_ORIGIN } }), makeEnv());
    assert.equal(response.headers.get('access-control-allow-origin'), ALLOWED_ORIGIN, 'backend ACAO passes through');
    const foreign = await workerFetch(edgeRequest('/v1/health', { digest: null, headers: { origin: FOREIGN_ORIGIN } }), makeEnv());
    assert.equal(foreign.status, 403, 'the backend still refuses foreign origins itself');
    assert.equal(foreign.headers.get('access-control-allow-origin'), null);
  });
});
