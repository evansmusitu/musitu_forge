// The 7 behaviours of the original pre-deployment preflight for blob 918ec9ba
// (evidence/deployment/MUSITU_FORGE_AXIOM_PARITY_PREFLIGHT_20260913.json,
// "verified_behaviors"), re-expressed against the hardened Worker.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  DIGEST,
  EDGE_MARKER,
  EDGE_SCHEMA,
  MODAL_KEY,
  MODAL_ORIGIN,
  MODAL_SECRET,
  edgeRequest,
  makeEnv,
  readJson,
  statusesOf,
  withEdgeRuntime,
  workerFetch,
} from './harness.mjs';

test('original 1/7: unsupported methods close with 405 before anything else runs', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv();
    for (const method of ['DELETE', 'PATCH', 'HEAD', 'PURGE']) {
      const response = await workerFetch(edgeRequest('/v1/field/assignments', { method }), env);
      assert.equal(response.status, 405, method);
      assert.equal(response.headers.get('allow'), 'GET, POST, PUT, OPTIONS', method);
      if (method !== 'HEAD') assert.deepEqual(await readJson(response), { schema: EDGE_SCHEMA, error: 'method_not_allowed' });
    }
    assert.equal(upstream.calls.length, 0);
    assert.equal(env.FORGE_DB.log.length, 0);
  });
});

test('original 2/7: paths outside /v1/ close with 404', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv();
    for (const path of ['/', '/admin', '/v1', '/v2/health', '/V1/health', '/health']) {
      const response = await workerFetch(edgeRequest(path), env);
      assert.equal(response.status, 404, path);
      assert.deepEqual(await readJson(response), { schema: EDGE_SCHEMA, error: 'route_not_found' });
    }
    assert.equal(upstream.calls.length, 0);
  });
});

test('original 3/7: a protocol digest mismatch closes before the private runtime and D1', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv();
    const cases = [
      edgeRequest('/v1/field/assignments', { digest: null }),
      edgeRequest('/v1/field/assignments', { digest: '0'.repeat(64) }),
      edgeRequest('/v1/custody/uploads', { method: 'POST', digest: DIGEST.toUpperCase(), body: '{}' }),
    ];
    for (const request of cases) {
      const response = await workerFetch(request, env);
      assert.equal(response.status, 401);
      assert.deepEqual(await readJson(response), { schema: EDGE_SCHEMA, error: 'protocol_digest_mismatch' });
    }
    // An unconfigured digest never matches, not even an empty supplied value.
    const unconfigured = makeEnv({ FORGE_PROTOCOL_DIGEST: undefined });
    const response = await workerFetch(edgeRequest('/v1/field/assignments', { headers: { 'x-musitu-client-protocol': '' } }), unconfigured);
    assert.equal(response.status, 401);
    assert.equal(upstream.calls.length, 0);
    assert.equal(env.FORGE_DB.log.length, 0);
  });
});

test('original 4/7: missing or unsafe private runtime configuration closes with 503', async () => {
  await withEdgeRuntime(async (upstream) => {
    const cases = [
      [{ MODAL_ORIGIN: undefined }, 'private_runtime_not_configured'],
      [{ MODAL_KEY: undefined }, 'private_runtime_not_configured'],
      [{ MODAL_SECRET: '' }, 'private_runtime_not_configured'],
      [{ MODAL_ORIGIN: 'not a url' }, 'private_runtime_origin_invalid'],
      [{ MODAL_ORIGIN: 'http://forge-backend.modal.invalid' }, 'private_runtime_https_required'],
    ];
    for (const [overrides, error] of cases) {
      const response = await workerFetch(edgeRequest('/v1/field/assignments'), makeEnv(overrides));
      assert.equal(response.status, 503, error);
      assert.deepEqual(await readJson(response), { schema: EDGE_SCHEMA, error });
    }
    assert.equal(upstream.calls.length, 0);
  });
});

test('original 5/7: caller Modal credentials are stripped and the edge credentials injected', async () => {
  await withEdgeRuntime(async (upstream) => {
    const request = edgeRequest('/v1/field/assignments?technician_id=T-1', {
      headers: { 'Modal-Key': 'caller-key', 'Modal-Secret': 'caller-secret', authorization: 'Bearer caller-bearer' },
    });
    const response = await workerFetch(request, makeEnv());
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('x-musitu-edge'), EDGE_MARKER);
    const call = upstream.last;
    assert.equal(call.url, `${MODAL_ORIGIN}/v1/field/assignments?technician_id=T-1`);
    assert.equal(call.headers.get('modal-key'), MODAL_KEY);
    assert.equal(call.headers.get('modal-secret'), MODAL_SECRET);
    assert.equal(call.headers.get('authorization'), 'Bearer caller-bearer');
    assert.equal(call.headers.get('x-musitu-edge'), EDGE_MARKER);
    assert.equal(call.redirect, 'manual');
  });
});

test('original 6/7: the D1 rate gate returns 429 after the configured limit', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv({ FORGE_EDGE_RPM_LIMIT: '2' });
    const send = () => edgeRequest('/v1/field/assignments', { headers: { authorization: 'Bearer one' } });
    const statuses = await statusesOf(env, 3, send);
    assert.deepEqual(statuses, [200, 200, 429]);
    const limited = await workerFetch(send(), env);
    assert.equal(limited.status, 429);
    assert.equal(limited.headers.get('retry-after'), '60');
    assert.deepEqual(await readJson(limited), { schema: EDGE_SCHEMA, error: 'edge_rate_limit_exceeded' });
    assert.equal(upstream.calls.length, 2);
  });
});

test('original 7/7: a private runtime failure is normalised to 503', async () => {
  const responder = () => {
    throw new TypeError('fetch failed');
  };
  await withEdgeRuntime({ responder }, async () => {
    const response = await workerFetch(edgeRequest('/v1/field/assignments'), makeEnv());
    assert.equal(response.status, 503);
    assert.deepEqual(await readJson(response), { schema: EDGE_SCHEMA, error: 'private_runtime_unavailable' });
  });
});
