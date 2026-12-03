// W-05: D1 and other unexpected failures become JSON errors instead of an exception
// (which Cloudflare turns into its HTML error 1101).

import test from 'node:test';
import assert from 'node:assert/strict';

import { EDGE_SCHEMA, edgeRequest, makeEnv, readJson, withEdgeRuntime, workerFetch } from './harness.mjs';

async function expectRateStateUnavailable(env, request = edgeRequest('/v1/field/assignments')) {
  const response = await workerFetch(request, env);
  assert.equal(response.status, 503);
  assert.equal(response.headers.get('content-type'), 'application/json; charset=utf-8');
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await readJson(response), { schema: EDGE_SCHEMA, error: 'edge_rate_state_unavailable' });
}

test('W-05: each kind of D1 failure returns JSON 503 edge_rate_state_unavailable', async () => {
  await withEdgeRuntime(async (upstream) => {
    for (const op of ['prepare', 'bind', 'run', 'first']) {
      const env = makeEnv();
      env.FORGE_DB.failWhen((call) => call.op === op);
      await expectRateStateUnavailable(env);
    }
    // With IP and credential buckets counted in parallel, losing just one of them still fails closed.
    const oneBucketFails = makeEnv();
    let runs = 0;
    oneBucketFails.FORGE_DB.failWhen((call) => call.op === 'run' && ++runs === 2);
    await expectRateStateUnavailable(oneBucketFails, edgeRequest('/v1/field/assignments', { headers: { authorization: 'Bearer b' } }));
    assert.equal(upstream.calls.length, 0, 'fails closed: nothing reaches the backend');
  });
});

test('W-05: a missing or non-numeric bucket count fails closed', async () => {
  await withEdgeRuntime(async (upstream) => {
    for (const result of [null, {}, { request_count: 'many' }]) {
      const env = makeEnv();
      env.FORGE_DB.tamper((call) => call.op === 'first', result);
      await expectRateStateUnavailable(env);
    }
    assert.equal(upstream.calls.length, 0);
  });
});

test('W-05: a FORGE_DB binding without prepare() fails closed', async () => {
  await withEdgeRuntime(async () => {
    await expectRateStateUnavailable(makeEnv({ FORGE_DB: {} }));
    await expectRateStateUnavailable(makeEnv({ FORGE_DB: { prepare: 'not a function' } }));
  });
});

test('W-05: a D1 failure never rejects the fetch handler', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv();
    env.FORGE_DB.failWhen(() => true);
    for (const path of ['/v1/field/assignments', '/v1/health', '/v1/device/session']) {
      const method = path === '/v1/device/session' ? 'POST' : 'GET';
      const response = await workerFetch(edgeRequest(path, { method }), env);
      assert.ok([200, 503].includes(response.status), `${path}: ${response.status}`);
    }
  });
});

test('W-05: an unexpected exception becomes JSON 503 edge_internal_error', async () => {
  await withEdgeRuntime(async () => {
    const env = new Proxy(makeEnv(), {
      get(target, name) {
        if (name === 'FORGE_PROTOCOL_DIGEST') throw new Error('binding exploded');
        return target[name];
      },
    });
    const response = await workerFetch(edgeRequest('/v1/field/assignments'), env);
    assert.equal(response.status, 503);
    assert.deepEqual(await readJson(response), { schema: EDGE_SCHEMA, error: 'edge_internal_error' });
  });
});
