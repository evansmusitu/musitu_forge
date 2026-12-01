// W-02: /v1/health is rate limited per IP but never depends on D1 and never on the digest.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  EDGE_SCHEMA,
  edgeRequest,
  makeEnv,
  readJson,
  repeat,
  statusesOf,
  withEdgeRuntime,
  workerFetch,
} from './harness.mjs';

test('W-02: a health flood from one IP gets 429 at FORGE_EDGE_HEALTH_RPM_LIMIT', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv({ FORGE_EDGE_HEALTH_RPM_LIMIT: '3' });
    const statuses = await statusesOf(env, 5, () => edgeRequest('/v1/health', { ip: '203.0.113.80', digest: null }));
    assert.deepEqual(statuses, [200, 200, 200, 429, 429]);
    assert.equal(upstream.calls.length, 3, 'the backend is woken only while within the limit');
    const limited = await workerFetch(edgeRequest('/v1/health', { ip: '203.0.113.80', digest: null }), env);
    assert.deepEqual(await readJson(limited), { schema: EDGE_SCHEMA, error: 'edge_rate_limit_exceeded' });
    assert.equal(limited.headers.get('retry-after'), '60');
    assert.equal((await workerFetch(edgeRequest('/v1/health', { ip: '203.0.113.81', digest: null }), env)).status, 200);
  });
});

test('W-02: the default health limit is 120 per IP per minute', async () => {
  await withEdgeRuntime(async () => {
    const statuses = await statusesOf(makeEnv(), 121, () => edgeRequest('/v1/health', { digest: null }));
    assert.deepEqual(statuses, [...repeat(200, 120), 429]);
  });
});

test('W-02: health stays exempt from the protocol-digest gate', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv();
    for (const digest of [null, '0'.repeat(64)]) {
      const response = await workerFetch(edgeRequest('/v1/health', { digest }), env);
      assert.equal(response.status, 200);
      assert.equal((await readJson(response)).schema, 'musitu.forge.health.v1');
    }
    assert.equal(upstream.calls.length, 2);
  });
});

test('W-02: health is still served when FORGE_DB is missing; other routes fail closed', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv({ FORGE_DB: undefined });
    const health = await statusesOf(env, 130, () => edgeRequest('/v1/health', { digest: null }));
    assert.deepEqual(health, repeat(200, 130), 'only the health bucket is skipped');
    const other = await workerFetch(edgeRequest('/v1/field/assignments'), env);
    assert.equal(other.status, 503);
    assert.deepEqual(await readJson(other), { schema: EDGE_SCHEMA, error: 'forge_db_not_configured' });
    assert.equal(upstream.calls.length, 130);
  });
});

test('W-02: health is still served when D1 fails; other routes return 503 edge_rate_state_unavailable', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv();
    env.FORGE_DB.failWhen(() => true);
    const health = await workerFetch(edgeRequest('/v1/health', { digest: null }), env);
    assert.equal(health.status, 200);
    const other = await workerFetch(edgeRequest('/v1/field/assignments'), env);
    assert.equal(other.status, 503);
    assert.deepEqual(await readJson(other), { schema: EDGE_SCHEMA, error: 'edge_rate_state_unavailable' });
    assert.equal(upstream.calls.length, 1);
  });
});

test('W-02: the health bucket is separate from the general IP bucket', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_RPM_LIMIT: '1', FORGE_EDGE_HEALTH_RPM_LIMIT: '4' });
    assert.deepEqual(await statusesOf(env, 2, () => edgeRequest('/v1/field/assignments')), [200, 429]);
    assert.deepEqual(await statusesOf(env, 5, () => edgeRequest('/v1/health', { digest: null })), [200, 200, 200, 200, 429]);
  });
});

test('W-02: random Authorization headers do not reset the health bucket', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_HEALTH_RPM_LIMIT: '2' });
    const statuses = await statusesOf(env, 3, (index) =>
      edgeRequest('/v1/health', { digest: null, headers: { authorization: `Bearer health-${index}` } }),
    );
    assert.deepEqual(statuses, [200, 200, 429]);
  });
});

test('W-02: every method on /v1/health shares the health bucket', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_HEALTH_RPM_LIMIT: '2' });
    const methods = ['GET', 'POST', 'PUT'];
    const statuses = await statusesOf(env, 3, (index) => edgeRequest('/v1/health', { method: methods[index], digest: null }));
    assert.deepEqual(statuses, [200, 200, 429]);
  });
});
