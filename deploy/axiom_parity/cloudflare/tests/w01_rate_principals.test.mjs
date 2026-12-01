// W-01: a fresh random Authorization per request must not buy a fresh rate bucket.

import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import {
  EDGE_SCHEMA,
  MINUTE,
  edgeRequest,
  makeEnv,
  readJson,
  repeat,
  sha256Hex,
  statusesOf,
  withEdgeRuntime,
  workerFetch,
} from './harness.mjs';

const randomBearer = () => `Bearer ${randomBytes(24).toString('base64url')}`;
const activationBody = JSON.stringify({
  schema: 'musitu.forge.device_activation_request.v1',
  activation_code: 'x'.repeat(32),
  device_label: 'test device',
});
const activation = (ip, extra = {}) =>
  edgeRequest('/v1/device/session', {
    method: 'POST',
    ip,
    headers: { 'content-type': 'application/json' },
    body: activationBody,
    ...extra,
  });

test('W-01: a random-Authorization flood from one IP is cut off at the IP limit', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv({ FORGE_EDGE_RPM_LIMIT: '5' });
    const flood = await statusesOf(env, 8, () =>
      edgeRequest('/v1/field/assignments', { ip: '203.0.113.10', headers: { authorization: randomBearer() } }),
    );
    assert.deepEqual(flood, [...repeat(200, 5), ...repeat(429, 3)]);
    assert.equal(upstream.calls.length, 5);
    assert.equal(env.FORGE_DB.countFor('ip:203.0.113.10'), 8);

    const otherIp = await workerFetch(
      edgeRequest('/v1/field/assignments', { ip: '203.0.113.11', headers: { authorization: randomBearer() } }),
      env,
    );
    assert.equal(otherIp.status, 200);
  });
});

test('W-01: one credential spread over many IPs is cut off at the credential limit', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_RPM_LIMIT: '3' });
    const statuses = await statusesOf(env, 5, (index) =>
      edgeRequest('/v1/field/assignments', { ip: `192.0.2.${index + 1}`, headers: { authorization: 'Bearer shared' } }),
    );
    assert.deepEqual(statuses, [200, 200, 200, 429, 429]);
  });
});

test('W-01: the IP bucket and the credential bucket must both pass', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_RPM_LIMIT: '2' });
    const send = (ip, bearer) =>
      workerFetch(edgeRequest('/v1/field/assignments', { ip, headers: { authorization: bearer } }), env).then((r) => r.status);
    assert.equal(await send('IP-A', 'Bearer X'), 200); // ip A 1, X 1
    assert.equal(await send('IP-A', 'Bearer Y'), 200); // ip A 2, Y 1
    assert.equal(await send('IP-A', 'Bearer Z'), 429); // ip A 3 > 2
    assert.equal(await send('IP-B', 'Bearer X'), 200); // ip B 1, X 2
    assert.equal(await send('IP-C', 'Bearer X'), 429); // X 3 > 2
  });
});

test('W-01: an activation flood is cut off at the default activation limit of 10/min', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv();
    const statuses = await statusesOf(env, 12, () => activation('203.0.113.20'));
    assert.deepEqual(statuses, [...repeat(200, 10), 429, 429]);
    assert.equal(upstream.calls.length, 10);
    const limited = await workerFetch(activation('203.0.113.20'), env);
    assert.deepEqual(await readJson(limited), { schema: EDGE_SCHEMA, error: 'edge_rate_limit_exceeded' });
    assert.equal(limited.headers.get('retry-after'), '60');

    assert.equal((await workerFetch(activation('203.0.113.21'), env)).status, 200);
  });
});

test('W-01: random Authorization headers do not reset the activation bucket', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_ACTIVATION_RPM_LIMIT: '3' });
    const statuses = await statusesOf(env, 5, () =>
      activation('203.0.113.30', { headers: { 'content-type': 'application/json', authorization: randomBearer() } }),
    );
    assert.deepEqual(statuses, [200, 200, 200, 429, 429]);
  });
});

test('W-01: FORGE_EDGE_ACTIVATION_RPM_LIMIT is honoured and clamped to 1..600', async () => {
  await withEdgeRuntime(async () => {
    for (const [value, allowed] of [['4', 4], ['0', 1], ['-3', 1]]) {
      const env = makeEnv({ FORGE_EDGE_ACTIVATION_RPM_LIMIT: value });
      const statuses = await statusesOf(env, allowed + 1, () => activation('203.0.113.40'));
      assert.deepEqual(statuses, [...repeat(200, allowed), 429], `limit ${JSON.stringify(value)}`);
    }
    // 100000 clamps to 600. The general limit is raised so only the activation bucket can trip.
    const env = makeEnv({ FORGE_EDGE_ACTIVATION_RPM_LIMIT: '100000', FORGE_EDGE_RPM_LIMIT: '5000' });
    const statuses = await statusesOf(env, 601, () => activation('203.0.113.41'));
    assert.deepEqual(statuses, [...repeat(200, 600), 429]);
  });
});

test('W-01: the activation bucket applies only to POST /v1/device/session', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_ACTIVATION_RPM_LIMIT: '1' });
    const revoke = await statusesOf(env, 3, () =>
      edgeRequest('/v1/device/session/revoke', { method: 'POST', ip: '203.0.113.50', headers: { authorization: 'Bearer r' } }),
    );
    assert.deepEqual(revoke, [200, 200, 200]);
    const get = await statusesOf(env, 3, () => edgeRequest('/v1/device/session', { ip: '203.0.113.50' }));
    assert.deepEqual(get, [200, 200, 200]);
    const post = await statusesOf(env, 2, () => activation('203.0.113.50'));
    assert.deepEqual(post, [200, 429]);
  });
});

test('W-01: activation requests also count against the general IP bucket', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_RPM_LIMIT: '3' });
    assert.deepEqual(await statusesOf(env, 2, () => activation('203.0.113.60')), [200, 200]);
    assert.deepEqual(await statusesOf(env, 2, () => edgeRequest('/v1/field/assignments', { ip: '203.0.113.60' })), [200, 429]);
  });
});

test('W-01: requests without cf-connecting-ip share the "unknown" bucket', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_RPM_LIMIT: '2' });
    const statuses = await statusesOf(env, 3, () =>
      edgeRequest('/v1/field/assignments', { ip: null, headers: { authorization: randomBearer() } }),
    );
    assert.deepEqual(statuses, [200, 200, 429]);
    assert.equal(env.FORGE_DB.countFor('ip:unknown'), 3);
  });
});

test('W-01: D1 keys stay SHA-256 hashes, and the ip:/auth: principals hash as before', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv();
    const bearer = 'Bearer do-not-store-this-token';
    await workerFetch(edgeRequest('/v1/field/assignments', { ip: '203.0.113.70', headers: { authorization: bearer } }), env);
    const keys = env.FORGE_DB.rows().map((row) => row.principal_sha256).sort();
    assert.deepEqual(keys, [sha256Hex(`auth:${bearer}`), sha256Hex('ip:203.0.113.70')].sort());
    for (const row of env.FORGE_DB.rows()) {
      assert.match(row.principal_sha256, /^[0-9a-f]{64}$/);
      assert.equal(row.minute_bucket, MINUTE);
    }
  });
});
