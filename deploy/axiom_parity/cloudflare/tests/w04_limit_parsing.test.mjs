// W-04: limit variables are parsed as integers with a default and a clamp. The original
// Number(env.FORGE_EDGE_RPM_LIMIT || 600) turned "abc" into NaN, and count > NaN is
// always false, so limiting was silently disabled.

import test from 'node:test';
import assert from 'node:assert/strict';

import { edgeRequest, makeEnv, repeat, statusesOf, withEdgeRuntime } from './harness.mjs';

test('W-04: a non-numeric FORGE_EDGE_RPM_LIMIT falls back to the default 600', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_RPM_LIMIT: 'abc' });
    const statuses = await statusesOf(env, 601, () => edgeRequest('/v1/field/assignments'));
    assert.deepEqual(statuses, [...repeat(200, 600), 429]);
  });
});

test('W-04: unusable limit values use the default (health default 120)', async () => {
  await withEdgeRuntime(async () => {
    const unusable = ['NaN', 'abc', '', '   ', '12abc', '1e3', '0x20', 'Infinity', '600.5', '1,000', null, undefined, {}, [], 7.5, Number.NaN];
    for (const value of unusable) {
      const env = makeEnv({ FORGE_EDGE_HEALTH_RPM_LIMIT: value });
      const statuses = await statusesOf(env, 121, () => edgeRequest('/v1/health', { digest: null }));
      assert.deepEqual(statuses, [...repeat(200, 120), 429], `value ${JSON.stringify(value) ?? String(value)}`);
    }
  });
});

test('W-04: integer text and integer numbers are accepted, trimmed and clamped', async () => {
  await withEdgeRuntime(async () => {
    const cases = [
      [' 7 ', 7],
      ['+4', 4],
      ['0003', 3],
      [2, 2],
      ['0', 1],
      ['-7', 1],
    ];
    for (const [value, allowed] of cases) {
      const env = makeEnv({ FORGE_EDGE_HEALTH_RPM_LIMIT: value });
      const statuses = await statusesOf(env, allowed + 1, () => edgeRequest('/v1/health', { digest: null }));
      assert.deepEqual(statuses, [...repeat(200, allowed), 429], `value ${JSON.stringify(value)}`);
    }
  });
});

test('W-04: the activation limit falls back to its default 10 when unusable', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_ACTIVATION_RPM_LIMIT: 'ten' });
    const statuses = await statusesOf(env, 11, () =>
      edgeRequest('/v1/device/session', { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } }),
    );
    assert.deepEqual(statuses, [...repeat(200, 10), 429]);
  });
});

test('W-04: an oversized general limit clamps to 5000', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_EDGE_RPM_LIMIT: '9999999999999999999999' });
    const statuses = await statusesOf(env, 5001, () => edgeRequest('/v1/field/assignments'));
    assert.deepEqual(statuses, [...repeat(200, 5000), 429]);
  });
});
