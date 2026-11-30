// W-06: old edge_rate_buckets rows are purged opportunistically, in bounded batches,
// without ever affecting the response.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  FakeExecutionContext,
  MINUTE,
  TEST_IP,
  edgeRequest,
  makeEnv,
  readJson,
  sha256Hex,
  withEdgeRuntime,
  workerFetch,
} from './harness.mjs';

const FORCE_CLEANUP = { random: 0 };

function seedMinutes(db, minutes) {
  for (const minute of minutes) db.seed(sha256Hex(`seed:${minute}`), minute, 3);
}

test('W-06: cleanup runs through ctx.waitUntil and deletes only rows older than 10 minutes', async () => {
  await withEdgeRuntime(FORCE_CLEANUP, async () => {
    const env = makeEnv();
    seedMinutes(env.FORGE_DB, [MINUTE - 30, MINUTE - 11, MINUTE - 10, MINUTE - 1]);
    const ctx = new FakeExecutionContext();
    const response = await workerFetch(edgeRequest('/v1/field/assignments'), env, ctx);
    assert.equal(response.status, 200);
    assert.equal(ctx.waitUntilPromises.length, 1);
    await ctx.settle();
    const deletes = env.FORGE_DB.executed('bounded_delete');
    assert.equal(deletes.length, 1);
    assert.deepEqual(deletes[0].args, [MINUTE - 10, 500]);
    const remaining = env.FORGE_DB.rows().map((row) => row.minute_bucket).sort((a, b) => a - b);
    assert.deepEqual(remaining, [MINUTE - 10, MINUTE - 1, MINUTE]);
  });
});

// sqlite_d1.test.mjs checks the oldest-first ordering on the real engine.
test('W-06: one cleanup deletes at most 500 rows', async () => {
  await withEdgeRuntime(FORCE_CLEANUP, async () => {
    const env = makeEnv();
    for (let index = 0; index < 1200; index += 1) env.FORGE_DB.seed(sha256Hex(`old:${index}`), MINUTE - 1000 + (index % 900), 1);
    const ctx = new FakeExecutionContext();
    await workerFetch(edgeRequest('/v1/field/assignments'), env, ctx);
    await ctx.settle();
    const [cleanup] = env.FORGE_DB.executed('bounded_delete');
    assert.deepEqual(cleanup.args, [MINUTE - 10, 500]);
    assert.equal(env.FORGE_DB.rows().filter((row) => row.minute_bucket < MINUTE - 10).length, 700);
    assert.equal(env.FORGE_DB.countFor(`ip:${TEST_IP}`), 1, 'the current bucket is untouched');
  });
});

test('W-06: cleanup is scheduled only when Math.random() < 1/64', async () => {
  for (const [random, expected] of [[0.015, 1], [1 / 64, 0], [0.5, 0], [0.999, 0]]) {
    await withEdgeRuntime({ random }, async () => {
      const env = makeEnv();
      const ctx = new FakeExecutionContext();
      await workerFetch(edgeRequest('/v1/field/assignments'), env, ctx);
      await ctx.settle();
      assert.equal(env.FORGE_DB.executed('bounded_delete').length, expected, `random=${random}`);
      assert.equal(ctx.waitUntilPromises.length, expected);
    });
  }
});

test('W-06: a failing cleanup does not affect the response and never rejects', async () => {
  await withEdgeRuntime(FORCE_CLEANUP, async (upstream) => {
    for (const op of ['prepare', 'bind', 'run']) {
      const env = makeEnv();
      env.FORGE_DB.failWhen((call) => call.kind === 'bounded_delete' && call.op === op);
      const ctx = new FakeExecutionContext();
      const response = await workerFetch(edgeRequest('/v1/field/assignments'), env, ctx);
      assert.equal(response.status, 200, op);
      assert.equal((await readJson(response)).schema, 'musitu.forge.test_echo.v1');
      const settled = await ctx.settle();
      assert.deepEqual(settled.map((result) => result.status), ['fulfilled'], op);
    }
    assert.equal(upstream.calls.length, 3);
  });
});

test('W-06: cleanup without ctx, or with a throwing waitUntil, is harmless', async () => {
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on('unhandledRejection', onUnhandled);
  try {
    await withEdgeRuntime(FORCE_CLEANUP, async () => {
      const env = makeEnv();
      env.FORGE_DB.failWhen((call) => call.kind === 'bounded_delete');
      assert.equal((await workerFetch(edgeRequest('/v1/field/assignments'), env)).status, 200);
      const throwingCtx = {
        waitUntil() {
          throw new Error('waitUntil unavailable');
        },
      };
      assert.equal((await workerFetch(edgeRequest('/v1/field/assignments'), env, throwingCtx)).status, 200);
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
  assert.deepEqual(unhandled, []);
});

test('W-06: the health route also triggers cleanup of the shared table', async () => {
  await withEdgeRuntime(FORCE_CLEANUP, async () => {
    const env = makeEnv();
    seedMinutes(env.FORGE_DB, [MINUTE - 60]);
    const ctx = new FakeExecutionContext();
    assert.equal((await workerFetch(edgeRequest('/v1/health', { digest: null }), env, ctx)).status, 200);
    await ctx.settle();
    assert.deepEqual(env.FORGE_DB.rows().map((row) => row.minute_bucket), [MINUTE]);
  });
});
