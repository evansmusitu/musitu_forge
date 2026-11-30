// Runs the Worker's real SQL against the real SQLite engine (node:sqlite, which D1 is
// built on) with schema.sql applied. The fake D1 cannot catch SQL syntax or ordering
// mistakes; this can. Skipped where node:sqlite is unavailable (Node < 22.13 without
// --experimental-sqlite).

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  FakeExecutionContext,
  MINUTE,
  createSqliteD1,
  edgeRequest,
  makeEnv,
  repeat,
  sha256Hex,
  statusesOf,
  withEdgeRuntime,
  workerFetch,
} from './harness.mjs';

const probe = await createSqliteD1();
const skip = probe ? false : 'node:sqlite is not available in this Node build';

test('sqlite: schema.sql applies and the bucket statements enforce the limit', { skip }, async () => {
  const db = await createSqliteD1();
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_DB: db, FORGE_EDGE_RPM_LIMIT: '2', FORGE_EDGE_ACTIVATION_RPM_LIMIT: '1' });
    const flood = await statusesOf(env, 3, (index) =>
      edgeRequest('/v1/field/assignments', { ip: '203.0.113.90', headers: { authorization: `Bearer s-${index}` } }),
    );
    assert.deepEqual(flood, [200, 200, 429]);
    const activation = await statusesOf(env, 2, () =>
      edgeRequest('/v1/device/session', { method: 'POST', ip: '203.0.113.91', body: '{}', headers: { 'content-type': 'application/json' } }),
    );
    assert.deepEqual(activation, [200, 429]);
    const count = db.database
      .prepare('SELECT request_count FROM edge_rate_buckets WHERE principal_sha256 = ? AND minute_bucket = ?')
      .get(sha256Hex('ip:203.0.113.90'), MINUTE);
    assert.equal(count.request_count, 3);
  });
});

test('sqlite: the health bucket works on the real engine', { skip }, async () => {
  const db = await createSqliteD1();
  await withEdgeRuntime(async () => {
    const env = makeEnv({ FORGE_DB: db, FORGE_EDGE_HEALTH_RPM_LIMIT: '3' });
    assert.deepEqual(await statusesOf(env, 4, () => edgeRequest('/v1/health', { digest: null })), [...repeat(200, 3), 429]);
  });
});

test('sqlite: bounded cleanup deletes at most 500 old rows, oldest first, never recent ones', { skip }, async () => {
  const db = await createSqliteD1();
  const insert = db.database.prepare('INSERT INTO edge_rate_buckets(principal_sha256, minute_bucket, request_count) VALUES (?, ?, 1)');
  for (let index = 0; index < 700; index += 1) insert.run(sha256Hex(`old:${index}`), MINUTE - 20 - (index % 300));
  for (let minute = MINUTE - 10; minute < MINUTE; minute += 1) insert.run(sha256Hex(`recent:${minute}`), minute);
  const oldestFirst = db.database
    .prepare('SELECT minute_bucket FROM edge_rate_buckets WHERE minute_bucket < ? ORDER BY minute_bucket, rowid')
    .all(MINUTE - 10)
    .map((row) => row.minute_bucket);

  await withEdgeRuntime({ random: 0 }, async () => {
    const ctx = new FakeExecutionContext();
    const env = makeEnv({ FORGE_DB: db });
    assert.equal((await workerFetch(edgeRequest('/v1/field/assignments'), env, ctx)).status, 200);
    await ctx.settle();
  });

  const old = db.database.prepare('SELECT minute_bucket FROM edge_rate_buckets WHERE minute_bucket < ?').all(MINUTE - 10);
  assert.equal(old.length, 200);
  const newestDeleted = oldestFirst[499];
  assert.ok(old.every((row) => row.minute_bucket >= newestDeleted), 'only the oldest 500 rows were deleted');
  const recent = db.database.prepare('SELECT COUNT(*) AS n FROM edge_rate_buckets WHERE minute_bucket >= ?').get(MINUTE - 10);
  assert.equal(recent.n, 11, 'the last 10 minutes and the current bucket are kept');
});
