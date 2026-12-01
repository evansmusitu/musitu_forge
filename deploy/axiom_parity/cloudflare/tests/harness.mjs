// Local regression harness for deploy/axiom_parity/cloudflare/worker.mjs.
// Plain Node 22 ESM, no npm dependencies, no network: importing this module replaces
// globalThis.fetch with a guard that throws, and withEdgeRuntime() swaps in a recording
// fake upstream only for the duration of one test.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

import worker from '../worker.mjs';

export { worker };

export const SCHEMA_SQL_URL = new URL('../schema.sql', import.meta.url);
export const EDGE_SCHEMA = 'musitu.forge.cloudflare_edge.v1';
export const EDGE_MARKER = 'forge-cloudflare-modal-v1';
export const EDGE_VERSION = 'forge-edge-v2-20261130';
export const BASE = 'https://forge.mftintelligence.com';
export const ALLOWED_ORIGIN = 'https://mftintelligence.com';
export const CANONICAL_ORIGIN = 'https://forge.mftintelligence.com';
export const FOREIGN_ORIGIN = 'https://attacker.example';
// Synthetic values only. None of these is a real digest, credential or host.
export const DIGEST = '5e1f'.repeat(16);
export const MODAL_ORIGIN = 'https://forge-backend.modal.invalid';
export const MODAL_KEY = 'wk-test-edge-key-not-a-secret';
export const MODAL_SECRET = 'ws-test-edge-secret-not-a-secret';
export const TEST_IP = '198.51.100.7';
export const FIXED_NOW = Date.UTC(2026, 10, 30, 12, 0, 30);
export const MINUTE = Math.floor(FIXED_NOW / 60000);
export const MAX_BODY_BYTES = 600 * 1024;

const realFetchDisabled = async () => {
  throw new Error('harness: real network access is disabled in these tests');
};
globalThis.fetch = realFetchDisabled;

export function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex');
}

// ---------------------------------------------------------------------------------
// Fake D1: prepare/bind/run/first/all over an in-memory edge_rate_buckets table.
// It understands exactly the statements the Worker is allowed to issue and throws on
// anything else, so an unexpected query fails the test instead of passing silently.
// ---------------------------------------------------------------------------------

const D1_STATEMENTS = [
  {
    kind: 'upsert',
    pattern:
      /^INSERT INTO edge_rate_buckets\s*\(principal_sha256, minute_bucket, request_count\) VALUES \(\?1, \?2, 1\) ON CONFLICT\s*\(principal_sha256, minute_bucket\) DO UPDATE SET request_count = request_count \+ 1$/,
  },
  {
    kind: 'count',
    pattern: /^SELECT request_count FROM edge_rate_buckets WHERE principal_sha256\s*=\s*\?1 AND minute_bucket\s*=\s*\?2$/,
  },
  {
    kind: 'bounded_delete',
    pattern:
      /^DELETE FROM edge_rate_buckets WHERE rowid IN \(SELECT rowid FROM edge_rate_buckets WHERE minute_bucket < \?1 ORDER BY minute_bucket LIMIT \?2\)$/,
  },
  { kind: 'delete', pattern: /^DELETE FROM edge_rate_buckets WHERE minute_bucket < \?1$/ },
];

function normalizeSql(sql) {
  return String(sql).replace(/\s+/g, ' ').trim();
}

function placeholderCount(sql) {
  let highest = 0;
  for (const match of sql.matchAll(/\?(\d+)/g)) highest = Math.max(highest, Number(match[1]));
  return highest;
}

export class FakeD1 {
  constructor() {
    this.table = new Map();
    this.nextRowId = 1;
    this.log = [];
    this.failures = [];
    this.tampers = [];
  }

  // Inject a failure: predicate({ op, kind, sql }) -> true makes that call throw.
  // op is one of prepare, bind, run, first, all.
  failWhen(predicate, message = 'D1_ERROR: injected failure') {
    this.failures.push({ predicate, message });
    return this;
  }

  // Replace the result of matching calls, e.g. make first() return null.
  tamper(predicate, result) {
    this.tampers.push({ predicate, result });
    return this;
  }

  seed(principalSha256, minuteBucket, requestCount = 1) {
    const key = `${principalSha256}\u0000${minuteBucket}`;
    this.table.set(key, {
      rowid: this.nextRowId++,
      principal_sha256: principalSha256,
      minute_bucket: minuteBucket,
      request_count: requestCount,
    });
  }

  rows() {
    return [...this.table.values()].map((row) => ({ ...row }));
  }

  countFor(principal, minuteBucket = MINUTE) {
    const row = this.table.get(`${sha256Hex(principal)}\u0000${minuteBucket}`);
    return row ? row.request_count : 0;
  }

  executed(kind) {
    return this.log.filter((entry) => entry.kind === kind && !entry.failed);
  }

  checkFailure(op, sql) {
    const kind = D1_STATEMENTS.find((s) => s.pattern.test(sql))?.kind ?? 'unknown';
    for (const failure of this.failures) {
      if (failure.predicate({ op, kind, sql })) {
        this.log.push({ op, kind, sql, failed: true });
        throw new Error(failure.message);
      }
    }
    return kind;
  }

  prepare(sql) {
    const normalized = normalizeSql(sql);
    this.checkFailure('prepare', normalized);
    return new FakeD1Statement(this, normalized, []);
  }

  execute(op, sql, args) {
    const kind = this.checkFailure(op, sql);
    if (kind === 'unknown') throw new Error(`fake D1: unsupported SQL: ${sql}`);
    const expected = placeholderCount(sql);
    if (args.length !== expected) {
      throw new Error(`fake D1: ${expected} bindings expected, ${args.length} given`);
    }
    for (const value of args) {
      if (value === undefined || (typeof value === 'number' && !Number.isFinite(value))) {
        throw new TypeError(`D1_TYPE_ERROR: unsupported binding ${String(value)}`);
      }
    }
    this.log.push({ op, kind, sql, args: [...args] });
    const tamper = this.tampers.find((t) => t.predicate({ op, kind, sql }));
    if (tamper) return { tampered: true, value: tamper.result };

    let results = [];
    let changes = 0;
    if (kind === 'upsert') {
      const [principal, minute] = args;
      const key = `${principal}\u0000${minute}`;
      const row = this.table.get(key);
      if (row) row.request_count += 1;
      else this.seed(principal, minute, 1);
      changes = 1;
    } else if (kind === 'count') {
      const row = this.table.get(`${args[0]}\u0000${args[1]}`);
      results = row ? [{ request_count: row.request_count }] : [];
    } else {
      const [cutoff, limit] = args;
      const victims = [...this.table.entries()]
        .filter(([, row]) => row.minute_bucket < cutoff)
        .sort(([, a], [, b]) => a.minute_bucket - b.minute_bucket || a.rowid - b.rowid)
        .slice(0, kind === 'bounded_delete' ? Math.max(0, limit) : undefined);
      for (const [key] of victims) this.table.delete(key);
      changes = victims.length;
    }
    return { success: true, results, meta: { changes, duration: 0, rows_written: changes } };
  }
}

class FakeD1Statement {
  constructor(db, sql, args) {
    this.db = db;
    this.sql = sql;
    this.args = args;
  }

  bind(...args) {
    this.db.checkFailure('bind', this.sql);
    return new FakeD1Statement(this.db, this.sql, args);
  }

  async run() {
    const result = this.db.execute('run', this.sql, this.args);
    return result.tampered ? result.value : result;
  }

  async first(column) {
    const result = this.db.execute('first', this.sql, this.args);
    if (result.tampered) return result.value;
    const row = result.results[0] ?? null;
    if (column === undefined || row === null) return row;
    return row[column];
  }

  async all() {
    const result = this.db.execute('all', this.sql, this.args);
    return result.tampered ? result.value : result;
  }
}

// D1-shaped adapter over the real SQLite engine (node:sqlite) with schema.sql applied.
// Returns null where node:sqlite is unavailable so callers can skip.
export async function createSqliteD1() {
  let sqlite;
  try {
    sqlite = await import('node:sqlite');
  } catch (_) {
    return null;
  }
  const database = new sqlite.DatabaseSync(':memory:');
  database.exec(readFileSync(SCHEMA_SQL_URL, 'utf8'));
  const statement = (sql, args) => ({
    bind: (...next) => statement(sql, next),
    run: async () => {
      const result = database.prepare(sql).run(...args);
      return { success: true, results: [], meta: { changes: Number(result.changes) } };
    },
    first: async (column) => {
      const row = database.prepare(sql).get(...args);
      if (!row) return null;
      const plain = { ...row };
      return column === undefined ? plain : plain[column];
    },
    all: async () => ({ success: true, results: database.prepare(sql).all(...args).map((row) => ({ ...row })), meta: {} }),
  });
  return { database, prepare: (sql) => statement(sql, []) };
}

// ---------------------------------------------------------------------------------
// Fake upstream (the private Modal backend) installed in place of globalThis.fetch.
// ---------------------------------------------------------------------------------

export const LEAKY_UPSTREAM_HEADERS = {
  'modal-function-call-id': 'fc-TEST0000000000000000000000',
  server: 'uvicorn',
  via: '1.1 modal-proxy',
};

export function jsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body) + '\n', {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  });
}

// Mirrors the backend contract that matters at the edge: fault_http_api.py adds
// Access-Control-Allow-Origin + Vary for exactly one allowed Origin and answers any
// other Origin with 403 cors_origin_not_allowed. Every response carries the Modal
// headers the live edge was observed to leak.
export function backendLikeResponder(call) {
  const origin = call.headers.get('origin');
  const cors = {};
  if (origin !== null) {
    if (origin !== ALLOWED_ORIGIN && origin !== CANONICAL_ORIGIN) {
      return jsonResponse({ error: 'cors_origin_not_allowed', schema: 'musitu.forge.api_error.v1' }, 403, LEAKY_UPSTREAM_HEADERS);
    }
    cors['access-control-allow-origin'] = origin;
    cors.vary = 'Origin';
  }
  const path = new URL(call.url).pathname;
  if (path === '/v1/health') {
    return jsonResponse(
      { production_authorized: false, schema: 'musitu.forge.health.v1', status: 'READY' },
      200,
      { ...LEAKY_UPSTREAM_HEADERS, ...cors },
    );
  }
  return jsonResponse(
    { method: call.method, path, schema: 'musitu.forge.test_echo.v1' },
    200,
    { ...LEAKY_UPSTREAM_HEADERS, ...cors },
  );
}

export class FakeUpstream {
  constructor(responder = backendLikeResponder) {
    this.calls = [];
    this.responder = responder;
    this.fetch = this.fetch.bind(this);
  }

  async fetch(input, init = {}) {
    // Building a real Request applies fetch()'s own validation (for example, a GET
    // with a body throws) and normalises headers, method and redirect mode.
    const request = new Request(input, init);
    const body = init.body === undefined || init.body === null ? null : Buffer.from(await request.arrayBuffer());
    const declared = request.headers.get('content-length');
    const actual = body === null ? 0 : body.length;
    if (declared !== null && Number(declared) !== actual) {
      throw new TypeError(`fake upstream: content-length ${declared} but ${actual} body bytes`);
    }
    const call = { url: request.url, method: request.method, headers: request.headers, body, redirect: request.redirect };
    this.calls.push(call);
    return this.responder(call);
  }

  get last() {
    return this.calls.at(-1);
  }
}

export class FakeExecutionContext {
  constructor() {
    this.waitUntilPromises = [];
  }

  waitUntil(promise) {
    this.waitUntilPromises.push(promise);
  }

  passThroughOnException() {}

  settle() {
    return Promise.allSettled(this.waitUntilPromises);
  }
}

// Runs fn(upstream) with the fake upstream installed, Date.now() frozen and
// Math.random() pinned (0.5 means "no cleanup"), restoring all three afterwards.
export async function withEdgeRuntime(options, fn) {
  if (typeof options === 'function') {
    fn = options;
    options = {};
  }
  const { now = FIXED_NOW, random = 0.5, responder } = options;
  const upstream = new FakeUpstream(responder);
  const saved = { fetch: globalThis.fetch, now: Date.now, random: Math.random };
  globalThis.fetch = upstream.fetch;
  Date.now = typeof now === 'function' ? now : () => now;
  Math.random = typeof random === 'function' ? random : () => random;
  try {
    return await fn(upstream);
  } finally {
    globalThis.fetch = saved.fetch;
    Date.now = saved.now;
    Math.random = saved.random;
  }
}

export function makeEnv(overrides = {}) {
  const env = {
    FORGE_DB: new FakeD1(),
    FORGE_PROTOCOL_DIGEST: DIGEST,
    MODAL_ORIGIN,
    MODAL_KEY,
    MODAL_SECRET,
    ...overrides,
  };
  for (const [name, value] of Object.entries(env)) if (value === undefined) delete env[name];
  return env;
}

function byteLength(body) {
  if (typeof body === 'string') return Buffer.byteLength(body);
  if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) return body.byteLength;
  throw new TypeError('harness: pass contentLength explicitly for this body type');
}

// Builds an incoming edge request the way Cloudflare presents it: cf-connecting-ip is
// set, the protocol digest is present, and POST/PUT carry a Content-Length like the
// Flutter client (dart:io and browsers send "0" for an empty POST). Pass ip, digest
// or contentLength as null to omit them, or contentLength as a string to override.
export function edgeRequest(path, { method = 'GET', headers = {}, body, ip = TEST_IP, digest = DIGEST, contentLength } = {}) {
  const h = new Headers(headers);
  if (ip !== null && !h.has('cf-connecting-ip')) h.set('cf-connecting-ip', ip);
  if (digest !== null && !h.has('x-musitu-client-protocol')) h.set('x-musitu-client-protocol', digest);
  const isStream = body instanceof ReadableStream;
  if (contentLength !== undefined) {
    if (contentLength !== null) h.set('content-length', String(contentLength));
  } else if (body !== undefined && body !== null && !isStream) {
    h.set('content-length', String(byteLength(body)));
  } else if ((method === 'POST' || method === 'PUT') && (body === undefined || body === null)) {
    h.set('content-length', '0');
  }
  const init = { method, headers: h };
  if (body !== undefined && body !== null) {
    init.body = body;
    if (isStream) init.duplex = 'half';
  }
  return new Request(BASE + path, init);
}

export async function readJson(response) {
  const text = await response.text();
  return JSON.parse(text);
}

// Sends requests one after another and returns the status codes.
export async function statusesOf(env, count, makeRequest, ctx) {
  const statuses = [];
  for (let index = 0; index < count; index += 1) {
    const response = await workerFetch(makeRequest(index), env, ctx);
    statuses.push(response.status);
    await response.arrayBuffer();
  }
  return statuses;
}

export function workerFetch(request, env, ctx) {
  return worker.fetch(request, env, ctx);
}

export function repeat(value, times) {
  return Array.from({ length: times }, () => value);
}

// A stream that records how far the Worker read it. highWaterMark 0 means nothing is
// pulled until the Worker actually reads, so pulls === 0 proves the body was untouched.
export function instrumentedStream(chunks, { endless = false, chunkSize = 64 * 1024, fail = false } = {}) {
  const stats = { pulls: 0, cancelled: false, bytesServed: 0 };
  let index = 0;
  const stream = new ReadableStream(
    {
      pull(controller) {
        stats.pulls += 1;
        if (endless) {
          stats.bytesServed += chunkSize;
          controller.enqueue(new Uint8Array(chunkSize));
          return;
        }
        if (index < chunks.length) {
          const chunk = chunks[index++];
          stats.bytesServed += chunk.byteLength ?? 0;
          controller.enqueue(chunk);
          return;
        }
        if (fail) controller.error(new Error('client went away'));
        else controller.close();
      },
      cancel() {
        stats.cancelled = true;
      },
    },
    { highWaterMark: 0 },
  );
  return { stream, stats };
}

export function patternBytes(length) {
  const bytes = new Uint8Array(length);
  for (let index = 0; index < length; index += 1) bytes[index] = (index * 31 + 7) & 0xff;
  return bytes;
}
