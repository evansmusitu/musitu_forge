/*
 * MUSITU FORGE Cloudflare edge Worker, FORGE_EDGE_SOURCE_VERSION forge-edge-v2-20261130.
 *
 * Public edge for https://forge.mftintelligence.com in front of the private,
 * proxy-authenticated Modal backend.
 *
 * Baseline: git blob 918ec9ba828e367022c231f80344abf50a6210a1 (original Worker) plus
 * the 2026-09-14 live CORS ordering repair (live bundled source sha256
 * fa5c9e21800e31689c86a6059cf540a50f591318d082429b891bd91eb9dc9504). preflight()
 * reproduces that repair's OPTIONS handler and, as live, runs after the /v1/ prefix
 * check and before the protocol-digest gate.
 *
 * Request pipeline:
 *   1. method allow-list GET, POST, PUT, OPTIONS    -> 405 method_not_allowed
 *   2. /v1/ path prefix                             -> 404 route_not_found
 *   3. OPTIONS                                      -> CORS preflight, never proxied
 *   4. /v1/health   framing check -> per-IP health bucket -> proxy (no digest gate)
 *   5. other /v1/*  digest gate -> framing check -> D1 required ->
 *                   IP, credential and activation buckets -> proxy
 *
 * 2026-11-30 hardening. This is a source change only; nothing here deploys it.
 *
 * W-01 Rate-limit bypass. The single bucket was keyed on the raw Authorization header
 *      when present, so a fresh random Authorization per request got a fresh bucket,
 *      including on the unauthenticated POST /v1/device/session. Every non-health
 *      request now counts against a per-IP bucket (cf-connecting-ip, else 'unknown')
 *      and, when Authorization is present, also against a per-credential bucket. Both
 *      use FORGE_EDGE_RPM_LIMIT and both must pass. POST /v1/device/session also counts
 *      against a per-IP activation bucket, FORGE_EDGE_ACTIVATION_RPM_LIMIT (default
 *      10/min, clamp 1..600). The 'ip:' and 'auth:' principals hash exactly as before.
 * W-02 /v1/health had no rate limit and woke the Modal backend on every call. It now
 *      counts against a per-IP health bucket in the same D1 table,
 *      FORGE_EDGE_HEALTH_RPM_LIMIT (default 120/min, clamp 1..5000), and stays exempt
 *      from the digest gate. Health never depends on D1: without FORGE_DB, or when D1
 *      fails, only the health bucket is skipped. Other routes still fail closed with
 *      503 forge_db_not_configured.
 * W-03 No body cap: request.arrayBuffer() buffered any size. Before the body is
 *      touched: any Transfer-Encoding -> 400 transfer_encoding_not_supported; POST/PUT
 *      need one canonical Content-Length (digits only, no leading zero except "0"):
 *      missing -> 411 content_length_required, repeated -> 400 content_length_ambiguous,
 *      malformed -> 400 content_length_invalid, over 600 KiB -> 413 request_too_large.
 *      The body is then read by a bounded reader that cancels the stream as soon as it
 *      passes the declared length (400 request_body_length_mismatch) and rejects short
 *      bodies (400 request_body_incomplete). GET never forwards a body, so a non-zero
 *      GET Content-Length is refused with the backend's 400 request_body_not_allowed.
 * W-04 FORGE_EDGE_RPM_LIMIT="abc" gave NaN, which disabled limiting. limitFrom() only
 *      accepts integer text or numbers, otherwise uses the default, then clamps.
 * W-05 D1 errors were thrown outside any try block, giving Cloudflare HTML error 1101.
 *      Rate-state errors on non-health routes now return JSON 503
 *      edge_rate_state_unavailable (fail closed). A last-resort catch returns JSON 503
 *      edge_internal_error.
 * W-06 edge_rate_buckets rows were never purged. With probability 1/64 a request that
 *      used D1 schedules a DELETE of at most 500 rows with minute_bucket < now - 10,
 *      oldest first, through ctx.waitUntil when ctx is provided. Its failures are
 *      swallowed and never change the response.
 * W-07 Upstream headers leaked (modal-function-call-id, server, via). Responses drop
 *      every modal-* and x-modal-* header plus server and via. Requests no longer
 *      forward caller cf-*, modal-*, x-modal-*, x-musitu-edge, host, content-length or
 *      transfer-encoding headers. The edge sets Modal-Key, Modal-Secret, its own
 *      x-musitu-edge and, for POST/PUT, the exact Content-Length of the body it sends.
 *      Origin, Authorization, Accept, Content-Type and the X-MUSITU-* protocol and
 *      integrity headers pass through unchanged; fetch() sets Host for the Modal origin.
 * W-08 Edge-generated JSON errors had no CORS headers, so browser code could not read
 *      them. When the request has exactly one allowed Origin, every edge error
 *      (including preflight denials, which browsers reject anyway because they are not
 *      2xx) carries Access-Control-Allow-Origin: <that origin> and Vary: Origin. Never
 *      "*", never for other origins. Proxied responses keep the backend's own CORS
 *      headers untouched.
 * Also: every response carries x-musitu-edge-version: forge-edge-v2-20261130.
 * Kept: method allow-list, /v1/ prefix gate, digest gate on every non-health,
 * non-OPTIONS route, Modal credential injection and caller credential stripping,
 * redirect: 'manual', the x-musitu-edge marker on proxied responses, EDGE_SCHEMA.
 */

const FORGE_EDGE_SOURCE_VERSION = 'forge-edge-v2-20261130';
const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'OPTIONS']);
const EDGE_SCHEMA = 'musitu.forge.cloudflare_edge.v1';
const EDGE_MARKER = 'forge-cloudflare-modal-v1';

// Same origins and headers as the backend's ALLOWED_WEB_ORIGINS / ALLOWED_CORS_HEADERS.
const ALLOWED_ORIGINS = new Set(['https://mftintelligence.com', 'https://forge.mftintelligence.com']);
const ALLOWED_PREFLIGHT_METHODS = new Set(['GET', 'POST', 'PUT']);
const ALLOWED_PREFLIGHT_HEADERS = new Set([
  'accept',
  'authorization',
  'content-type',
  'x-musitu-client-protocol',
  'x-musitu-chunk-sha256',
]);

const HEALTH_PATH = '/v1/health';
const ACTIVATION_PATH = '/v1/device/session';

// The backend accepts at most 32768-byte JSON bodies and 524288-byte upload chunks.
const MAX_BODY_BYTES = 600 * 1024;

const GENERAL_LIMIT = { name: 'FORGE_EDGE_RPM_LIMIT', fallback: 600, min: 1, max: 5000 };
const ACTIVATION_LIMIT = { name: 'FORGE_EDGE_ACTIVATION_RPM_LIMIT', fallback: 10, min: 1, max: 600 };
const HEALTH_LIMIT = { name: 'FORGE_EDGE_HEALTH_RPM_LIMIT', fallback: 120, min: 1, max: 5000 };

const CLEANUP_PROBABILITY = 1 / 64;
const CLEANUP_KEEP_MINUTES = 10;
const CLEANUP_MAX_ROWS = 500;

const BUCKET_UPSERT_SQL = `INSERT INTO edge_rate_buckets(principal_sha256, minute_bucket, request_count)
     VALUES (?1, ?2, 1)
     ON CONFLICT(principal_sha256, minute_bucket)
     DO UPDATE SET request_count = request_count + 1`;
const BUCKET_COUNT_SQL = 'SELECT request_count FROM edge_rate_buckets WHERE principal_sha256=?1 AND minute_bucket=?2';
// Uses idx_edge_rate_minute, so the ORDER BY costs nothing and the oldest rows go first.
const BUCKET_CLEANUP_SQL =
  'DELETE FROM edge_rate_buckets WHERE rowid IN (SELECT rowid FROM edge_rate_buckets WHERE minute_bucket < ?1 ORDER BY minute_bucket LIMIT ?2)';

function json(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body) + '\n', {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'x-musitu-edge-version': FORGE_EDGE_SOURCE_VERSION,
      ...extra,
    },
  });
}

// W-08: Headers.get() joins repeated Origin headers with ", ", which never matches.
function allowedOrigin(request) {
  const origin = request.headers.get('origin') || '';
  return ALLOWED_ORIGINS.has(origin) ? origin : '';
}

function edgeError(request, status, error, extra = {}) {
  const origin = allowedOrigin(request);
  const cors = origin ? { 'access-control-allow-origin': origin, vary: 'Origin' } : {};
  return json({ schema: EDGE_SCHEMA, error }, status, { ...cors, ...extra });
}

function rateLimited(request) {
  return edgeError(request, 429, 'edge_rate_limit_exceeded', { 'retry-after': '60' });
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return [...new Uint8Array(hash)].map((x) => x.toString(16).padStart(2, '0')).join('');
}

// W-04: only integer text (or an integer number) is accepted; anything else uses the
// default instead of turning into NaN. The result is always clamped.
function limitFrom(env, { name, fallback, min, max }) {
  const raw = env[name];
  const text = typeof raw === 'number' ? String(raw) : typeof raw === 'string' ? raw.trim() : '';
  if (!/^[+-]?\d+$/.test(text)) return fallback;
  return Math.min(max, Math.max(min, Number(text)));
}

function clientIp(request) {
  return request.headers.get('cf-connecting-ip') || 'unknown';
}

// W-01: the IP bucket always applies; credential and activation buckets add to it.
function rateBuckets(request, url, env) {
  const ip = clientIp(request);
  const limit = limitFrom(env, GENERAL_LIMIT);
  const buckets = [{ principal: `ip:${ip}`, limit }];
  const auth = request.headers.get('authorization') || '';
  if (auth) buckets.push({ principal: `auth:${auth}`, limit });
  if (request.method === 'POST' && url.pathname === ACTIVATION_PATH) {
    buckets.push({ principal: `activation:ip:${ip}`, limit: limitFrom(env, ACTIVATION_LIMIT) });
  }
  return buckets;
}

async function countRequest(db, principal, minute) {
  const principalHash = await sha256Hex(principal);
  await db.prepare(BUCKET_UPSERT_SQL).bind(principalHash, minute).run();
  const row = await db.prepare(BUCKET_COUNT_SQL).bind(principalHash, minute).first();
  const count = Number(row?.request_count);
  // A missing or non-numeric count is a D1 fault: fail closed rather than count 0.
  if (!Number.isFinite(count)) throw new Error('edge_rate_state_invalid');
  return count;
}

// W-06: bounded purge of old buckets. It never rejects, so it cannot affect a response.
function scheduleCleanup(db, ctx, minute) {
  if (!(Math.random() < CLEANUP_PROBABILITY)) return;
  const task = (async () => {
    await db.prepare(BUCKET_CLEANUP_SQL).bind(minute - CLEANUP_KEEP_MINUTES, CLEANUP_MAX_ROWS).run();
  })().catch(() => {});
  try {
    if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(task);
  } catch (_) {
    // A failing waitUntil must not change the response either.
  }
}

// Counts the request in every bucket (in parallel, so D1 latency matches the original
// two sequential queries) and passes only if every bucket is within its limit.
// Throws on any D1 error; callers decide whether that fails closed or open.
async function rateGate(env, ctx, buckets) {
  const minute = Math.floor(Date.now() / 60000);
  const counts = await Promise.all(buckets.map((bucket) => countRequest(env.FORGE_DB, bucket.principal, minute)));
  scheduleCleanup(env.FORGE_DB, ctx, minute);
  return { ok: buckets.every((bucket, index) => counts[index] <= bucket.limit) };
}

// W-03: header-only framing check. It never touches the body.
function requestFraming(request) {
  if (request.headers.has('transfer-encoding')) return { status: 400, error: 'transfer_encoding_not_supported' };
  const declared = request.headers.get('content-length');
  const carriesBody = request.method === 'POST' || request.method === 'PUT';
  if (declared === null) {
    // An HTTP/2 client may omit Content-Length on an empty POST (e.g. session revoke).
    // Only a request with no body stream at all is treated as length 0.
    if (!carriesBody || request.body === null) return { length: 0 };
    return { status: 411, error: 'content_length_required' };
  }
  if (declared.includes(',')) return { status: 400, error: 'content_length_ambiguous' };
  if (!/^(0|[1-9][0-9]*)$/.test(declared)) return { status: 400, error: 'content_length_invalid' };
  const length = Number(declared);
  if (!carriesBody) return length === 0 ? { length: 0 } : { status: 400, error: 'request_body_not_allowed' };
  if (length > MAX_BODY_BYTES) return { status: 413, error: 'request_too_large' };
  return { length };
}

function abandon(reader) {
  try {
    reader.cancel().catch(() => {});
  } catch (_) {
    // The stream is already closed or errored.
  }
}

// W-03: reads exactly `expected` bytes into a fixed buffer and cancels the stream as
// soon as a chunk would pass the declared length.
async function readBoundedBody(request, expected) {
  const bytes = new Uint8Array(expected);
  if (!request.body) {
    return expected === 0 ? { body: bytes.buffer } : { status: 400, error: 'request_body_incomplete' };
  }
  const reader = request.body.getReader();
  let received = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!ArrayBuffer.isView(value)) {
        abandon(reader);
        return { status: 400, error: 'request_body_invalid' };
      }
      const chunk = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      if (chunk.byteLength > expected - received) {
        abandon(reader);
        return { status: 400, error: 'request_body_length_mismatch' };
      }
      bytes.set(chunk, received);
      received += chunk.byteLength;
    }
  } catch (_) {
    return { status: 400, error: 'request_body_incomplete' };
  }
  if (received !== expected) return { status: 400, error: 'request_body_incomplete' };
  return { body: bytes.buffer };
}

// W-07: caller headers minus edge-reserved and spoofable ones.
function cleanForwardHeaders(request) {
  const headers = new Headers(request.headers);
  for (const name of [...headers.keys()]) {
    if (name.startsWith('cf-') || name.startsWith('modal-') || name.startsWith('x-modal-')) headers.delete(name);
  }
  for (const name of ['host', 'modal-key', 'modal-secret', 'x-musitu-edge', 'content-length', 'transfer-encoding']) {
    headers.delete(name);
  }
  return headers;
}

async function proxy(request, env, bodyLength) {
  if (!env.MODAL_ORIGIN || !env.MODAL_KEY || !env.MODAL_SECRET) {
    return edgeError(request, 503, 'private_runtime_not_configured');
  }
  let origin;
  try { origin = new URL(env.MODAL_ORIGIN); } catch (_) {
    return edgeError(request, 503, 'private_runtime_origin_invalid');
  }
  if (origin.protocol !== 'https:') return edgeError(request, 503, 'private_runtime_https_required');
  const incoming = new URL(request.url);
  const target = new URL(incoming.pathname + incoming.search, origin);
  const headers = cleanForwardHeaders(request);
  headers.set('Modal-Key', env.MODAL_KEY);
  headers.set('Modal-Secret', env.MODAL_SECRET);
  headers.set('x-musitu-edge', EDGE_MARKER);
  const init = { method: request.method, headers, redirect: 'manual' };
  if (request.method === 'POST' || request.method === 'PUT') {
    const read = await readBoundedBody(request, bodyLength);
    if (read.error) return edgeError(request, read.status, read.error);
    headers.set('content-length', String(bodyLength));
    init.body = read.body;
  }
  const upstream = await fetch(target, init);
  const outHeaders = new Headers(upstream.headers);
  for (const name of [...outHeaders.keys()]) {
    if (name.startsWith('modal-') || name.startsWith('x-modal-')) outHeaders.delete(name);
  }
  outHeaders.delete('server');
  outHeaders.delete('via');
  outHeaders.set('cache-control', 'no-store');
  outHeaders.set('x-content-type-options', 'nosniff');
  outHeaders.set('referrer-policy', 'no-referrer');
  outHeaders.set('x-musitu-edge', EDGE_MARKER);
  outHeaders.set('x-musitu-edge-version', FORGE_EDGE_SOURCE_VERSION);
  return new Response(upstream.body, { status: upstream.status, headers: outHeaders });
}

async function relay(request, env, bodyLength) {
  try {
    return await proxy(request, env, bodyLength);
  } catch (_) {
    return edgeError(request, 503, 'private_runtime_unavailable');
  }
}

// Reproduces the 2026-09-14 live CORS repair. Error responses gain W-08 headers only.
function preflight(request) {
  const origin = request.headers.get('origin') || '';
  if (!origin) return edgeError(request, 400, 'cors_origin_required');
  if (!ALLOWED_ORIGINS.has(origin)) return edgeError(request, 403, 'cors_origin_denied');
  const requestedMethod = (request.headers.get('access-control-request-method') || '').trim().toUpperCase();
  if (!ALLOWED_PREFLIGHT_METHODS.has(requestedMethod)) return edgeError(request, 405, 'cors_method_denied');
  const requestedHeaders = (request.headers.get('access-control-request-headers') || '')
    .split(',')
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean);
  if (requestedHeaders.some((name) => !ALLOWED_PREFLIGHT_HEADERS.has(name))) {
    return edgeError(request, 403, 'cors_header_denied');
  }
  const responseHeaders = new Headers({
    'content-length': '0',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'access-control-allow-origin': origin,
    vary: 'Origin',
    'access-control-allow-methods': 'GET, POST, PUT',
    'access-control-max-age': '600',
    'x-musitu-edge-version': FORGE_EDGE_SOURCE_VERSION,
  });
  if (requestedHeaders.length) {
    responseHeaders.set('access-control-allow-headers', [...new Set(requestedHeaders)].sort().join(', '));
  }
  return new Response(null, { status: 204, headers: responseHeaders });
}

async function handle(request, env, ctx) {
  if (!ALLOWED_METHODS.has(request.method)) {
    return edgeError(request, 405, 'method_not_allowed', { allow: 'GET, POST, PUT, OPTIONS' });
  }
  const url = new URL(request.url);
  if (!url.pathname.startsWith('/v1/')) return edgeError(request, 404, 'route_not_found');
  if (request.method === 'OPTIONS') return preflight(request);

  if (url.pathname === HEALTH_PATH) {
    const framing = requestFraming(request);
    if (framing.error) return edgeError(request, framing.status, framing.error);
    if (env.FORGE_DB) {
      let gate = null;
      try {
        const bucket = { principal: `health:ip:${clientIp(request)}`, limit: limitFrom(env, HEALTH_LIMIT) };
        gate = await rateGate(env, ctx, [bucket]);
      } catch (_) {
        // W-02: a D1 fault skips only the health bucket; health stays available.
      }
      if (gate && !gate.ok) return rateLimited(request);
    }
    return relay(request, env, framing.length);
  }

  const supplied = request.headers.get('x-musitu-client-protocol') || '';
  if (!env.FORGE_PROTOCOL_DIGEST || supplied !== env.FORGE_PROTOCOL_DIGEST) {
    return edgeError(request, 401, 'protocol_digest_mismatch');
  }
  const framing = requestFraming(request);
  if (framing.error) return edgeError(request, framing.status, framing.error);
  if (!env.FORGE_DB) return edgeError(request, 503, 'forge_db_not_configured');
  let gate;
  try {
    gate = await rateGate(env, ctx, rateBuckets(request, url, env));
  } catch (_) {
    return edgeError(request, 503, 'edge_rate_state_unavailable');
  }
  if (!gate.ok) return rateLimited(request);
  return relay(request, env, framing.length);
}

export default {
  async fetch(request, env, ctx) {
    try {
      return await handle(request, env, ctx);
    } catch (_) {
      // W-05: never let an unexpected exception become Cloudflare's HTML error 1101.
      return edgeError(request, 503, 'edge_internal_error');
    }
  },
};
