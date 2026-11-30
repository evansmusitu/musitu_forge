// W-03: request framing is validated from headers before the body is touched, and the
// body is read by a bounded reader.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  EDGE_SCHEMA,
  MAX_BODY_BYTES,
  edgeRequest,
  instrumentedStream,
  makeEnv,
  patternBytes,
  readJson,
  withEdgeRuntime,
  workerFetch,
} from './harness.mjs';

const CHUNK_PATH = '/v1/custody/uploads/S-1/chunks/0';

async function expectEdgeError(response, status, error) {
  assert.equal(response.status, status, error);
  assert.deepEqual(await readJson(response), { schema: EDGE_SCHEMA, error });
}

test('W-03: an oversized Content-Length is refused with 413 before the body is read', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv();
    const { stream, stats } = instrumentedStream([], { endless: true });
    const request = edgeRequest(CHUNK_PATH, { method: 'PUT', body: stream, contentLength: MAX_BODY_BYTES + 1 });
    await expectEdgeError(await workerFetch(request, env), 413, 'request_too_large');
    assert.equal(stats.pulls, 0, 'no body bytes were pulled');
    assert.equal(request.bodyUsed, false);
    assert.equal(upstream.calls.length, 0);
    assert.equal(env.FORGE_DB.log.length, 0, 'rejected before any D1 write');

    const huge = edgeRequest(CHUNK_PATH, { method: 'PUT', contentLength: '99999999999999999999999' });
    await expectEdgeError(await workerFetch(huge, env), 413, 'request_too_large');
  });
});

test('W-03: exactly 600 KiB is accepted and forwarded byte for byte', async () => {
  await withEdgeRuntime(async (upstream) => {
    const body = patternBytes(MAX_BODY_BYTES);
    const response = await workerFetch(edgeRequest(CHUNK_PATH, { method: 'PUT', body }), makeEnv());
    assert.equal(response.status, 200);
    assert.equal(upstream.last.headers.get('content-length'), String(MAX_BODY_BYTES));
    assert.ok(upstream.last.body.equals(Buffer.from(body)));
  });
});

test('W-03: Transfer-Encoding is refused with 400 before the body is read', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv();
    const { stream, stats } = instrumentedStream([], { endless: true });
    const request = edgeRequest(CHUNK_PATH, {
      method: 'PUT',
      body: stream,
      contentLength: 10,
      headers: { 'transfer-encoding': 'chunked' },
    });
    await expectEdgeError(await workerFetch(request, env), 400, 'transfer_encoding_not_supported');
    assert.equal(stats.pulls, 0);
    const get = edgeRequest('/v1/field/assignments', { headers: { 'transfer-encoding': 'chunked' } });
    await expectEdgeError(await workerFetch(get, env), 400, 'transfer_encoding_not_supported');
    const health = edgeRequest('/v1/health', { digest: null, headers: { 'transfer-encoding': 'gzip, chunked' } });
    await expectEdgeError(await workerFetch(health, env), 400, 'transfer_encoding_not_supported');
    assert.equal(upstream.calls.length, 0);
  });
});

test('W-03: POST and PUT with a body stream but no Content-Length get 411 content_length_required', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv();
    for (const method of ['POST', 'PUT']) {
      const { stream, stats } = instrumentedStream([new Uint8Array(4)]);
      const request = edgeRequest('/v1/custody/uploads', { method, body: stream, contentLength: null });
      await expectEdgeError(await workerFetch(request, env), 411, 'content_length_required');
      assert.equal(stats.pulls, 0);
    }
    assert.equal(upstream.calls.length, 0);
  });
});

test('W-03: a POST with no body stream and no Content-Length (HTTP/2 empty revoke) is forwarded as length 0', async () => {
  await withEdgeRuntime(async (upstream) => {
    const bodiless = edgeRequest('/v1/device/session/revoke', {
      method: 'POST',
      contentLength: null,
      headers: { authorization: 'Bearer r' },
    });
    assert.equal(bodiless.body, null);
    const response = await workerFetch(bodiless, makeEnv());
    assert.equal(response.status, 200);
    assert.equal(upstream.calls.length, 1);
    assert.equal(upstream.last.headers.get('content-length'), '0');
    assert.equal(upstream.last.body.length, 0);
  });
});

test('W-03: malformed or repeated Content-Length values are refused with 400', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv();
    // '¹' is a Unicode digit that Python's str.isdigit() accepts; the backend adds isascii().
    for (const value of ['01', '00', '+5', '-1', '1.0', '0x10', '1e3', 'abc', '5 5', '¹']) {
      const request = edgeRequest('/v1/custody/uploads', { method: 'POST', contentLength: value });
      await expectEdgeError(await workerFetch(request, env), 400, 'content_length_invalid');
    }
    const headers = new Headers();
    headers.append('content-length', '2');
    headers.append('content-length', '2');
    const repeated = edgeRequest('/v1/custody/uploads', { method: 'POST', headers, contentLength: null, body: '{}' });
    await expectEdgeError(await workerFetch(repeated, env), 400, 'content_length_ambiguous');
    assert.equal(upstream.calls.length, 0);
  });
});

test('W-03: the bounded reader cancels a body that runs past its declared length', async () => {
  await withEdgeRuntime(async (upstream) => {
    const { stream, stats } = instrumentedStream([], { endless: true });
    const request = edgeRequest(CHUNK_PATH, { method: 'PUT', body: stream, contentLength: 10 });
    await expectEdgeError(await workerFetch(request, makeEnv()), 400, 'request_body_length_mismatch');
    assert.equal(stats.cancelled, true, 'the stream was cancelled');
    assert.ok(stats.pulls <= 2, `read stopped early (pulls=${stats.pulls})`);
    assert.equal(upstream.calls.length, 0);
  });
});

test('W-03: one byte past the declared length is enough to abort', async () => {
  await withEdgeRuntime(async (upstream) => {
    const { stream, stats } = instrumentedStream([patternBytes(6), patternBytes(5), patternBytes(1000)]);
    const request = edgeRequest(CHUNK_PATH, { method: 'PUT', body: stream, contentLength: 10 });
    await expectEdgeError(await workerFetch(request, makeEnv()), 400, 'request_body_length_mismatch');
    assert.equal(stats.pulls, 2);
    assert.equal(stats.cancelled, true);
    assert.equal(upstream.calls.length, 0);
  });
});

test('W-03: a body shorter than declared, or one that errors, is refused', async () => {
  await withEdgeRuntime(async (upstream) => {
    const short = instrumentedStream([patternBytes(40)]);
    const request = edgeRequest(CHUNK_PATH, { method: 'PUT', body: short.stream, contentLength: 100 });
    await expectEdgeError(await workerFetch(request, makeEnv()), 400, 'request_body_incomplete');

    const broken = instrumentedStream([patternBytes(40)], { fail: true });
    const brokenRequest = edgeRequest(CHUNK_PATH, { method: 'PUT', body: broken.stream, contentLength: 100 });
    await expectEdgeError(await workerFetch(brokenRequest, makeEnv()), 400, 'request_body_incomplete');

    const missing = edgeRequest(CHUNK_PATH, { method: 'PUT', contentLength: 3 });
    await expectEdgeError(await workerFetch(missing, makeEnv()), 400, 'request_body_incomplete');
    assert.equal(upstream.calls.length, 0);
  });
});

test('W-03: a non-byte body chunk is refused with 400 request_body_invalid', async () => {
  await withEdgeRuntime(async (upstream) => {
    const { stream } = instrumentedStream(['not bytes']);
    const request = edgeRequest(CHUNK_PATH, { method: 'PUT', body: stream, contentLength: 9 });
    await expectEdgeError(await workerFetch(request, makeEnv()), 400, 'request_body_invalid');
    assert.equal(upstream.calls.length, 0);
  });
});

test('W-03: a multi-chunk body that matches its declared length is forwarded intact', async () => {
  await withEdgeRuntime(async (upstream) => {
    const parts = [patternBytes(3), patternBytes(4), patternBytes(5)];
    const { stream } = instrumentedStream(parts);
    const response = await workerFetch(edgeRequest(CHUNK_PATH, { method: 'PUT', body: stream, contentLength: 12 }), makeEnv());
    assert.equal(response.status, 200);
    assert.ok(upstream.last.body.equals(Buffer.concat(parts.map((part) => Buffer.from(part)))));
    assert.equal(upstream.last.headers.get('content-length'), '12');
  });
});

test('W-03: an empty POST with Content-Length 0 (session revoke) is forwarded with an empty body', async () => {
  await withEdgeRuntime(async (upstream) => {
    const request = edgeRequest('/v1/device/session/revoke', { method: 'POST', headers: { authorization: 'Bearer r' } });
    assert.equal(request.headers.get('content-length'), '0');
    const response = await workerFetch(request, makeEnv());
    assert.equal(response.status, 200);
    assert.equal(upstream.last.method, 'POST');
    assert.equal(upstream.last.headers.get('content-length'), '0');
    assert.equal(upstream.last.body.length, 0);
  });
});

test('W-03: a GET may not declare a body and is forwarded without Content-Length', async () => {
  await withEdgeRuntime(async (upstream) => {
    const env = makeEnv();
    const withBody = edgeRequest('/v1/field/assignments', { contentLength: 5 });
    await expectEdgeError(await workerFetch(withBody, env), 400, 'request_body_not_allowed');
    const zero = await workerFetch(edgeRequest('/v1/field/assignments', { contentLength: 0 }), env);
    assert.equal(zero.status, 200);
    assert.equal(upstream.last.headers.get('content-length'), null);
    assert.equal(upstream.last.body, null);
    assert.equal(upstream.calls.length, 1);
  });
});

test('W-03: the digest gate still answers first, and framing is checked before D1', async () => {
  await withEdgeRuntime(async () => {
    const env = makeEnv();
    const wrongDigest = edgeRequest(CHUNK_PATH, { method: 'PUT', digest: null, contentLength: MAX_BODY_BYTES * 10 });
    await expectEdgeError(await workerFetch(wrongDigest, env), 401, 'protocol_digest_mismatch');
    const noDb = makeEnv({ FORGE_DB: undefined });
    const oversized = edgeRequest(CHUNK_PATH, { method: 'PUT', contentLength: MAX_BODY_BYTES + 1 });
    await expectEdgeError(await workerFetch(oversized, noDb), 413, 'request_too_large');
  });
});
