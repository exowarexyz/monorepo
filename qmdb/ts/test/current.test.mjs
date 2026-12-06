import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { create, fromBinary, toBinary } from '@bufbuild/protobuf';
import { GetRequestSchema, GetResponseSchema, GetManyRequestSchema, GetManyResponseSchema } from '../dist/generated/proto/qmdb/v1/key_lookup_pb.js';
import { GetRangeRequestSchema, GetRangeResponseSchema } from '../dist/generated/proto/qmdb/v1/key_range_pb.js';
import { GetCurrentOperationRangeRequestSchema, GetCurrentOperationRangeResponseSchema } from '../dist/generated/proto/qmdb/v1/current_operation_pb.js';
import {
  GetOperationsRequestSchema, GetOperationsResponseSchema, SubscribeRequestSchema, SubscribeResponseSchema,
} from '../dist/generated/proto/qmdb/v1/operation_log_pb.js';
import { CurrentKeyValueProofSchema, CurrentOperationRangeProofSchema, OperationMultiProofSchema } from '../dist/generated/proto/qmdb/v1/proof_pb.js';
import { QmdbOrderedClient } from '../dist/client.js';
import {
  decode_operation_multi_proof_operations, encode_vec_key, initSync, verify_key_value_proof,
  verify_key_lookup_proof, verify_key_range_proof,
} from '../dist/generated/wasm/exoware_qmdb_wasm.js';

initSync({ module: readFileSync(new URL('../dist/generated/wasm/exoware_qmdb_wasm_bg.wasm', import.meta.url)) });

function fixture(family, suffix, requestSchema, responseSchema) {
  const name = `current_ordered_variable_variable_keys_variable_values_${family}_${suffix}`;
  const [root, chunkSize, request, response, ...expected] = readFileSync(new URL(`fixtures/current/${name}.txt`, import.meta.url), 'utf8').trim().split('\n');
  const responseBytes = Buffer.from(response, 'hex');
  return {
    root: Buffer.from(root, 'hex'), chunkSize: Number(chunkSize), family,
    request: fromBinary(requestSchema, Buffer.from(request, 'hex')),
    response: fromBinary(responseSchema, responseBytes), responseBytes, expected,
  };
}

function assertHit(actual, expected) {
  const [key, value, location] = expected.split(' ');
  assert.equal(typeof actual.location, 'bigint');
  assert.equal(actual.location, BigInt(location));
  assert.equal(actual.operation.type, 'update');
  assert.equal(Buffer.from(actual.operation.key).toString('hex'), key);
  assert.equal(Buffer.from(actual.operation.value).toString('hex'), value);
}

function verifyRange(f, response = f.responseBytes, root = f.root, start = f.request.startKey) {
  return verify_key_range_proof(response, root, f.family, 'sha256', f.chunkSize,
    start, f.request.endKey ?? new Uint8Array(), f.request.endKey !== undefined, f.request.limit);
}

function assertRange(actual, expected) {
  const [next, ...rows] = expected;
  assert.equal(actual.nextStartKey === null ? '-' : Buffer.from(actual.nextStartKey).toString('hex'), next);
  assert.equal(actual.entries.length, rows.length);
  actual.entries.forEach((entry, index) => {
    assertHit(entry, rows[index]);
    assert.deepEqual(entry.key, entry.operation.key);
  });
}

function decodeFixtureKey(key) {
  const decoded = key.subarray(1);
  assert.deepEqual(Buffer.from(encode_vec_key(decoded)), Buffer.from(key));
  return decoded;
}

async function requestBody(request) {
  return new Uint8Array(await request.arrayBuffer());
}

// The qmdb clients always send binary protobuf, so the mocks only speak it.
function rpcResponse(schema, message) {
  return new Response(toBinary(schema, message), {
    headers: { 'content-type': 'application/proto' },
  });
}

for (const family of ['mmr', 'mmb']) {
  test(`test_current_ordered_variable_variable_keys_variable_values_${family}_browser_queries`, () => {
    // Native matrix cases bind these wire responses to their Commonware source state
    const get = fixture(family, 'get', GetRequestSchema, GetResponseSchema);
    const proof = toBinary(CurrentKeyValueProofSchema, get.response.proof);
    const verifyGet = (root, key) => verify_key_value_proof(proof, root, family, 'sha256', get.chunkSize, key);
    const value = verifyGet(get.root, get.request.key);
    assertHit(value, get.expected[0]);
    assert.deepEqual(Buffer.from(value.root), get.root);
    const wrongRoot = Buffer.from(get.root);
    wrongRoot[0] ^= 1;
    assert.throws(() => verifyGet(wrongRoot, get.request.key));
    assert.throws(() => verifyGet(get.root, encode_vec_key(new Uint8Array([255]))));

    const many = fixture(family, 'get_many', GetManyRequestSchema, GetManyResponseSchema);
    const verifyMany = (response = many.responseBytes, root = many.root) => verify_key_lookup_proof(response, root, family, 'sha256', many.chunkSize, many.request.keys);
    const results = verifyMany().results;
    assert.equal(results.length, many.expected.length);
    assert.deepEqual(results.map((result) => result.type), ['hit', 'miss', 'hit']);
    results.forEach((result, index) => {
      const [key, value] = many.expected[index].split(' ');
      assert.equal(Buffer.from(result.key).toString('hex'), key);
      if (value !== '-') assertHit(result, many.expected[index]);
      // A miss carries the root its exclusion was verified against, as a hit does.
      assert.deepEqual(Buffer.from(result.root), many.root);
    });
    assert.throws(() => verifyMany(many.responseBytes, wrongRoot));
    const [hit, miss, otherHit] = many.response.results;
    for (const results of [
      [hit, miss], [hit, miss, otherHit, hit], [hit, miss, hit],
      [miss, miss, otherHit], [otherHit, miss, hit],
    ]) {
      assert.throws(() => verifyMany(toBinary(GetManyResponseSchema, { ...many.response, results })));
    }
    assert.throws(() => verify_key_lookup_proof(many.responseBytes, many.root, family,
      'sha256', many.chunkSize, [many.request.keys[0], many.request.keys[0], many.request.keys[2]]));

    const subscribe = fixture(family, 'subscribe', SubscribeRequestSchema, SubscribeResponseSchema);
    const decoded = decode_operation_multi_proof_operations(
      toBinary(OperationMultiProofSchema, subscribe.response.proof), family, 'sha256');
    assert.equal(typeof decoded.tip, 'bigint');
    assert.equal(decoded.tip, BigInt(subscribe.expected[0]));
    assert.deepEqual(Buffer.from(decoded.root), subscribe.root);
    assert.equal(decoded.operations.length, subscribe.expected.length - 1);
    decoded.operations.forEach((entry, index) => {
      assert.ok(entry.location < decoded.tip);
      assertHit(entry, subscribe.expected[index + 1]);
    });

    const first = fixture(family, 'range_first', GetRangeRequestSchema, GetRangeResponseSchema);
    const last = fixture(family, 'range_last', GetRangeRequestSchema, GetRangeResponseSchema);
    const empty = fixture(family, 'range_empty', GetRangeRequestSchema, GetRangeResponseSchema);
    const page = verifyRange(first);
    assertRange(page, first.expected);
    assert.deepEqual(Buffer.from(page.root), first.root);
    assert.ok(page.nextStartKey !== null);
    const continuation = encode_vec_key(page.nextStartKey);
    assert.deepEqual(Buffer.from(continuation), Buffer.from(last.request.startKey));
    assertRange(verifyRange(last, last.responseBytes, last.root, continuation), last.expected);
    const emptyPage = verifyRange(empty);
    assertRange(emptyPage, empty.expected);
    assert.deepEqual(Buffer.from(emptyPage.root), empty.root);
    assert.throws(() => verifyRange(first, first.responseBytes, wrongRoot));
    first.response.startProof = undefined;
    assert.throws(() => verifyRange(first, toBinary(GetRangeResponseSchema, first.response)));
  });

  test(`test_current_${family}_clients_forward_tip_and_read_floor_and_verify_proofs`, async (t) => {
    const get = fixture(family, 'get', GetRequestSchema, GetResponseSchema);
    const many = fixture(family, 'get_many', GetManyRequestSchema, GetManyResponseSchema);
    const range = fixture(family, 'range_first', GetRangeRequestSchema, GetRangeResponseSchema);
    // An empty proof would encode to zero bytes, which the client reads as
    // missing, so give it a start location to reach wasm.
    const currentOperationResponse = create(GetCurrentOperationRangeResponseSchema, {
      proof: create(CurrentOperationRangeProofSchema, { startLocation: 1n }),
    });
    const large = (1n << 53n) + 100n;
    let abortFetch = false;
    let fetchSignal;
    let markFetchStarted;
    const fetchStarted = new Promise((resolve) => {
      markFetchStarted = resolve;
    });
    const forwarded = [];

    t.mock.method(globalThis, 'fetch', async (input, init) => {
      const request = new Request(input, init);
      const body = await requestBody(request);
      const path = new URL(request.url).pathname;
      let cases;
      if (path.endsWith('/GetMany')) {
        cases = [GetManyRequestSchema, GetManyResponseSchema, many.response];
      } else if (path.endsWith('/GetRange')) {
        cases = [GetRangeRequestSchema, GetRangeResponseSchema, range.response];
      } else if (path.endsWith('/GetCurrentOperationRange')) {
        cases = [GetCurrentOperationRangeRequestSchema, GetCurrentOperationRangeResponseSchema, currentOperationResponse];
      } else if (path.endsWith('/Get')) {
        cases = [GetRequestSchema, GetResponseSchema, get.response];
      } else {
        throw new Error(`unexpected QMDB RPC path ${path}`);
      }
      assert.equal(request.headers.get('content-type'), 'application/proto');
      const decoded = fromBinary(cases[0], body);
      forwarded.push({
        path,
        tip: decoded.tip,
        minSequenceNumber: decoded.minSequenceNumber,
        testHeader: request.headers.get('x-test-floor'),
        timeoutMs: Number(request.headers.get('connect-timeout-ms')),
      });
      if (abortFetch) {
        fetchSignal = init.signal;
        markFetchStarted();
        return new Promise((resolve, reject) => {
          init.signal.addEventListener('abort', () => reject(init.signal.reason), { once: true });
        });
      }
      return rpcResponse(cases[1], cases[2]);
    });

    function assertForwarded(method, tip, minSequenceNumber) {
      const request = forwarded.shift();
      assert.ok(request.path.endsWith(`/${method}`));
      assert.equal(request.tip, tip);
      assert.equal(request.minSequenceNumber, minSequenceNumber);
      assert.equal(request.testHeader, 'forwarded');
      assert.ok(request.timeoutMs > 0);
    }

    const client = new QmdbOrderedClient('http://qmdb.test', {
      merkleFamily: family,
      currentChunkSize: get.chunkSize,
    });
    const options = {
      headers: { 'x-test-floor': 'forwarded' },
      timeoutMs: 1000,
    };
    const getKey = Buffer.from(get.expected[0].split(' ')[0], 'hex');
    const manyKeys = many.expected.map((row) => Buffer.from(row.split(' ')[0], 'hex'));
    const rangeRequest = {
      startKey: decodeFixtureKey(range.request.startKey),
      ...(range.request.endKey === undefined
        ? {}
        : { endKey: decodeFixtureKey(range.request.endKey) }),
      limit: range.request.limit,
      tip: range.request.tip,
    };

    for (const minimum of [undefined, 0n, large]) {
      const one = await client.get(
        { key: getKey, tip: get.request.tip, minSequenceNumber: minimum },
        get.root,
        options,
      );
      assertHit(one, get.expected[0]);
      assert.deepEqual(Buffer.from(one.root), get.root);
      assertForwarded('Get', get.request.tip, minimum);

      const lookup = await client.getMany(
        { keys: manyKeys, tip: many.request.tip, minSequenceNumber: minimum },
        many.root,
        options,
      );
      assert.deepEqual(lookup.results.map((result) => result.type), ['hit', 'miss', 'hit']);
      assert.ok(lookup.results.every((result) => Buffer.from(result.root).equals(many.root)));
      assertForwarded('GetMany', many.request.tip, minimum);

      const page = await client.getRange(
        { ...rangeRequest, minSequenceNumber: minimum },
        range.root,
        options,
      );
      assertRange(page, range.expected);
      assert.deepEqual(Buffer.from(page.root), range.root);
      assertForwarded('GetRange', range.request.tip, minimum);

      await assert.rejects(client.currentOperationRange({
        tip: range.request.tip,
        startLocation: 0n,
        maxLocations: 1,
        minSequenceNumber: minimum,
      }, range.root, options), /current operation range proof has no operations/);
      assertForwarded('GetCurrentOperationRange', range.request.tip, minimum);
    }

    abortFetch = true;
    const controller = new AbortController();
    const aborted = client.get(
      { key: getKey, tip: get.request.tip },
      get.root,
      {
        headers: { 'x-test-floor': 'forwarded' },
        signal: controller.signal,
        timeoutMs: 1000,
      },
    );
    await fetchStarted;
    controller.abort();
    await assert.rejects(aborted);
    assertForwarded('Get', get.request.tip, undefined);
    assert.equal(fetchSignal.aborted, true);
    assert.equal(forwarded.length, 0);
  });

  test(`test_current_${family}_ordered_operations_client_verifies_decoded_operations`, async (t) => {
    // A subscription frame's proof is an operation multi-proof of ordered operations, and its
    // ops-root witness binds it to the fixture's current root.
    const subscribe = fixture(family, 'subscribe', SubscribeRequestSchema, SubscribeResponseSchema);
    const proof = subscribe.response.proof;
    const tip = BigInt(subscribe.expected[0]);
    const locations = proof.operations.map(({ location }) => location);
    const minSequenceNumber = (1n << 53n) + 100n;
    const request = { tip, locations, minSequenceNumber };

    // Serves the frame's proof, checking the forwarded request unless `checkRequest` is false.
    function serve(checkRequest) {
      t.mock.method(globalThis, 'fetch', async (input, init) => {
        const sent = new Request(input, init);
        assert.ok(sent.url.endsWith('/qmdb.v1.OperationLogService/GetOperations'));
        if (checkRequest) {
          const decoded = fromBinary(GetOperationsRequestSchema, await requestBody(sent));
          assert.equal(decoded.tip, tip);
          assert.deepEqual(decoded.locations, locations);
          assert.equal(decoded.minSequenceNumber, minSequenceNumber);
        }
        return rpcResponse(GetOperationsResponseSchema, create(GetOperationsResponseSchema, { proof }));
      });
    }

    // The operations decode in request order and carry the trusted root.
    serve(true);
    const client = new QmdbOrderedClient('http://qmdb.test', { merkleFamily: family });
    const verified = await client.operations(request, subscribe.root);
    assert.deepEqual(Buffer.from(verified.root), subscribe.root);
    assert.deepEqual(verified.operations.map(({ location }) => location), locations);
    assert.equal(verified.operations.length, subscribe.expected.length - 1);
    verified.operations.forEach((entry, index) => assertHit(entry, subscribe.expected[index + 1]));
    assert.equal(verified.proofSizeBytes, toBinary(OperationMultiProofSchema, proof).length);

    // A wrong root is rejected.
    const wrongRoot = Buffer.from(subscribe.root);
    wrongRoot[0] ^= 1;
    await assert.rejects(client.operations(request, wrongRoot), /root/);

    // A proof for other locations than requested is rejected.
    // The transport captures `fetch` at construction, so use a fresh client.
    t.mock.restoreAll();
    serve(false);
    const mismatched = new QmdbOrderedClient('http://qmdb.test', { merkleFamily: family });
    await assert.rejects(mismatched.operations({ tip, locations: locations.slice(1) }, subscribe.root), /locations/);
  });
}

test('test_current_clients_reject_invalid_read_floors_before_dispatch', async (t) => {
  let requests = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    requests += 1;
    throw new Error('unexpected request');
  });
  const client = new QmdbOrderedClient('http://qmdb.test');
  for (const minimum of [-1n, 1n << 64n, 1]) {
    await assert.rejects(client.get({ key: '', tip: 1n, minSequenceNumber: minimum }, ''), /64-bit/);
    await assert.rejects(
      client.getMany({ keys: [''], tip: 1n, minSequenceNumber: minimum }, ''),
      /64-bit/,
    );
    await assert.rejects(client.getRange({
      startKey: '', limit: 1, tip: 1n, minSequenceNumber: minimum,
    }, ''), /64-bit/);
    await assert.rejects(client.currentOperationRange({
      tip: 1n, startLocation: 0n, maxLocations: 1, minSequenceNumber: minimum,
    }, ''), /64-bit/);
  }
  assert.equal(requests, 0);
});

test('test_current_clients_reject_invalid_tips_before_dispatch', async (t) => {
  let requests = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    requests += 1;
    throw new Error('unexpected request');
  });
  const client = new QmdbOrderedClient('http://qmdb.test');
  for (const tip of [undefined, -1n, 1n << 64n, 1]) {
    await assert.rejects(client.get({ key: '', tip }, ''), /tip must be an unsigned 64-bit bigint/);
    await assert.rejects(client.getMany({ keys: [''], tip }, ''), /tip must be an unsigned 64-bit bigint/);
    await assert.rejects(
      client.getRange({ startKey: '', limit: 1, tip }, ''),
      /tip must be an unsigned 64-bit bigint/,
    );
  }
  assert.equal(requests, 0);
});
