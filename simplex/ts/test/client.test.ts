import assert from 'node:assert/strict';
import test from 'node:test';
import { StoreClient, ReadSession, StoreWriteBatch } from '@exowarexyz/sdk';
import {
  SimplexReader,
  SimplexRecordKind,
  SimplexSubscriptions,
  SimplexWriter,
  headerByDigestKey,
  createWasmSimplexCertificateVerifier,
  createWasmSimplexBlockVerifier,
  createWasmSimplexHeaderVerifier,
  blockByDigestKey,
  bytesToHex,
  decodeSimplexBlockData,
  encodeSimplexBlockData,
  finalizationByHeightKey,
  hexToBytes,
  normalizeU64,
  notarizationByRoundKey,
  finalizationByRoundKey,
  rangeForKind,
  type SimplexCertificateVerifier,
} from '../src/index.js';

test('hex helpers round trip optional 0x prefix', () => {
  assert.deepEqual(Array.from(hexToBytes('0x000102ff')), [0, 1, 2, 255]);
  assert.equal(bytesToHex(new Uint8Array([0, 1, 2, 255])), '000102ff');
  assert.throws(() => hexToBytes('abc'), /even-length/);
});

test('simplex keys match the Rust key layout', () => {
  // simplex/rs/src/keys.rs::tests::key_layout asserts the same bytes
  const digest = 'ab'.repeat(32);
  assert.equal(bytesToHex(headerByDigestKey(digest)), `01${digest}`);
  assert.equal(bytesToHex(blockByDigestKey(digest)), `02${digest}`);
  assert.equal(bytesToHex(notarizationByRoundKey(0x100000000n, 7)), '0300000001000000000000000000000007');
  assert.equal(bytesToHex(finalizationByRoundKey(0x100000000n, 7)), '0400000001000000000000000000000007');
  assert.equal(bytesToHex(finalizationByHeightKey(258n)), '050000000000000102');
  const range = rangeForKind(SimplexRecordKind.FinalizationByHeight);
  assert.equal(bytesToHex(range.start), '05');
  assert.equal(bytesToHex(range.end), '06');
});

test('u64 helper rejects unsafe JavaScript numbers', () => {
  assert.equal(normalizeU64(Number.MAX_SAFE_INTEGER).toString(), '9007199254740991');
  assert.throws(() => normalizeU64(Number.MAX_SAFE_INTEGER + 1), /safe integer/);
});

test('stages block, finalization, and header rows into one StoreWriteBatch', () => {
  const store = new StoreClient('http://127.0.0.1:1').unprefixed();
  const simplex = new SimplexWriter(store);
  assert.deepEqual(simplex.prepareHeader({ digest: 'c0', header: 'a0' }), {
    entries: [{ key: headerByDigestKey('c0'), value: new Uint8Array([0xa0]) }],
    summary: {
      headers: 1,
      blocks: 0,
      notarizations: 0,
      finalizations: 0,
      finalizationHeightIndexes: 0,
    },
  });

  const block = simplex.prepareBlock({ digest: 'd0', header: 'b0', body: 'c0c1' });
  const finalization = simplex.prepareFinalized({
    digest: 'e0',
    header: 'e1',
    epoch: 0,
    view: 7,
    height: 11,
    finalized: 'f1',
  });
  assert.deepEqual(block.summary, {
    headers: 1,
    blocks: 1,
    notarizations: 0,
    finalizations: 0,
    finalizationHeightIndexes: 0,
  });
  assert.deepEqual(finalization.summary, {
    headers: 1,
    blocks: 0,
    notarizations: 0,
    finalizations: 1,
    finalizationHeightIndexes: 1,
  });

  const batch = simplex.stageUpload(block, new StoreWriteBatch());
  simplex.stageUpload(finalization, batch);
  assert.equal(batch.length, 5);
  assert.deepEqual(
    batch.entries().map((entry) => bytesToHex(entry.key)),
    ['01d0', '02d0', '01e0', '0400000000000000000000000000000007', '05000000000000000b'],
  );
  assert.deepEqual(decodeSimplexBlockData(batch.entries()[1].value), {
    header: new Uint8Array([0xb0]),
    body: new Uint8Array([0xc0, 0xc1]),
  });
  assert.deepEqual(batch.entries()[2].value, new Uint8Array([0xe1]));
});

test('stages notarization and header rows', () => {
  const simplex = new SimplexWriter(new StoreClient('http://127.0.0.1:1').unprefixed());
  const notarization = simplex.prepareNotarized({
    digest: 'e0',
    header: 'e1',
    epoch: 0,
    view: 7,
    notarized: 'a1',
  });
  assert.deepEqual(notarization, {
    entries: [
      { key: headerByDigestKey('e0'), value: new Uint8Array([0xe1]) },
      { key: notarizationByRoundKey(0, 7), value: new Uint8Array([0xa1]) },
    ],
    summary: {
      headers: 1,
      blocks: 0,
      notarizations: 1,
      finalizations: 0,
      finalizationHeightIndexes: 0,
    },
  });
});

test('header rows require a non-empty digest and header', () => {
  const simplex = new SimplexWriter(new StoreClient('http://127.0.0.1:1').unprefixed());
  const empty = /non-empty digest and header/;
  assert.throws(() => simplex.prepareHeader({ digest: '', header: 'e1' }), RangeError);
  assert.throws(() => simplex.prepareHeader({ digest: 'e0', header: new Uint8Array() }), empty);
  assert.throws(() => simplex.prepareBlock({ digest: '', header: 'e1', body: 'b0' }), empty);

  // A certificate upload without digest and header must not write a header row.
  assert.throws(
    () => simplex.prepareNotarized({ epoch: 0, view: 7, notarized: 'a1' } as never),
    empty,
  );
  assert.throws(
    () => simplex.prepareFinalized({ epoch: 0, view: 7, height: 11, finalized: 'f1' } as never),
    empty,
  );
});

test('upload validation rejects a finalization before ingest', async () => {
  const client = new StoreClient('http://127.0.0.1:1', {
    putLimits: { maxEntries: 2 },
  });
  let calls = 0;
  Object.defineProperty(client.ingest, 'put', {
    value: async () => {
      calls++;
      return { sequenceNumber: 1n };
    },
  });
  const simplex = new SimplexWriter(client.unprefixed());

  await assert.rejects(
    () => simplex.uploadFinalized({
      digest: 'e0',
      header: 'e1',
      epoch: 0,
      view: 7,
      height: 11,
      finalized: 'f1',
    }),
    /between 1 and 2 entries, got 3/,
  );
  assert.equal(calls, 0);
});

test('valid finalization upload remains one Put and one receipt', async () => {
  const client = new StoreClient('http://127.0.0.1:1', {
    putLimits: { maxEntries: 3 },
  });
  let calls = 0;
  let keys: string[] = [];
  Object.defineProperty(client.ingest, 'put', {
    value: async (request: Parameters<typeof client.ingest.put>[0]) => {
      calls++;
      assert.ok(request.kvs);
      keys = request.kvs.map((entry) => {
        assert.ok(entry.key);
        return bytesToHex(entry.key);
      });
      return { sequenceNumber: 19n };
    },
  });
  const simplex = new SimplexWriter(client.unprefixed());

  const receipt = await simplex.uploadFinalized({
    digest: 'e0',
    header: 'e1',
    epoch: 0,
    view: 7,
    height: 11,
    finalized: 'f1',
  });

  assert.equal(calls, 1);
  assert.deepEqual(keys, [
    '01e0',
    '0400000000000000000000000000000007',
    '05000000000000000b',
  ]);
  assert.deepEqual(receipt, {
    storeSequenceNumber: 19n,
    summary: {
      headers: 1,
      blocks: 0,
      notarizations: 0,
      finalizations: 1,
      finalizationHeightIndexes: 1,
    },
  });
});

test('streams header and full block data separately', async () => {
  const store = new StoreClient('http://127.0.0.1:1').unprefixed();
  const full = encodeSimplexBlockData('aa', 'bbcc');
  store.subscribe = async function* () {
    yield {
      sequenceNumber: 4n,
      entries: [
        { key: headerByDigestKey('01'), value: new Uint8Array([0xaa]) },
        { key: blockByDigestKey('01'), value: full },
      ],
    };
  };

  const simplex = new SimplexSubscriptions(store);
  const headerBatches = [];
  for await (const batch of simplex.subscribeHeadersRaw()) {
    headerBatches.push(batch);
  }
  assert.deepEqual(headerBatches[0].entries, [
    {
      kind: 'header',
      key: headerByDigestKey('01'),
      digest: new Uint8Array([0x01]),
      raw: new Uint8Array([0xaa]),
    },
  ]);

  const blockBatches = [];
  for await (const batch of simplex.subscribeBlocksRaw()) {
    blockBatches.push(batch);
  }
  assert.deepEqual(blockBatches[0].entries, [
    {
      kind: 'block',
      key: blockByDigestKey('01'),
      digest: new Uint8Array([0x01]),
      raw: full,
      header: new Uint8Array([0xaa]),
      body: new Uint8Array([0xbb, 0xcc]),
    },
  ]);
});

test('certificate getters apply the supplied verifier', async () => {
  const store = new StoreClient('http://127.0.0.1:1').unprefixed();
  const session = ReadSession.fixed(store);
  const rows = new Map<string, Uint8Array>([
    [bytesToHex(notarizationByRoundKey(0, 3)), new Uint8Array([0xa3])],
    [bytesToHex(finalizationByRoundKey(0, 4)), new Uint8Array([0xf4])],
  ]);
  session.get = async (key: Uint8Array) => {
    const value = rows.get(bytesToHex(key));
    return value ? { value } : null;
  };

  const verifier: SimplexCertificateVerifier<{ view: bigint }, { index: string }> = {
    verifyNotarized: (bytes, context) =>
      bytes[0] === 0xa3 && context.source === 'get' ? { view: context.view } : null,
    verifyFinalized: (bytes, context) =>
      bytes[0] === 0xf4 && context.source === 'get' ? { index: context.index } : null,
  };
  const simplex = SimplexReader.withSession(session);

  assert.deepEqual(await simplex.getNotarizedByRound(verifier, 0, 3), { view: 3n });
  assert.deepEqual(await simplex.getFinalizedByRound(verifier, 0, 4), { index: 'round' });
  assert.deepEqual(await simplex.getNotarizedByRoundRaw(0, 3), new Uint8Array([0xa3]));
});

test('readers preserve absent and explicit-zero session floors', async () => {
  const client = new StoreClient('http://127.0.0.1:1');
  const store = client.unprefixed();
  const requested: Array<bigint | undefined> = [];
  const connectGet = client.query.get;
  type QueryGetResponse = Awaited<ReturnType<typeof connectGet>>;
  client.query.get = async (request) => {
    requested.push(request.minSequenceNumber);
    return { value: new Uint8Array([0xaa]) } as QueryGetResponse;
  };

  await SimplexReader.withSession(ReadSession.fixed(store)).getHeaderRaw('01');
  await SimplexReader.withSession(ReadSession.fixed(store, 0n)).getHeaderRaw('01');

  assert.deepEqual(requested, [undefined, 0n]);
});

test('unary point reads use the session floor and forward call options', async () => {
  const client = new StoreClient('http://127.0.0.1:1');
  const store = client.unprefixed();
  const minSequenceNumber = 23n;
  const rows = new Map<string, Uint8Array>([
    [bytesToHex(headerByDigestKey('01')), new Uint8Array([0xa1])],
    [bytesToHex(blockByDigestKey('02')), encodeSimplexBlockData('a2', 'b2')],
    [bytesToHex(notarizationByRoundKey(2, 3)), new Uint8Array([0xa3])],
    [bytesToHex(finalizationByRoundKey(2, 4)), new Uint8Array([0xa4])],
    [bytesToHex(finalizationByHeightKey(5)), new Uint8Array([0xa5])],
  ]);
  const callOptions = { timeoutMs: 1_234 };
  const calls: Array<[string, bigint | undefined, unknown]> = [];
  const connectGet = client.query.get;
  type QueryGetResponse = Awaited<ReturnType<typeof connectGet>>;
  client.query.get = async (request, options) => {
    assert.ok(request.key);
    calls.push([bytesToHex(request.key), request.minSequenceNumber, options]);
    const value = rows.get(bytesToHex(request.key));
    return { value } as QueryGetResponse;
  };

  const verifier: SimplexCertificateVerifier<Uint8Array, Uint8Array> = {
    verifyNotarized: (bytes) => bytes,
    verifyFinalized: (bytes) => bytes,
  };
  const simplex = SimplexReader.withSession(ReadSession.fixed(store, minSequenceNumber));

  await simplex.getHeaderRaw('01', callOptions);
  await simplex.getBlockRaw('02', callOptions);
  await simplex.getNotarizedByRound(verifier, 2, 3, callOptions);
  await simplex.getNotarizedByRoundRaw(2, 3, callOptions);
  await simplex.getFinalizedByRound(verifier, 2, 4, callOptions);
  await simplex.getFinalizedByRoundRaw(2, 4, callOptions);
  await simplex.getFinalizedByHeight(verifier, 5, callOptions);
  await simplex.getFinalizedByHeightRaw(5, callOptions);

  assert.deepEqual(calls, [
    [bytesToHex(headerByDigestKey('01')), minSequenceNumber, callOptions],
    [bytesToHex(blockByDigestKey('02')), minSequenceNumber, callOptions],
    [bytesToHex(notarizationByRoundKey(2, 3)), minSequenceNumber, callOptions],
    [bytesToHex(notarizationByRoundKey(2, 3)), minSequenceNumber, callOptions],
    [bytesToHex(finalizationByRoundKey(2, 4)), minSequenceNumber, callOptions],
    [bytesToHex(finalizationByRoundKey(2, 4)), minSequenceNumber, callOptions],
    [bytesToHex(finalizationByHeightKey(5)), minSequenceNumber, callOptions],
    [bytesToHex(finalizationByHeightKey(5)), minSequenceNumber, callOptions],
  ]);
});

test('exact-height reads forward Connect call options', async () => {
  const client = new StoreClient('http://127.0.0.1:1');
  const store = client.unprefixed();
  const minSequenceNumber = 31n;
  const value = new Uint8Array([0xa5]);
  const controller = new AbortController();
  const callOptions = { signal: controller.signal, timeoutMs: 1_234 };
  const calls: Array<{
    key: string;
    minSequenceNumber: bigint | undefined;
    options: Parameters<typeof client.query.get>[1];
  }> = [];
  const connectGet = client.query.get;
  type QueryGetResponse = Awaited<ReturnType<typeof connectGet>>;

  client.query.get = async (request, options) => {
    assert.ok(request.key);
    calls.push({
      key: bytesToHex(request.key),
      minSequenceNumber: request.minSequenceNumber,
      options,
    });
    return { value } as QueryGetResponse;
  };

  const verifier: SimplexCertificateVerifier<Uint8Array, Uint8Array> = {
    verifyNotarized: (bytes) => bytes,
    verifyFinalized: (bytes) => bytes,
  };
  const simplex = SimplexReader.withSession(ReadSession.fixed(store, minSequenceNumber));

  assert.deepEqual(
    await simplex.getFinalizedByHeight(verifier, 5, callOptions),
    value,
  );
  assert.deepEqual(
    await simplex.getFinalizedByHeightRaw(5, callOptions),
    value,
  );
  assert.deepEqual(
    calls.map(({ key, minSequenceNumber: minimum }) => [key, minimum]),
    [
      [bytesToHex(finalizationByHeightKey(5)), minSequenceNumber],
      [bytesToHex(finalizationByHeightKey(5)), minSequenceNumber],
    ],
  );
  assert.equal(calls[0].options, callOptions);
  assert.equal(calls[1].options, callOptions);
  assert.equal(calls[0].options?.signal, controller.signal);
  assert.equal(calls[1].options?.signal, controller.signal);
});

test('default readers advance monotonically and share observations only with clones', async () => {
  const client = new StoreClient('http://127.0.0.1:1');
  const store = client.unprefixed();
  const requested: Array<bigint | undefined> = [];
  type QueryGetResponse = Awaited<ReturnType<typeof client.query.get>>;
  client.query.get = async (request) => {
    requested.push(request.minSequenceNumber);
    return { detail: { sequenceNumber: 11n } } as QueryGetResponse;
  };
  const reader = new SimplexReader(store);
  const clone = reader.clone();
  const independent = new SimplexReader(store);

  assert.equal(reader.minSequenceNumber(), undefined);
  await reader.getHeaderRaw('01');
  assert.equal(clone.minSequenceNumber(), 11n);
  assert.equal(independent.evaluatedSequence(), undefined);
  assert.equal(independent.minSequenceNumber(), undefined);
  await clone.getHeaderRaw('01');
  await independent.getHeaderRaw('01');
  assert.deepEqual(requested, [undefined, 11n, undefined]);
});

test('derived readers strengthen only their handle and share observations', async () => {
  const client = new StoreClient('http://127.0.0.1:1');
  const store = client.unprefixed();
  const requested: Array<bigint | undefined> = [];
  const connectGet = client.query.get;
  type QueryGetResponse = Awaited<ReturnType<typeof connectGet>>;
  client.query.get = async (request) => {
    requested.push(request.minSequenceNumber);
    return {
      value: new Uint8Array([0xaa]),
      detail: { sequenceNumber: 11n },
    } as QueryGetResponse;
  };
  const parent = SimplexReader.withSession(ReadSession.fixed(store, 4n));
  const derived = parent.withMinSequenceNumber(8n);
  const clone = derived.clone();

  assert.equal(parent.minSequenceNumber(), 4n);
  assert.equal(derived.minSequenceNumber(), 8n);
  assert.equal(clone.minSequenceNumber(), 8n);
  assert.equal(parent.evaluatedSequence(), undefined);

  await parent.getHeaderRaw('01');
  assert.equal(derived.evaluatedSequence(), 11n);
  await derived.getHeaderRaw('01');

  assert.deepEqual(requested, [4n, 8n]);
  assert.equal(parent.minSequenceNumber(), 4n);
  assert.equal(derived.minSequenceNumber(), 8n);
  assert.equal(clone.evaluatedSequence(), 11n);
});

test('latest finalization reads forward minimum sequence numbers', async () => {
  const client = new StoreClient('http://127.0.0.1:1');
  const store = client.unprefixed();
  const minSequenceNumber = 29n;
  const key = finalizationByHeightKey(7);
  const value = new Uint8Array([0xa7]);
  const callOptions = { timeoutMs: 4_321 };
  const calls: Array<{ minimum: bigint | undefined; options: unknown }> = [];
  client.query.range = (request, options) => {
    calls.push({ minimum: request.minSequenceNumber, options });
    return (async function* () {
      yield { results: [{ key, value }] } as never;
    })();
  };

  const verifier: SimplexCertificateVerifier<Uint8Array, Uint8Array> = {
    verifyNotarized: (bytes) => bytes,
    verifyFinalized: (bytes) => bytes,
  };
  const simplex = SimplexReader.withSession(ReadSession.fixed(store, minSequenceNumber));

  assert.deepEqual(await simplex.latestFinalized(verifier, callOptions), value);
  assert.deepEqual(await simplex.latestFinalizedRaw(callOptions), value);
  assert.deepEqual(calls, [
    { minimum: minSequenceNumber, options: callOptions },
    { minimum: minSequenceNumber, options: callOptions },
  ]);
});

test('WASM header verifier adapter passes payload and header', () => {
  const calls: string[] = [];
  const verifyHeader = createWasmSimplexHeaderVerifier({
    verify_header: (payload, header) => {
      calls.push([bytesToHex(payload), bytesToHex(header)].join(':'));
      return bytesToHex(payload) === 'aa' && bytesToHex(header) === 'bb';
    },
  });

  assert.equal(
    verifyHeader({
      certificate: {
        scheme: 'ed25519',
        epoch: 0n,
        view: 1n,
        parent: 0n,
        payload: new Uint8Array([0xaa]),
        certificate: new Uint8Array([0xcc]),
        header: new Uint8Array([0xbb]),
      },
      context: {
        kind: 'notarization',
        source: 'get',
        key: notarizationByRoundKey(0, 1),
        raw: new Uint8Array([0xee]),
        epoch: 0n,
        view: 1n,
      },
      raw: new Uint8Array([0xee]),
      payload: new Uint8Array([0xaa]),
      header: new Uint8Array([0xbb]),
    }),
    true,
  );
  assert.deepEqual(calls, ['aa:bb']);
  assert.throws(() => createWasmSimplexHeaderVerifier({} as never), /missing verify_header/);
});

test('WASM block verifier adapter passes payload, header, and body', () => {
  const calls: string[] = [];
  const verifyBlock = createWasmSimplexBlockVerifier({
    verify_block: (payload, header, body) => {
      calls.push([bytesToHex(payload), bytesToHex(header), bytesToHex(body)].join(':'));
      return bytesToHex(payload) === 'aa' && bytesToHex(header) === 'bb';
    },
  });

  assert.equal(
    verifyBlock({
      certificate: {
        scheme: 'ed25519',
        epoch: 0n,
        view: 1n,
        parent: 0n,
        payload: new Uint8Array([0xaa]),
        certificate: new Uint8Array([0xcc]),
        header: new Uint8Array([0xbb]),
      },
      context: {
        kind: 'notarization',
        source: 'get',
        key: notarizationByRoundKey(0, 1),
        raw: new Uint8Array([0xee]),
        epoch: 0n,
        view: 1n,
      },
      raw: new Uint8Array([0xee]),
      payload: new Uint8Array([0xaa]),
      header: new Uint8Array([0xbb]),
      body: new Uint8Array([0xdd]),
    }),
    true,
  );
  assert.deepEqual(calls, ['aa:bb:dd']);
  assert.throws(() => createWasmSimplexBlockVerifier({} as never), /missing verify_block/);
});

test('Simplex WASM verifier adapter is scheme-parameterized', async () => {
  const headerVerifications: string[] = [];
  const verifier = createWasmSimplexCertificateVerifier(
    {
      verify_notarized: (payloadKind, identity, _scheme, namespace, material, bytes) => ({
        epoch: 0n,
        view: 11n,
        parent: 10n,
        payload: payloadKind === 'sha256' ? namespace : new Uint8Array(),
        certificate: material,
        header: bytes,
      }),
      verify_finalized: (payloadKind, identity, _scheme, namespace, material, bytes) => ({
        epoch: 0n,
        view: 12n,
        parent: 11n,
        payload: payloadKind === 'sha256' ? Array.from(namespace) : [],
        certificate: Array.from(material),
        header: Array.from(bytes),
      }),
    },
    {
      scheme: 'bls12381-threshold-vrf-min-sig',
      payloadKind: 'sha256',
      identity: 'ed25519',
      namespace: '0a',
      verificationMaterial: '0b',
      verifyHeader: ({ payload, header, raw, context }) => {
        headerVerifications.push(
          [
            context.kind,
            bytesToHex(payload),
            bytesToHex(header),
            bytesToHex(raw),
          ].join(':'),
        );
        return true;
      },
    },
  );

  assert.deepEqual(
    await verifier.verifyNotarized(new Uint8Array([0xc0]), {
      kind: 'notarization',
      source: 'get',
      key: notarizationByRoundKey(0, 11),
      raw: new Uint8Array([0xc0]),
      epoch: 0n,
      view: 11n,
    }),
    {
      scheme: 'bls12381-threshold-vrf-min-sig',
      epoch: 0n,
      view: 11n,
      parent: 10n,
      payload: new Uint8Array([0x0a]),
      certificate: new Uint8Array([0x0b]),
      header: new Uint8Array([0xc0]),
    },
  );

  assert.deepEqual(
    await verifier.verifyFinalized(new Uint8Array([0xd0]), {
      kind: 'finalization',
      index: 'round',
      source: 'get',
      key: finalizationByRoundKey(0, 12),
      raw: new Uint8Array([0xd0]),
      epoch: 0n,
      view: 12n,
    }),
    {
      scheme: 'bls12381-threshold-vrf-min-sig',
      epoch: 0n,
      view: 12n,
      parent: 11n,
      payload: new Uint8Array([0x0a]),
      certificate: new Uint8Array([0x0b]),
      header: new Uint8Array([0xd0]),
    },
  );
  assert.deepEqual(headerVerifications, [
    'notarization:0a:c0:c0',
    'finalization:0a:d0:d0',
  ]);
});

test('Simplex WASM verifier adapter supports coding commitment payloads', async () => {
  const calls: string[] = [];
  const verifier = createWasmSimplexCertificateVerifier(
    {
      verify_notarized: (payloadKind, identity, scheme, namespace, material, bytes) => {
        calls.push(`notarized:${payloadKind}:${identity}:${scheme}:${bytesToHex(bytes)}`);
        return {
          epoch: 0n,
          view: 3n,
          parent: 2n,
          payload: namespace,
          certificate: material,
          header: bytes,
        };
      },
      verify_finalized: (payloadKind, identity, scheme, namespace, material, bytes) => {
        calls.push(`finalized:${payloadKind}:${identity}:${scheme}:${bytesToHex(bytes)}`);
        return {
          epoch: 0n,
          view: 4n,
          parent: 3n,
          payload: namespace,
          certificate: material,
          header: bytes,
        };
      },
    },
    {
      scheme: 'bls12381-threshold-standard-min-sig',
      payloadKind: 'coding-commitment',
      identity: 'ed25519',
      namespace: 'aa',
      verificationMaterial: 'bb',
      verifyHeader: () => true,
    },
  );

  await verifier.verifyNotarized(new Uint8Array([0xc1]), {
    kind: 'notarization',
    source: 'get',
    key: notarizationByRoundKey(0, 3),
    raw: new Uint8Array([0xc1]),
    epoch: 0n,
    view: 3n,
  });
  await verifier.verifyFinalized(new Uint8Array([0xd1]), {
    kind: 'finalization',
    index: 'round',
    source: 'get',
    key: finalizationByRoundKey(0, 4),
    raw: new Uint8Array([0xd1]),
    epoch: 0n,
    view: 4n,
  });

  assert.deepEqual(calls, [
    'notarized:coding-commitment:ed25519:bls12381-threshold-standard-min-sig:c1',
    'finalized:coding-commitment:ed25519:bls12381-threshold-standard-min-sig:d1',
  ]);
});

test('Simplex WASM verifier adapter passes non-SHA payloads through', async () => {
  const calls: string[] = [];
  const verifier = createWasmSimplexCertificateVerifier(
    {
      verify_notarized: (payloadKind, identity, scheme, namespace, material, bytes) => {
        calls.push(`notarized:${payloadKind}:${identity}:${scheme}:${bytesToHex(bytes)}`);
        return {
          epoch: 0n,
          view: 5n,
          parent: 4n,
          payload: namespace,
          certificate: material,
          header: bytes,
        };
      },
      verify_finalized: (payloadKind, identity, scheme, namespace, material, bytes) => {
        calls.push(`finalized:${payloadKind}:${identity}:${scheme}:${bytesToHex(bytes)}`);
        return {
          epoch: 0n,
          view: 6n,
          parent: 5n,
          payload: namespace,
          certificate: material,
          header: bytes,
        };
      },
    },
    {
      scheme: 'ed25519',
      payloadKind: 'blake3',
      identity: 'ed25519',
      namespace: '01',
      verificationMaterial: '02',
      verifyHeader: () => true,
    },
  );

  await verifier.verifyNotarized(new Uint8Array([0xa1]), {
    kind: 'notarization',
    source: 'get',
    key: notarizationByRoundKey(0, 5),
    raw: new Uint8Array([0xa1]),
    epoch: 0n,
    view: 5n,
  });
  await verifier.verifyFinalized(new Uint8Array([0xb1]), {
    kind: 'finalization',
    index: 'round',
    source: 'get',
    key: finalizationByRoundKey(0, 6),
    raw: new Uint8Array([0xb1]),
    epoch: 0n,
    view: 6n,
  });

  assert.deepEqual(calls, [
    'notarized:blake3:ed25519:ed25519:a1',
    'finalized:blake3:ed25519:ed25519:b1',
  ]);
});

test('Simplex WASM verifier adapter forwards ML-DSA scheme and identity', async () => {
  const calls: string[] = [];
  const verifier = createWasmSimplexCertificateVerifier(
    {
      verify_notarized: (payloadKind, identity, scheme, _namespace, _material, bytes) => {
        calls.push(`notarized:${payloadKind}:${identity}:${scheme}:${bytesToHex(bytes)}`);
        return {
          epoch: 0n,
          view: 3n,
          parent: 2n,
          payload: [0xaa],
          certificate: [0xbb],
          header: [0xcc],
        };
      },
      verify_finalized: (payloadKind, identity, scheme, _namespace, _material, bytes) => {
        calls.push(`finalized:${payloadKind}:${identity}:${scheme}:${bytesToHex(bytes)}`);
        return {
          epoch: 0n,
          view: 4n,
          parent: 3n,
          payload: [0xdd],
          certificate: [0xee],
          header: [0xff],
        };
      },
    },
    {
      scheme: 'ml-dsa-65',
      payloadKind: 'sha256',
      identity: 'ml-dsa-65',
      namespace: '0x01',
      verificationMaterial: '0x02',
      verifyHeader: () => true,
    },
  );

  const notarized = await verifier.verifyNotarized(new Uint8Array([0xa2]), {
    kind: 'notarization',
    source: 'get',
    key: notarizationByRoundKey(0, 3),
    raw: new Uint8Array([0xa2]),
    epoch: 0n,
    view: 3n,
  });
  const finalized = await verifier.verifyFinalized(new Uint8Array([0xb2]), {
    kind: 'finalization',
    index: 'round',
    source: 'get',
    key: finalizationByRoundKey(0, 4),
    raw: new Uint8Array([0xb2]),
    epoch: 0n,
    view: 4n,
  });

  assert.ok(notarized);
  assert.ok(finalized);
  assert.equal(notarized.scheme, 'ml-dsa-65');
  assert.equal(finalized.scheme, 'ml-dsa-65');
  assert.deepEqual(calls, [
    'notarized:sha256:ml-dsa-65:ml-dsa-65:a2',
    'finalized:sha256:ml-dsa-65:ml-dsa-65:b2',
  ]);
});

test('Simplex WASM verifier adapter rejects failed header verification', async () => {
  const verifier = createWasmSimplexCertificateVerifier(
    {
      verify_notarized: () => ({
        scheme: 'ed25519',
        epoch: 0n,
        view: 1n,
        parent: 0n,
        payload: [0x01],
        certificate: [0x02],
        header: [0x03],
      }),
      verify_finalized: () => null,
    },
    {
      scheme: 'ed25519',
      payloadKind: 'sha256',
      identity: 'ed25519',
      namespace: '',
      verificationMaterial: '',
      verifyHeader: () => false,
    },
  );

  assert.equal(
    await verifier.verifyNotarized(new Uint8Array([0xc0]), {
      kind: 'notarization',
      source: 'get',
      key: notarizationByRoundKey(0, 1),
      raw: new Uint8Array([0xc0]),
      epoch: 0n,
      view: 1n,
    }),
    null,
  );
});

test('Simplex WASM verifier adapter propagates verifier errors', async () => {
  const verifier = createWasmSimplexCertificateVerifier(
    {
      verify_notarized: () => {
        throw new Error('failed to decode notarized artifact: bad bytes');
      },
      verify_finalized: () => {
        throw new Error('finalization certificate verification failed');
      },
    },
    {
      scheme: 'ed25519',
      payloadKind: 'sha256',
      identity: 'ed25519',
      namespace: '',
      verificationMaterial: '',
      verifyHeader: () => true,
    },
  );

  await assert.rejects(
    async () => verifier.verifyNotarized(new Uint8Array([0xc0]), {
      kind: 'notarization',
      source: 'get',
      key: notarizationByRoundKey(0, 1),
      raw: new Uint8Array([0xc0]),
      epoch: 0n,
      view: 1n,
    }),
    /failed to decode notarized artifact: bad bytes/,
  );

  await assert.rejects(
    async () => verifier.verifyFinalized(new Uint8Array([0xd0]), {
      kind: 'finalization',
      index: 'round',
      source: 'get',
      key: finalizationByRoundKey(0, 2),
      raw: new Uint8Array([0xd0]),
      epoch: 0n,
      view: 2n,
    }),
    /finalization certificate verification failed/,
  );
});

test('streams and verifies certificate entries', async () => {
  const store = new StoreClient('http://127.0.0.1:1').unprefixed();
  let capturedFilters: unknown;
  store.subscribe = async function* (filters) {
    capturedFilters = filters;
    yield {
      sequenceNumber: 12n,
      entries: [
        {
          key: notarizationByRoundKey(0, 7),
          value: new Uint8Array([0x70]),
        },
        {
          key: finalizationByRoundKey(0, 8),
          value: new Uint8Array([0x80]),
        },
        {
          key: finalizationByHeightKey(9),
          value: new Uint8Array([0x90]),
        },
      ],
    };
  };

  const verifier: SimplexCertificateVerifier<{ view: bigint }, { marker: number }> = {
    verifyNotarized: (bytes, context) =>
      bytes[0] === 0x70 && context.source === 'stream' ? { view: context.view } : null,
    verifyFinalized: (bytes, context) =>
      context.source === 'stream' ? { marker: bytes[0] } : null,
  };
  const simplex = new SimplexSubscriptions(store);

  const batches = [];
  for await (const batch of simplex.subscribeCertificates(verifier, {
    includeFinalizationByHeight: true,
    sinceSequenceNumber: 10n,
  })) {
    batches.push(batch);
  }

  assert.deepEqual(capturedFilters, {
    selectors: [
      { prefix: rangeForKind(SimplexRecordKind.NotarizationByRound).start, payloadRegex: '(?s-u).*' },
      { prefix: rangeForKind(SimplexRecordKind.FinalizationByRound).start, payloadRegex: '(?s-u).*' },
      { prefix: rangeForKind(SimplexRecordKind.FinalizationByHeight).start, payloadRegex: '(?s-u).*' },
    ],
    sinceSequenceNumber: 10n,
  });
  assert.equal(batches.length, 1);
  assert.deepEqual(
    batches[0].entries.map((entry) => entry.certificate),
    [{ view: 7n }, { marker: 0x80 }, { marker: 0x90 }],
  );
  assert.deepEqual(batches[0].entries[0], {
    kind: 'notarization',
    key: notarizationByRoundKey(0, 7),
    epoch: 0n,
    view: 7n,
    raw: new Uint8Array([0x70]),
    certificate: { view: 7n },
  });
});

test('round getters and streams distinguish epochs at the same view', async () => {
  const store = new StoreClient('http://127.0.0.1:1').unprefixed();
  const session = ReadSession.fixed(store);
  const entries = [2, 3].flatMap((epoch) => [
    { key: notarizationByRoundKey(epoch, 7), value: new Uint8Array([epoch]) },
    { key: finalizationByRoundKey(epoch, 7), value: new Uint8Array([epoch]) },
  ]);
  const rows = new Map(entries.map(({ key, value }) => [bytesToHex(key), value]));
  const requestedKeys: string[] = [];
  session.get = async (key) => {
    requestedKeys.push(bytesToHex(key));
    const value = rows.get(bytesToHex(key));
    return value ? { value } : null;
  };
  const certificate = (bytes: Uint8Array) => ({
    scheme: 'ed25519', epoch: BigInt(bytes[0]), view: 7n, parent: 6n,
    payload: [], certificate: [], header: [],
  });
  const verifier = createWasmSimplexCertificateVerifier({
    verify_notarized: (_payloadKind, _identity, _scheme, _namespace, _material, bytes) => certificate(bytes),
    verify_finalized: (_payloadKind, _identity, _scheme, _namespace, _material, bytes) => certificate(bytes),
  }, { scheme: 'ed25519', payloadKind: 'sha256', identity: 'ed25519', namespace: '', verificationMaterial: '', verifyHeader: () => true });
  const reader = SimplexReader.withSession(session);
  for (const epoch of [2, 3]) {
    assert.equal((await reader.getNotarizedByRound(verifier, epoch, 7))?.epoch, BigInt(epoch));
    assert.equal((await reader.getFinalizedByRound(verifier, epoch, 7))?.epoch, BigInt(epoch));
    assert.deepEqual(await reader.getNotarizedByRoundRaw(epoch, 7), new Uint8Array([epoch]));
    assert.deepEqual(await reader.getFinalizedByRoundRaw(epoch, 7), new Uint8Array([epoch]));
  }

  requestedKeys.length = 0;
  assert.equal(await reader.getNotarizedByRound(verifier, 4, 7), null);
  assert.equal(await reader.getFinalizedByRound(verifier, 4, 7), null);
  assert.deepEqual(requestedKeys, [
    bytesToHex(notarizationByRoundKey(4, 7)),
    bytesToHex(finalizationByRoundKey(4, 7)),
  ]);

  store.subscribe = async function* () {
    yield { sequenceNumber: 12n, entries };
  };
  const subscriptions = new SimplexSubscriptions(store);
  const rounds = [];
  for await (const batch of subscriptions.subscribeCertificates(verifier)) {
    for (const entry of batch.entries) {
      assert.ok('epoch' in entry);
      assert.equal(entry.certificate.epoch, entry.epoch);
      rounds.push([entry.kind, entry.certificate.epoch, entry.certificate.view]);
    }
  }
  assert.deepEqual(rounds, [
    ['notarization', 2n, 7n],
    ['finalization', 2n, 7n],
    ['notarization', 3n, 7n],
    ['finalization', 3n, 7n],
  ]);
});

test('built-in certificate verification binds epoch and view to the request', async () => {
  const certificate = { scheme: 'ed25519', epoch: 2n, view: 7n, parent: 6n, payload: [], certificate: [], header: [] };
  const verifier = createWasmSimplexCertificateVerifier({ verify_notarized: () => certificate, verify_finalized: () => certificate },
    { scheme: 'ed25519', payloadKind: 'sha256', identity: 'ed25519', namespace: '', verificationMaterial: '', verifyHeader: () => true });
  const context = { kind: 'notarization' as const, source: 'get' as const, key: notarizationByRoundKey(2, 7), raw: new Uint8Array(), epoch: 2n, view: 7n };
  assert.ok(await verifier.verifyNotarized(new Uint8Array(), context));
  assert.equal(await verifier.verifyNotarized(new Uint8Array(), { ...context, view: 8n }), null);
  assert.equal(await verifier.verifyNotarized(new Uint8Array(), { ...context, epoch: 3n }), null);
  assert.notDeepEqual(notarizationByRoundKey(2, 7), notarizationByRoundKey(3, 7));

  // The bundled WASM emits u64 fields as BigInt, so nothing else is accepted
  const numeric = createWasmSimplexCertificateVerifier({ verify_notarized: () => ({ ...certificate, epoch: 2 }), verify_finalized: () => certificate },
    { scheme: 'ed25519', payloadKind: 'sha256', identity: 'ed25519', namespace: '', verificationMaterial: '', verifyHeader: () => true });
  await assert.rejects(async () => numeric.verifyNotarized(new Uint8Array(), context), /invalid epoch/);
});

test('built-in certificate verification always checks the header for height and latest reads', async () => {
  const certificate = { scheme: 'ed25519', epoch: 2n, view: 7n, parent: 6n, payload: [], certificate: [], header: [0x05] };
  const heights: bigint[] = [];
  const verifier = createWasmSimplexCertificateVerifier({ verify_notarized: () => certificate, verify_finalized: () => certificate }, {
    scheme: 'ed25519', payloadKind: 'sha256', identity: 'ed25519', namespace: '', verificationMaterial: '',
    verifyHeader: ({ context, header }) => {
      if (context.kind !== 'finalization' || context.index === 'round') {
        return false;
      }
      heights.push(context.height);
      return BigInt(header[0]) === context.height;
    },
  });
  for (const index of ['height', 'latest'] as const) {
    const context = { kind: 'finalization' as const, index, source: 'get' as const, key: finalizationByHeightKey(5), raw: new Uint8Array(), height: 5n };
    assert.ok(await verifier.verifyFinalized(new Uint8Array(), context));
    assert.equal(await verifier.verifyFinalized(new Uint8Array(), { ...context, height: 6n }), null);
  }
  assert.deepEqual(heights, [5n, 6n, 5n, 6n]);
});

test('latest finalization passes the indexed height to the verifier and rejects a failed header check', async () => {
  const store = new StoreClient('http://127.0.0.1:1').unprefixed();
  const session = ReadSession.fixed(store);
  session.range = async () => ({
    results: [{ key: finalizationByHeightKey(11), value: new Uint8Array([0xb0]) }],
    sequenceNumber: 1n,
  });
  const verifier: SimplexCertificateVerifier<unknown, { height: bigint }> = {
    verifyNotarized: () => null,
    verifyFinalized: (bytes, context) => {
      assert.equal(bytes[0], 0xb0);
      assert.equal(context.kind, 'finalization');
      assert.equal(context.index, 'latest');
      return context.index === 'latest' ? { height: context.height } : null;
    },
  };
  const simplex = SimplexReader.withSession(session);
  assert.deepEqual(await simplex.latestFinalized(verifier), { height: 11n });
  assert.deepEqual(await simplex.latestFinalizedRaw(), new Uint8Array([0xb0]));

  const certificate = { scheme: 'ed25519', epoch: 0n, view: 11n, parent: 10n, payload: [], certificate: [], header: [] };
  const rejecting = createWasmSimplexCertificateVerifier({ verify_notarized: () => null, verify_finalized: () => certificate },
    { scheme: 'ed25519', payloadKind: 'sha256', identity: 'ed25519', namespace: '', verificationMaterial: '', verifyHeader: () => false });
  await assert.rejects(() => simplex.latestFinalized(rejecting), /simplex finalization verification failed/);
});

test('certificate streams reject round keys of the wrong width', async () => {
  const store = new StoreClient('http://127.0.0.1:1').unprefixed();
  store.subscribe = async function* () {
    yield {
      sequenceNumber: 1n,
      entries: [{ key: notarizationByRoundKey(0, 7).slice(0, 16), value: new Uint8Array([0x70]) }],
    };
  };
  const verifier: SimplexCertificateVerifier = {
    verifyNotarized: () => null,
    verifyFinalized: () => null,
  };
  const simplex = new SimplexSubscriptions(store);
  await assert.rejects(async () => {
    for await (const batch of simplex.subscribeCertificates(verifier)) {
      assert.fail(`decoded a malformed key: ${batch.entries.length}`);
    }
  }, /invalid simplex round key length/);
});
