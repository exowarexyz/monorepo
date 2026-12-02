import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import { create } from '@bufbuild/protobuf';

/**
 * These tests reach a local simulator that authenticates nothing, so the client is built without a
 * credential regardless of what the developer running them has exported. `credential.test.ts` is
 * where the environment lookup itself is covered.
 */
jest.mock('../src/credential', () => ({
    ...jest.requireActual('../src/credential'),
    environmentApiKey: () => undefined,
}));

import { StoreClient } from '../src/client';
import { StoreKeyPrefix, StoreWriteBatch, RangeMode } from '../src/store';
import {
    ReduceParamsSchema,
    RangeReducerSpecSchema,
    RangeReduceOp,
    KvExprSchema,
    KvFieldRefSchema,
    KvFieldRef_ValueFieldSchema,
    KvFieldKind,
    PolicySchema,
    KeysScopeSchema,
    SelectorSchema,
    PolicyGroupBySchema,
    PolicyOrderBySchema,
    PolicyRetainSchema,
    RetainKeepLatestSchema,
    PolicyOrderEncoding,
} from '../src/index';

const MAX_KEY_LEN = 254;

const tempDir = path.join(os.tmpdir(), 'exoware-ts-sdk-tests');
const configFile = path.join(tempDir, 'config.json');

function encodeStoredRowInt64(value: bigint): Uint8Array {
    const buf = new ArrayBuffer(11);
    const view = new DataView(buf);
    view.setUint8(0, 0x01);
    view.setUint8(1, 0x01);
    view.setUint8(2, 0x00);
    view.setBigInt64(3, value, false);
    return new Uint8Array(buf);
}

function makeStreamSelector(prefix: string) {
    return create(SelectorSchema, {
        prefix: new Uint8Array(),
        payloadRegex: `(?s-u)^${prefix}.*$`,
    });
}

async function nextWithTimeout<T>(
    iterator: AsyncIterator<T>,
    timeoutMs: number = 5_000,
): Promise<IteratorResult<T>> {
    let timeout: NodeJS.Timeout | undefined;
    try {
        return await Promise.race([
            iterator.next(),
            new Promise<IteratorResult<T>>((_, reject) => {
                timeout = setTimeout(() => reject(new Error('timed out waiting for stream')), timeoutMs);
            }),
        ]);
    } finally {
        if (timeout) {
            clearTimeout(timeout);
        }
    }
}

describe('Exoware TS SDK', () => {
    let client: StoreClient;

    beforeAll(() => {
        const config = JSON.parse(fs.readFileSync(configFile, 'utf-8'));
        const baseUrl = `http://127.0.0.1:${config.port}`;
        client = new StoreClient(baseUrl);
    });

    describe('PrefixedStoreClient', () => {
        it('should put and get a value', async () => {
            const store = client.unprefixed();
            const key = new TextEncoder().encode('test-key');
            const value = Buffer.from('test-value');

            await store.put(key, value);
            const result = await store.get(key);

            expect(result).not.toBeNull();
            expect(Buffer.from(result!.value)).toEqual(value);
        });

        it('should return null for a non-existent key', async () => {
            const store = client.unprefixed();
            const result = await store.get(new TextEncoder().encode('non-existent-key'));
            expect(result).toBeNull();
        });

        it('should range over key-value pairs', async () => {
            const store = client.unprefixed();
            const encoder = new TextEncoder();
            const prefix = 'query-test-';
            const pairs = [
                { key: encoder.encode(`${prefix}a`), value: Buffer.from('a') },
                { key: encoder.encode(`${prefix}b`), value: Buffer.from('b') },
                { key: encoder.encode(`${prefix}c`), value: Buffer.from('c') },
            ];

            let sequenceNumber = 0n;
            for (const pair of pairs) {
                sequenceNumber = await store.put(pair.key, pair.value);
            }

            const result = await store.range(encoder.encode(`${prefix}a`), encoder.encode(`${prefix}z`));
            expect(result.sequenceNumber).toBeGreaterThan(0n);
            expect(result.results.length).toBe(3);
            expect(result.results.map(r => Buffer.from(r.value))).toEqual(pairs.map(p => p.value));
            expect(result.results.map(r => r.key).sort()).toEqual(pairs.map(p => p.key).sort());

            const emptyResult = await store.range(
                encoder.encode(`${prefix}missing`),
                encoder.encode(`${prefix}missing`),
                undefined,
                4096,
                RangeMode.FORWARD,
                sequenceNumber,
            );
            expect(emptyResult.results).toHaveLength(0);
            expect(emptyResult.sequenceNumber).toBeGreaterThanOrEqual(sequenceNumber);
        });

        it('should putMany with multiple KVs', async () => {
            const store = client.unprefixed();
            const encoder = new TextEncoder();
            const prefix = 'setmany-test-';
            const kvs = [
                { key: encoder.encode(`${prefix}x`), value: Buffer.from('val-x') },
                { key: encoder.encode(`${prefix}y`), value: Buffer.from('val-y') },
                { key: encoder.encode(`${prefix}z`), value: Buffer.from('val-z') },
            ];

            const sn = await store.putMany(kvs);
            expect(sn).toBeGreaterThan(0n);

            for (const kv of kvs) {
                const result = await store.get(kv.key);
                expect(result).not.toBeNull();
                expect(Buffer.from(result!.value)).toEqual(kv.value);
            }
        });

        it('should get a batch by sequence number', async () => {
            const store = client.unprefixed();
            const encoder = new TextEncoder();
            const prefix = 'stream-getbatch-';
            const kvs = [
                { key: encoder.encode(`${prefix}a`), value: Buffer.from('ba') },
                { key: encoder.encode(`${prefix}b`), value: Buffer.from('bb') },
            ];

            const sequenceNumber = await store.putMany(kvs);
            const batch = await store.getBatch(sequenceNumber);

            expect(batch).not.toBeNull();
            expect(batch!.sequenceNumber).toBe(sequenceNumber);
            expect(batch!.entries.map((entry) => Buffer.from(entry.key))).toEqual(
                kvs.map((kv) => Buffer.from(kv.key)),
            );
            expect(batch!.entries.map((entry) => Buffer.from(entry.value))).toEqual(
                kvs.map((kv) => Buffer.from(kv.value)),
            );
        });

        it('should return null for a missing batch sequence number', async () => {
            const store = client.unprefixed();
            await store.put(new TextEncoder().encode('stream-missing-sentinel'), Buffer.from('x'));

            const batch = await store.getBatch(10_000_000n);

            expect(batch).toBeNull();
        });

        it('should subscribe to replayed matching batches', async () => {
            const store = client.unprefixed();
            const encoder = new TextEncoder();
            const prefix = 'stream-subscribe-replay-';
            const kvs = [
                { key: encoder.encode(`${prefix}1`), value: Buffer.from('sa') },
                { key: encoder.encode(`${prefix}2`), value: Buffer.from('sb') },
            ];

            const sequenceNumber = await store.putMany(kvs);
            const batches = [];

            for await (const batch of store.subscribe({
                selectors: [makeStreamSelector(prefix)],
                sinceSequenceNumber: sequenceNumber,
            })) {
                batches.push(batch);
                break;
            }

            expect(batches).toHaveLength(1);
            expect(batches[0].sequenceNumber).toBe(sequenceNumber);
            expect(batches[0].entries.map((entry) => Buffer.from(entry.key))).toEqual(
                kvs.map((kv) => Buffer.from(kv.key)),
            );
            expect(batches[0].entries.map((entry) => Buffer.from(entry.value))).toEqual(
                kvs.map((kv) => Buffer.from(kv.value)),
            );
        });

        it('should isolate prefixed stores and commit a cross-prefix batch', async () => {
            const base = client.unprefixed();
            const a = client.prefixed(new StoreKeyPrefix(new Uint8Array([1])));
            const b = client.prefixed(new StoreKeyPrefix(new Uint8Array([2])));
            const encoder = new TextEncoder();
            const key = encoder.encode('prefixed-store-shared-key');

            const batch = new StoreWriteBatch();
            batch.push(a, key, Buffer.from('value-a'));
            batch.push(b, key, Buffer.from('value-b'));
            const sequenceNumber = await batch.commit(client);

            const resultA = await a.get(key);
            const resultB = await b.get(key);
            const resultBase = await base.get(key);

            expect(Buffer.from(resultA!.value)).toEqual(Buffer.from('value-a'));
            expect(Buffer.from(resultB!.value)).toEqual(Buffer.from('value-b'));
            expect(resultBase).toBeNull();

            const rangeA = await a.range(key, key);
            expect(rangeA.results).toHaveLength(1);
            expect(Buffer.from(rangeA.results[0].key)).toEqual(Buffer.from(key));
            expect(Buffer.from(rangeA.results[0].value)).toEqual(Buffer.from('value-a'));

            const batchA = await a.getBatch(sequenceNumber);
            expect(batchA).not.toBeNull();
            expect(batchA!.entries).toHaveLength(1);
            expect(Buffer.from(batchA!.entries[0].key)).toEqual(Buffer.from(key));
            expect(Buffer.from(batchA!.entries[0].value)).toEqual(Buffer.from('value-a'));
        });

        it('should subscribe to logical regex matches under a byte store prefix', async () => {
            const store = client.prefixed(new StoreKeyPrefix(new Uint8Array([3])));
            const encoder = new TextEncoder();
            const missKey = encoder.encode('prefixed-stream-miss');
            const hitKey = encoder.encode('prefixed-stream-hit');
            const missSequence = await store.put(missKey, Buffer.from('miss'));
            const hitSequence = await store.put(hitKey, Buffer.from('hit'));

            const iterator = store
                .subscribe({
                    selectors: [
                        create(SelectorSchema, {
                            prefix: new Uint8Array(),
                            payloadRegex: '(?s-u)^prefixed-stream-hit$',
                        }),
                    ],
                    sinceSequenceNumber: missSequence,
                })
                [Symbol.asyncIterator]();

            try {
                const next = await nextWithTimeout(iterator);
                expect(next.done).toBe(false);
                expect(next.value.sequenceNumber).toBe(hitSequence);
                expect(
                    next.value.entries.map((entry: { key: Uint8Array }) => Buffer.from(entry.key)),
                ).toEqual([Buffer.from(hitKey)]);
                expect(
                    next.value.entries.map((entry: { value: Uint8Array }) =>
                        Buffer.from(entry.value),
                    ),
                ).toEqual([Buffer.from('hit')]);
            } finally {
                await iterator.return?.();
            }
        });

        it('should getMany', async () => {
            const store = client.unprefixed();
            const encoder = new TextEncoder();
            const prefix = 'getmany-test-';
            const kvs = [
                { key: encoder.encode(`${prefix}a`), value: Buffer.from('ga') },
                { key: encoder.encode(`${prefix}b`), value: Buffer.from('gb') },
            ];

            await store.putMany(kvs);

            const missingKey = encoder.encode(`${prefix}missing`);
            const results = await store.getMany(
                [kvs[0].key, kvs[1].key, missingKey],
            );

            expect(results.length).toBe(3);
            const byKey = new Map(results.map(r => [
                new TextDecoder().decode(r.key),
                r.value ? Buffer.from(r.value) : undefined,
            ]));
            expect(byKey.get(`${prefix}a`)).toEqual(Buffer.from('ga'));
            expect(byKey.get(`${prefix}b`)).toEqual(Buffer.from('gb'));
            expect(byKey.get(`${prefix}missing`)).toBeUndefined();
        });

        it('should range in reverse mode', async () => {
            const store = client.unprefixed();
            const encoder = new TextEncoder();
            const prefix = 'reverse-test-';
            const pairs = [
                { key: encoder.encode(`${prefix}a`), value: Buffer.from('ra') },
                { key: encoder.encode(`${prefix}b`), value: Buffer.from('rb') },
                { key: encoder.encode(`${prefix}c`), value: Buffer.from('rc') },
            ];

            for (const pair of pairs) {
                await store.put(pair.key, pair.value);
            }

            const forward = await store.range(
                encoder.encode(`${prefix}a`),
                encoder.encode(`${prefix}z`),
                undefined,
                4096,
                RangeMode.FORWARD,
            );
            const reverse = await store.range(
                encoder.encode(`${prefix}a`),
                encoder.encode(`${prefix}z`),
                undefined,
                4096,
                RangeMode.REVERSE,
            );

            expect(forward.results.length).toBe(3);
            expect(reverse.results.length).toBe(3);
            expect(reverse.results.map(r => Buffer.from(r.value))).toEqual(
                [...forward.results].reverse().map(r => Buffer.from(r.value)),
            );
        });

        it('should rangeMany over several ranges at one sequence number', async () => {
            const store = client.prefixed(new StoreKeyPrefix(new TextEncoder().encode('range-many/')));
            const encoder = new TextEncoder();
            const sequenceNumber = await store.putMany(
                ['a', 'b', 'c', 'd'].map((k) => ({ key: encoder.encode(k), value: Buffer.from(`v${k}`) })),
            );

            const result = await store.rangeMany(
                [
                    { start: encoder.encode('a'), end: encoder.encode('c') },
                    { start: encoder.encode('a'), end: encoder.encode('d'), limit: 1, mode: RangeMode.REVERSE },
                    { start: encoder.encode('x'), end: encoder.encode('y') },
                    { start: encoder.encode('c') },
                ],
                2,
                sequenceNumber,
            );

            const keys = (index: number) =>
                result.results[index].map((row) => new TextDecoder().decode(row.key));
            expect(result.sequenceNumber).toBeGreaterThanOrEqual(sequenceNumber);
            expect(keys(0)).toEqual(['a', 'b', 'c']);
            expect(keys(1)).toEqual(['d']);
            expect(Buffer.from(result.results[1][0].value)).toEqual(Buffer.from('vd'));
            expect(keys(2)).toEqual([]);
            expect(keys(3)).toEqual(['c', 'd']);
        });

        it('should rangeReduceMany over several ranges at one sequence number', async () => {
            const store = client.prefixed(new StoreKeyPrefix(new TextEncoder().encode('reduce-many/')));
            const encoder = new TextEncoder();
            const sequenceNumber = await store.putMany(
                ['a', 'b', 'c', 'd'].map((k) => ({ key: encoder.encode(k), value: Buffer.from(`v${k}`) })),
            );
            const count = create(ReduceParamsSchema, {
                reducers: [create(RangeReducerSpecSchema, { op: RangeReduceOp.COUNT_ALL })],
            });
            // One group per non-empty range.
            const countByKey = create(ReduceParamsSchema, {
                reducers: [create(RangeReducerSpecSchema, { op: RangeReduceOp.COUNT_ALL })],
                groupBy: [{ expr: { case: 'literal', value: { value: { case: 'uint64Value', value: 1n } } } }],
            });

            const counts: Array<[number, unknown]> = [];
            const groups: Array<[number, unknown]> = [];
            const reported: number[] = [];
            let observed = 0n;
            for await (const frame of store.rangeReduceMany(
                [count, countByKey],
                [
                    { start: encoder.encode('a'), end: encoder.encode('c'), params: 0 },
                    { start: encoder.encode('b'), end: encoder.encode('d'), params: 1 },
                    { start: encoder.encode('x'), end: encoder.encode('y'), params: 1 },
                    { start: encoder.encode('c'), params: 0 },
                ],
                sequenceNumber,
            )) {
                observed = frame.detail!.sequenceNumber;
                for (const result of frame.results) {
                    // A grouped range may continue into a later result.
                    if (reported[reported.length - 1] !== result.range) reported.push(result.range);
                    for (const value of result.results) counts.push([result.range, value.value?.value.value]);
                    for (const group of result.groups) groups.push([result.range, group.results[0].value?.value.value]);
                }
            }
            expect(observed).toBeGreaterThanOrEqual(sequenceNumber);
            expect(reported).toEqual([0, 1, 2, 3]);
            expect(counts).toEqual([[0, 3n], [3, 2n]]);
            expect(groups).toEqual([[1, 3n]]);

            const scalars = await store.rangeReduceManyResults(
                [count],
                [
                    { start: encoder.encode('a'), end: encoder.encode('c'), params: 0 },
                    { start: encoder.encode('c'), params: 0 },
                ],
                sequenceNumber,
            );
            expect(scalars.map((results) => results.map((result) => result.value?.value.value))).toEqual([[3n], [2n]]);
        });

        it('should reduce with COUNT_ALL', async () => {
            const store = client.unprefixed();
            const encoder = new TextEncoder();
            const prefix = 'reduce-count-';
            const kvs = [
                { key: encoder.encode(`${prefix}1`), value: Buffer.from('v1') },
                { key: encoder.encode(`${prefix}2`), value: Buffer.from('v2') },
                { key: encoder.encode(`${prefix}3`), value: Buffer.from('v3') },
            ];

            await store.putMany(kvs);

            const params = create(ReduceParamsSchema, {
                reducers: [
                    create(RangeReducerSpecSchema, {
                        op: RangeReduceOp.COUNT_ALL,
                    }),
                ],
            });

            const frames = [];
            for await (const frame of store.rangeReduce(
                encoder.encode(`${prefix}1`),
                encoder.encode(`${prefix}z`),
                params,
            )) {
                frames.push(frame);
            }
            expect(frames).toHaveLength(1);
            const response = frames[0];
            expect(response.detail).toBeDefined();
            expect(response.results.length).toBe(1);
            const countValue = response.results[0].value;
            expect(countValue).toBeDefined();
            expect(countValue!.value.case).toBe('uint64Value');
            expect(countValue!.value.value).toBe(3n);
        });

        it('should reduce with SUM on a value field', async () => {
            const store = client.unprefixed();
            const encoder = new TextEncoder();
            const prefix = 'reduce-sum-';

            const kvs = [1, 2, 3].map((n) => ({
                key: encoder.encode(`${prefix}${n}`),
                value: encodeStoredRowInt64(BigInt(n * 10)),
            }));

            await store.putMany(kvs);

            const params = create(ReduceParamsSchema, {
                reducers: [
                    create(RangeReducerSpecSchema, {
                        op: RangeReduceOp.SUM_FIELD,
                        expr: create(KvExprSchema, {
                            expr: {
                                case: 'field',
                                value: create(KvFieldRefSchema, {
                                    field: {
                                        case: 'value',
                                        value: create(KvFieldRef_ValueFieldSchema, {
                                            index: 0,
                                            kind: KvFieldKind.INT64,
                                        }),
                                    },
                                }),
                            },
                        }),
                    }),
                ],
            });

            const frames = [];
            for await (const frame of store.rangeReduce(
                encoder.encode(`${prefix}1`),
                encoder.encode(`${prefix}z`),
                params,
            )) {
                frames.push(frame);
            }
            expect(frames).toHaveLength(1);
            const response = frames[0];
            expect(response.detail).toBeDefined();
            expect(response.results.length).toBe(1);
            const sumValue = response.results[0].value;
            expect(sumValue).toBeDefined();
            expect(sumValue!.value.case).toBe('int64Value');
            expect(sumValue!.value.value).toBe(60n);
        });

        it('should advance a monotonic session after each successful read', async () => {
            const store = client.unprefixed();
            const encoder = new TextEncoder();
            const firstKey = encoder.encode('serializable-session-1');
            const secondKey = encoder.encode('serializable-session-2');

            const sn1 = await store.put(firstKey, Buffer.from('v1'));
            const session = store.createSession();
            expect(session.minSequenceNumber()).toBeUndefined();

            const first = await session.get(firstKey);
            expect(first).not.toBeNull();
            expect(Buffer.from(first!.value)).toEqual(Buffer.from('v1'));
            expect(session.minSequenceNumber()).toBe(sn1);

            const sn2 = await store.put(secondKey, Buffer.from('v2'));
            expect(sn2).toBeGreaterThan(sn1);

            const second = await session.get(secondKey);
            expect(second).not.toBeNull();
            expect(Buffer.from(second!.value)).toEqual(Buffer.from('v2'));
            expect(session.minSequenceNumber()).toBe(sn2);
        });

        it('should honor an explicit monotonic session floor', async () => {
            const store = client.unprefixed();
            const session = store.createSessionWithMinSequenceNumber(10_000_000n);

            expect(session.minSequenceNumber()).toBe(10_000_000n);
            await expect(
                session.get(new TextEncoder().encode('serializable-floor-test')),
            ).rejects.toMatchObject({
                name: 'HttpError',
                status: 409,
            });
            expect(session.minSequenceNumber()).toBe(10_000_000n);
        });

        describe('retry config', () => {
            it('should accept retry config in client constructor', () => {
                const c = new StoreClient('http://localhost:1234', {
                    retry: { maxAttempts: 5, initialBackoffMs: 200, maxBackoffMs: 5000 },
                });
                expect(c.retryConfig.maxAttempts).toBe(5);
                expect(c.retryConfig.initialBackoffMs).toBe(200);
                expect(c.retryConfig.maxBackoffMs).toBe(5000);
            });

            it('should use default retry config when not specified', () => {
                const c = new StoreClient('http://localhost:1234');
                expect(c.retryConfig.maxAttempts).toBe(3);
                expect(c.retryConfig.initialBackoffMs).toBe(100);
                expect(c.retryConfig.maxBackoffMs).toBe(2000);
            });
        });

        it('should accept a KeepLatest prune policy and keep the newest versions', async () => {
            const store = client.unprefixed();
            const encoder = new TextEncoder();

            function makePruneKey(group: string, version: bigint): Uint8Array {
                const groupBytes = encoder.encode(group);
                const prefix = encoder.encode('prune-test-');
                const separator = new Uint8Array([0x00, 0x00]);
                const versionBytes = new Uint8Array(8);
                new DataView(versionBytes.buffer).setBigUint64(0, version, false);
                const key = new Uint8Array(prefix.length + groupBytes.length + separator.length + versionBytes.length);
                key.set(prefix, 0);
                key.set(groupBytes, prefix.length);
                key.set(separator, prefix.length + groupBytes.length);
                key.set(versionBytes, prefix.length + groupBytes.length + separator.length);
                return key;
            }

            const alphaV1 = makePruneKey('alpha', 1n);
            const alphaV2 = makePruneKey('alpha', 2n);
            const alphaV3 = makePruneKey('alpha', 3n);
            const betaV1 = makePruneKey('beta', 1n);
            const betaV2 = makePruneKey('beta', 2n);

            await store.putMany([
                { key: alphaV1, value: Buffer.from('a1') },
                { key: alphaV2, value: Buffer.from('a2') },
                { key: alphaV3, value: Buffer.from('a3') },
                { key: betaV1, value: Buffer.from('b1') },
                { key: betaV2, value: Buffer.from('b2') },
            ]);

            for (const k of [alphaV1, alphaV2, alphaV3, betaV1, betaV2]) {
                expect(await store.get(k)).not.toBeNull();
            }

            const policy = create(PolicySchema, {
                keys: create(KeysScopeSchema, {
                    selector: create(SelectorSchema, {
                        prefix: new Uint8Array(),
                        payloadRegex:
                            '(?s-u)^prune-test-(?P<group>[a-z]+)\\x00\\x00(?P<version>.{8})$',
                    }),
                    groupBy: create(PolicyGroupBySchema, {
                        captureGroups: ['group'],
                    }),
                    orderBy: create(PolicyOrderBySchema, {
                        captureGroup: 'version',
                        encoding: PolicyOrderEncoding.U64_BE,
                    }),
                }),
                retain: create(PolicyRetainSchema, {
                    kind: {
                        case: 'keepLatest',
                        value: create(RetainKeepLatestSchema, { count: 1n }),
                    },
                }),
            });

            await store.prune([policy]);

            // The Store refuses a request without policies. A client that sent nothing would
            // resolve here too, so the refusal shows that a prune call reaches the Store.
            await expect(store.prune([])).rejects.toMatchObject({
                name: 'HttpError',
                status: 400,
            });

            // A reply means the Store has stored the policy. It does not mean the older
            // versions are gone, so the test checks only the newest version of each group.
            const a3 = await store.get(alphaV3);
            expect(a3).not.toBeNull();
            expect(Buffer.from(a3!.value)).toEqual(Buffer.from('a3'));

            const b2 = await store.get(betaV2);
            expect(b2).not.toBeNull();
            expect(Buffer.from(b2!.value)).toEqual(Buffer.from('b2'));
        });

        describe('limits', () => {
            it('should handle key at size limit', async () => {
                const store = client.unprefixed();
                const key = new TextEncoder().encode('a'.repeat(MAX_KEY_LEN));
                const value = Buffer.from('test-value');

                await store.put(key, value);
                const result = await store.get(key);

                expect(result).not.toBeNull();
                expect(Buffer.from(result!.value)).toEqual(value);
            });

            it('should reject key over size limit', async () => {
                const store = client.unprefixed();
                const key = new TextEncoder().encode('a'.repeat(MAX_KEY_LEN + 1));
                const value = Buffer.from('test-value');

                await expect(store.put(key, value)).rejects.toThrow(RangeError);
            });

            it('should handle large values', async () => {
                const store = client.unprefixed();
                const key = new TextEncoder().encode('large_value');
                const value = Buffer.alloc(128 * 1024);

                await store.put(key, value);
                const result = await store.get(key);

                expect(result).not.toBeNull();
                expect(new Uint8Array(result!.value)).toEqual(new Uint8Array(value));
            });
        });
    });
});
