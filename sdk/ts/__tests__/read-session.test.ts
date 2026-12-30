import { create, type MessageInitShape } from '@bufbuild/protobuf';
import { Code, ConnectError, type CallOptions } from '@connectrpc/connect';
import { StoreClient } from '../src/client';
import { MAX_GET_MANY_KEYS } from '../src/limits';
import { SelectorSchema } from '../src/gen/ts/common/v1/kv_pb';
import {
    GetResponseSchema as StreamGetResponseSchema,
    SubscribeResponseSchema,
    type GetRequest as StreamGetRequest,
    type SubscribeRequest,
} from '../src/gen/ts/log/v1/stream_pb';
import {
    GetManyFrameSchema,
    GetResponseSchema,
    RangeFrameSchema,
    RangeManyFrameSchema,
    ReduceParamsSchema,
    ReduceResponseSchema,
    type GetRequest,
    type GetManyRequest,
    type RangeManyFrame,
    type RangeManyRequest,
    type RangeRequest,
    type ReduceRequest,
} from '../src/gen/ts/store/v1/query_pb';
import { ReadSession, PrefixedStoreClient, StoreKeyPrefix } from '../src/store';
import { normalizeSubscriptionRetry, type SubscriptionRetryConfig } from '../src/subscription';

function mockClient(
    query: Partial<StoreClient['query']>,
    stream: Partial<StoreClient['stream']> = {},
    subscriptionRetry: Partial<SubscriptionRetryConfig> = {},
): StoreClient {
    return {
        query,
        stream,
        credential: 'absent',
        subscriptionRetry: normalizeSubscriptionRetry(subscriptionRetry),
    } as unknown as StoreClient;
}

const key = new Uint8Array([3]);

/** A RangeMany frame holding `results`. */
function rangeManyFrame(
    results: MessageInitShape<typeof RangeManyFrameSchema>['results'],
    sequenceNumber: bigint = 11n,
): RangeManyFrame {
    return create(RangeManyFrameSchema, { results, detail: { sequenceNumber } });
}

test('monotonic sessions advance across point and range reads without treating the seed as observed', async () => {
    const getFloors: Array<bigint | undefined> = [];
    const rangeFloors: Array<bigint | undefined> = [];
    const client = mockClient({
        get: async (request) => {
            getFloors.push((request as GetRequest).minSequenceNumber);
            return create(GetResponseSchema, { detail: { sequenceNumber: 7n } });
        },
        range: async function* (request) {
            rangeFloors.push((request as RangeRequest).minSequenceNumber);
            yield create(RangeFrameSchema, { detail: { sequenceNumber: 9n } });
            yield create(RangeFrameSchema, { detail: { sequenceNumber: 8n } });
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client), 5n);

    expect(session.minSequenceNumber()).toBe(5n);
    expect(session.evaluatedSequence()).toBeUndefined();
    await expect(session.get(key)).resolves.toBeNull();
    expect(session.evaluatedSequence()).toBe(7n);
    expect(session.minSequenceNumber()).toBe(7n);

    await session.range();
    expect(session.evaluatedSequence()).toBe(9n);
    expect(session.minSequenceNumber()).toBe(9n);
    expect(getFloors).toEqual([5n]);
    expect(rangeFloors).toEqual([7n]);
});

test('rangeMany sends the session floor, records the sequence number and removes the key prefix', async () => {
    const floors: Array<bigint | undefined> = [];
    const results = [{ rangeIndex: 1, entries: [{ key: new Uint8Array([1, 9]), value: key }] }, { rangeIndex: 0, entries: [] }];
    const client = mockClient({
        rangeMany: async function* (request) {
            floors.push((request as RangeManyRequest).minSequenceNumber);
            yield rangeManyFrame(results);
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client, new StoreKeyPrefix(new Uint8Array([1]))), 5n);

    const ranges = [{ start: key }, { start: key, limit: 1 }];
    const result = await session.rangeMany(ranges);
    expect(floors).toEqual([5n]);
    expect(session.evaluatedSequence()).toBe(11n);
    expect(result.results).toEqual([[], [{ key: new Uint8Array([9]), value: key }]]);

    // The next request carries the sequence the session saw.
    await session.rangeMany(ranges);
    expect(floors).toEqual([5n, 11n]);
});

test('rangeMany rejects a range index outside the request and a range that never reports', async () => {
    let results = [{ rangeIndex: 2, entries: [] }];
    const client = mockClient({
        rangeMany: async function* () {
            yield rangeManyFrame(results);
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    const ranges = [{ start: key }, { start: key }];
    await expect(session.rangeMany(ranges)).rejects.toThrow('names range 2');
    results = [{ rangeIndex: 0, entries: [] }];
    await expect(session.rangeMany(ranges)).rejects.toThrow('without reporting range 1');
});

test('rangeMany rejects frames at different sequence numbers', async () => {
    const client = mockClient({
        rangeMany: async function* () {
            yield rangeManyFrame([{ rangeIndex: 0, entries: [] }]);
            yield rangeManyFrame([], 12n);
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    await expect(session.rangeMany([{ start: key }])).rejects.toThrow('sequence number 12, but an earlier frame was at 11');
});

test('rangeMany rejects a frame without the sequence number it needs', async () => {
    let detail: { sequenceNumber: bigint } | undefined;
    const client = mockClient({
        rangeMany: async function* () {
            yield create(RangeManyFrameSchema, { results: [{ rangeIndex: 0, entries: [] }], detail });
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client), 10n);
    await expect(session.rangeMany([{ start: key }])).rejects.toThrow('no sequence number');
    detail = { sequenceNumber: 4n };
    await expect(session.rangeMany([{ start: key }])).rejects.toThrow('below the requested minimum 10');
    expect(session.evaluatedSequence()).toBeUndefined();
});

test('rangeMany leaves the session untouched when a later frame is rejected', async () => {
    const client = mockClient({
        rangeMany: async function* () {
            yield rangeManyFrame([{ rangeIndex: 0, entries: [] }]);
            yield rangeManyFrame([{ rangeIndex: 5, entries: [] }]);
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    await expect(session.rangeMany([{ start: key }])).rejects.toThrow('names range 5');
    expect(session.evaluatedSequence()).toBeUndefined();
});

test('rangeMany joins the rows one range sends in several frames', async () => {
    const row = (byte: number) => ({ key: new Uint8Array([byte]), value: key });
    const client = mockClient({
        rangeMany: async function* () {
            yield rangeManyFrame([{ rangeIndex: 0, entries: [row(1), row(2)] }]);
            yield rangeManyFrame([{ rangeIndex: 0, entries: [row(3)] }]);
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    const result = await session.rangeMany([{ start: row(1).key }]);
    expect(result.results).toEqual([[row(1), row(2), row(3)]]);
});

test('rangeMany rejects a response with no frames', async () => {
    const client = mockClient({ rangeMany: async function* () {} });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    await expect(session.rangeMany([{ start: key }])).rejects.toThrow('without reporting range 0');
});

test('rangeMany fails when the stream fails after a frame', async () => {
    const client = mockClient({
        rangeMany: async function* () {
            yield rangeManyFrame([{ rangeIndex: 0, entries: [] }]);
            throw new ConnectError('cursor failed', Code.Internal);
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    await expect(session.rangeMany([{ start: key }])).rejects.toThrow('cursor failed');
});

test('rangeMany is unaffected when the caller changes the array after the call', async () => {
    const client = mockClient({
        rangeMany: async function* () {
            yield rangeManyFrame([{ rangeIndex: 0, entries: [] }]);
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    const ranges = [{ start: key }];
    const pending = session.rangeMany(ranges);
    ranges.length = 0;
    await expect(pending).resolves.toMatchObject({ results: [[]] });
});

test('rangeMany rejects no ranges and more than 4,096', async () => {
    const session = ReadSession.monotonic(new PrefixedStoreClient(mockClient({})));
    await expect(session.rangeMany([])).rejects.toThrow('got 0');
    await expect(session.rangeMany(new Array(4097))).rejects.toThrow('got 4097');
});

test('rangeMany rejects a list with an unset slot before sending anything', async () => {
    const rangeMany = jest.fn();
    const session = ReadSession.monotonic(new PrefixedStoreClient(mockClient({ rangeMany })));
    const ranges = new Array<{ start: Uint8Array }>(2);
    ranges[0] = { start: key };
    await expect(session.rangeMany(ranges)).rejects.toThrow('ranges[1] is missing');
    expect(rangeMany).not.toHaveBeenCalled();
});

test('rangeMany accepts 4,096 ranges and the smallest and largest limits', async () => {
    let request: RangeManyRequest | undefined;
    const client = mockClient({
        rangeMany: async function* (sent) {
            request = sent as RangeManyRequest;
            const results = request.ranges.map((_, range) => ({ rangeIndex: range, entries: [] }));
            yield rangeManyFrame(results);
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    const ranges = [{ limit: 0 }, { limit: 2 ** 32 - 1 }, ...new Array(4094).fill({})];
    const result = await session.rangeMany(ranges);
    expect(result.results).toHaveLength(4096);
    // A range with no limit sends none, which the server reads as no limit.
    expect(request?.ranges.slice(0, 3).map((range) => range.limit)).toEqual([0, 2 ** 32 - 1, undefined]);
});

test('rangeMany rejects a limit or batch size that is not a whole number in range', async () => {
    const session = ReadSession.monotonic(new PrefixedStoreClient(mockClient({})));
    for (const limit of [Infinity, -1, 1.5, NaN, 2 ** 32]) {
        await expect(session.rangeMany([{ start: key, limit }])).rejects.toThrow('ranges[0].limit');
    }
    for (const batchSize of [0, 2.5, 2 ** 32]) {
        await expect(session.rangeMany([{ start: key }], batchSize)).rejects.toThrow('batchSize');
    }
});

test('fixed floors are handle-local while observations are shared across clones and clients', async () => {
    const requests: GetRequest[] = [];
    let sequence = 8n;
    const client = mockClient({
        get: async (request) => {
            requests.push(request as GetRequest);
            return create(GetResponseSchema, { detail: { sequenceNumber: sequence } });
        },
    });
    const firstStore = new PrefixedStoreClient(client, new StoreKeyPrefix(new Uint8Array([1])));
    const secondStore = new PrefixedStoreClient(client, new StoreKeyPrefix(new Uint8Array([2])));
    const fixed = ReadSession.fixed(firstStore, 4n);
    const clone = fixed.clone();

    await fixed.get(key);
    expect(fixed.minSequenceNumber()).toBe(4n);
    expect(clone.evaluatedSequence()).toBe(8n);

    const derived = clone.withMinSequenceNumber(10n);
    expect(derived.minSequenceNumber()).toBe(10n);
    expect(fixed.minSequenceNumber()).toBe(4n);

    sequence = 12n;
    const rebound = derived.withStore(secondStore);
    await rebound.get(key);
    expect(requests[1].minSequenceNumber).toBe(10n);
    expect(requests[1].key).toEqual(new Uint8Array([2, 3]));
    expect(fixed.evaluatedSequence()).toBe(12n);
    expect(rebound.minSequenceNumber()).toBe(10n);
});

test('monotonic derivation strengthens only the derived handle and createSession sessions are monotonic', async () => {
    const floors: Array<bigint | undefined> = [];
    let sequence = 6n;
    const client = mockClient({
        get: async (request) => {
            floors.push((request as GetRequest).minSequenceNumber);
            return create(GetResponseSchema, { detail: { sequenceNumber: sequence }, value: key });
        },
    });
    const store = new PrefixedStoreClient(client);
    const session = store.createSessionWithMinSequenceNumber(2n);

    expect(session.evaluatedSequence()).toBeUndefined();
    await session.get(key);
    expect(session.withMinSequenceNumber(5n).minSequenceNumber()).toBe(6n);
    const derived = session.withMinSequenceNumber(10n);
    expect(session.minSequenceNumber()).toBe(6n);
    expect(derived.minSequenceNumber()).toBe(10n);
    expect(derived.evaluatedSequence()).toBe(6n);

    sequence = 11n;
    await derived.get(key);
    expect(session.minSequenceNumber()).toBe(11n);
    expect(derived.minSequenceNumber()).toBe(11n);
    expect(floors).toEqual([2n, 10n]);
});

test('constructors distinguish an absent floor from an explicit zero floor and reject an unbound store', () => {
    const client = mockClient({});
    const store = new PrefixedStoreClient(client);
    const unbound = Object.create(PrefixedStoreClient.prototype) as PrefixedStoreClient;

    expect(ReadSession.monotonic(new PrefixedStoreClient(client)).minSequenceNumber()).toBeUndefined();
    expect(ReadSession.monotonic(store).minSequenceNumber()).toBeUndefined();
    expect(ReadSession.monotonic(store, 0n).minSequenceNumber()).toBe(0n);
    expect(ReadSession.fixed(store).minSequenceNumber()).toBeUndefined();
    expect(ReadSession.fixed(store, 0n).clone().minSequenceNumber()).toBe(0n);
    expect(store.createSession().minSequenceNumber()).toBeUndefined();
    expect(store.createSessionWithMinSequenceNumber(0n).minSequenceNumber()).toBe(0n);
    for (const build of [
        () => ReadSession.monotonic(unbound),
        () => ReadSession.fixed(unbound),
        () => ReadSession.monotonic(store).withStore(unbound),
    ]) {
        expect(build).toThrow(TypeError);
        expect(build).toThrow('invalid PrefixedStoreClient');
    }
});

test.each([
    { value: -1n, error: RangeError },
    { value: 1n << 64n, error: RangeError },
    { value: 1 as unknown as bigint, error: TypeError },
])('invalid minimum $value is rejected before a request is sent', async ({ value, error }) => {
    const get = jest.fn(async () => create(GetResponseSchema));
    const store = new PrefixedStoreClient(mockClient({ get }));

    expect(() => ReadSession.fixed(store, value)).toThrow(error);
    expect(() => ReadSession.monotonic(store).withMinSequenceNumber(value)).toThrow(error);
    await expect(store.get(key, value)).rejects.toThrow(error);
    expect(get).not.toHaveBeenCalled();
});

test('direct read methods preserve omitted and explicit zero floors', async () => {
    const floors = {
        get: [] as Array<bigint | undefined>,
        getMany: [] as Array<bigint | undefined>,
        range: [] as Array<bigint | undefined>,
        reduce: [] as Array<bigint | undefined>,
    };
    const client = mockClient({
        get: async (request) => {
            floors.get.push((request as GetRequest).minSequenceNumber);
            return create(GetResponseSchema);
        },
        getMany: async function* (request) {
            floors.getMany.push((request as GetManyRequest).minSequenceNumber);
            yield create(GetManyFrameSchema);
        },
        range: async function* (request) {
            floors.range.push((request as RangeRequest).minSequenceNumber);
            yield create(RangeFrameSchema);
        },
        reduce: async function* (request) {
            floors.reduce.push((request as ReduceRequest).minSequenceNumber);
            yield create(ReduceResponseSchema);
        },
    });
    const store = new PrefixedStoreClient(client);
    const params = create(ReduceParamsSchema);

    for (const floor of [undefined, 0n]) {
        await store.get(key, floor);
        await store.getMany([key], undefined, undefined, floor);
        await store.range(undefined, undefined, undefined, undefined, undefined, floor);
        for await (const _frame of store.rangeReduce(key, key, params, floor)) {}
    }

    expect(floors.get).toEqual([undefined, 0n]);
    expect(floors.getMany).toEqual([undefined, 0n]);
    expect(floors.range).toEqual([undefined, 0n]);
    expect(floors.reduce).toEqual([undefined, 0n]);
});

describe.each(['monotonic', 'fixed'] as const)('%s sessions observe zero details', (policy) => {
    test.each(['get', 'getMany', 'query', 'reduce'] as const)('%s', async (method) => {
        const client = mockClient({
            get: async () => create(GetResponseSchema, { detail: { sequenceNumber: 0n } }),
            getMany: async function* () {
                yield create(GetManyFrameSchema, { detail: { sequenceNumber: 0n } });
            },
            range: async function* () {
                yield create(RangeFrameSchema, { detail: { sequenceNumber: 0n } });
            },
            reduce: async function* () {
                yield create(ReduceResponseSchema, { detail: { sequenceNumber: 0n } });
            },
        });
        const store = new PrefixedStoreClient(client);
        const session = policy === 'monotonic'
            ? ReadSession.monotonic(store)
            : ReadSession.fixed(store);
        const clone = session.clone();

        expect(session.minSequenceNumber()).toBeUndefined();
        expect(session.evaluatedSequence()).toBeUndefined();

        switch (method) {
            case 'get':
                await session.get(key);
                break;
            case 'getMany':
                await session.getMany([key]);
                break;
            case 'query':
                await session.range();
                break;
            case 'reduce': {
                const stream = session.rangeReduce(key, key, create(ReduceParamsSchema))[
                    Symbol.asyncIterator
                ]();
                const first = await stream.next();
                expect(first.done).toBe(false);
                expect(session.evaluatedSequence()).toBe(0n);
                expect(clone.evaluatedSequence()).toBe(0n);
                expect(first.value?.detail?.sequenceNumber).toBe(0n);
                await stream.return?.();
                break;
            }
        }

        expect(session.evaluatedSequence()).toBe(0n);
        expect(clone.evaluatedSequence()).toBe(0n);
        const expectedFloor = policy === 'monotonic' ? 0n : undefined;
        expect(session.minSequenceNumber()).toBe(expectedFloor);
        expect(clone.minSequenceNumber()).toBe(expectedFloor);
    });
});

test('a present zero detail is observed and prevents reinitialization across clones', async () => {
    const floors: Array<bigint | undefined> = [];
    let response = 0;
    const client = mockClient({
        get: async (request) => {
            floors.push((request as GetRequest).minSequenceNumber);
            response += 1;
            return response === 1
                ? create(GetResponseSchema)
                : create(GetResponseSchema, { detail: { sequenceNumber: 0n } });
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    const clone = session.clone();

    await session.get(key);
    expect(session.evaluatedSequence()).toBeUndefined();
    expect(session.minSequenceNumber()).toBeUndefined();

    await clone.get(key);
    expect(session.evaluatedSequence()).toBe(0n);
    expect(clone.evaluatedSequence()).toBe(0n);
    expect(session.minSequenceNumber()).toBe(0n);

    await session.get(key);
    expect(floors).toEqual([undefined, undefined, 0n]);
});

test('deriving zero from an absent floor strengthens only the derived handle', async () => {
    const floors: Array<bigint | undefined> = [];
    const client = mockClient({
        get: async (request) => {
            floors.push((request as GetRequest).minSequenceNumber);
            return create(GetResponseSchema);
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    const derived = session.withMinSequenceNumber(0n);

    expect(session.minSequenceNumber()).toBeUndefined();
    expect(derived.minSequenceNumber()).toBe(0n);
    expect(session.evaluatedSequence()).toBeUndefined();
    expect(derived.evaluatedSequence()).toBeUndefined();
    await derived.get(key);
    expect(floors).toEqual([0n]);
    expect(session.minSequenceNumber()).toBeUndefined();
});

test.each([
    { policy: 'monotonic', floor: undefined },
    { policy: 'fixed', floor: 5n },
] as const)('$policy sessions record writes as observations', async ({ policy, floor }) => {
    const floors: Array<bigint | undefined> = [];
    const client = mockClient({
        get: async (request) => {
            floors.push((request as GetRequest).minSequenceNumber);
            return create(GetResponseSchema, { detail: { sequenceNumber: 3n } });
        },
    });
    const store = new PrefixedStoreClient(client);
    const session = policy === 'monotonic'
        ? ReadSession.monotonic(store, floor)
        : ReadSession.fixed(store, floor);
    const clone = session.clone();
    const floorAfter = (sequence: bigint) => (policy === 'monotonic' ? sequence : floor);

    // Zero is a real commit sequence.
    clone.observeWrite(0n);
    expect(session.evaluatedSequence()).toBe(0n);
    expect(session.minSequenceNumber()).toBe(floorAfter(0n));

    // The highest write is kept, and only a monotonic session requires it.
    clone.observeWrite(30n);
    session.observeWrite(20n);
    expect(session.evaluatedSequence()).toBe(30n);
    expect(session.minSequenceNumber()).toBe(floorAfter(30n));

    // The next read sends that floor, and its older response lowers nothing.
    await session.get(key);
    expect(floors).toEqual([floorAfter(30n)]);
    expect(clone.evaluatedSequence()).toBe(30n);

    // A value outside u64 is rejected and records nothing.
    expect(() => session.observeWrite(-1n)).toThrow(RangeError);
    expect(() => session.observeWrite(1n << 64n)).toThrow(RangeError);
    expect(() => session.observeWrite(31 as unknown as bigint)).toThrow(TypeError);
    expect(session.evaluatedSequence()).toBe(30n);
});

test('getMany observes empty frames and publishes detail before onChunk', async () => {
    const getFloors: Array<bigint | undefined> = [];
    const client = mockClient({
        getMany: async function* () {
            yield create(GetManyFrameSchema, { detail: { sequenceNumber: 6n } });
            yield create(GetManyFrameSchema, {
                results: [{ key, value: key }],
                detail: { sequenceNumber: 8n },
            });
        },
        get: async (request) => {
            getFloors.push((request as GetRequest).minSequenceNumber);
            return create(GetResponseSchema, { detail: { sequenceNumber: 8n }, value: key });
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    let dependent: Promise<unknown> | undefined;

    await session.getMany([key], undefined, () => {
        expect(session.evaluatedSequence()).toBe(8n);
        dependent = session.get(key);
    });
    await dependent;
    expect(getFloors).toEqual([8n]);
});

test('concurrent unseeded reads start together and observations only advance', async () => {
    let releaseLower!: () => void;
    let releaseHigher!: () => void;
    const floors: Array<bigint | undefined> = [];
    const client = mockClient({
        get: async (request) => {
            const call = floors.length;
            floors.push((request as GetRequest).minSequenceNumber);
            if (call === 0) {
                await new Promise<void>((resolve) => {
                    releaseLower = resolve;
                });
                return create(GetResponseSchema, { detail: { sequenceNumber: 7n }, value: key });
            }
            if (call === 1) {
                await new Promise<void>((resolve) => {
                    releaseHigher = resolve;
                });
                return create(GetResponseSchema, { detail: { sequenceNumber: 12n }, value: key });
            }
            return create(GetResponseSchema, { detail: { sequenceNumber: 12n }, value: key });
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    const clone = session.clone();
    const lower = session.get(key);
    const higher = clone.get(key);

    expect(floors).toEqual([undefined, undefined]);
    releaseHigher();
    await higher;
    expect(session.evaluatedSequence()).toBe(12n);

    releaseLower();
    await lower;
    expect(session.evaluatedSequence()).toBe(12n);

    await session.get(key);
    expect(floors).toEqual([undefined, undefined, 12n]);
    expect(session.evaluatedSequence()).toBe(12n);
});

test('canceling one concurrent unseeded read does not cancel or delay another', async () => {
    let releaseSuccessful!: () => void;
    const floors: Array<bigint | undefined> = [];
    const client = mockClient({
        get: async (request, options) => {
            const call = floors.length;
            floors.push((request as GetRequest).minSequenceNumber);
            if (call === 0) {
                await new Promise<void>((_resolve, reject) => {
                    options?.signal?.addEventListener('abort', () => {
                        reject(new ConnectError('canceled', Code.Canceled));
                    });
                });
            }
            await new Promise<void>((resolve) => {
                releaseSuccessful = resolve;
            });
            return create(GetResponseSchema, { detail: { sequenceNumber: 15n }, value: key });
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    const controller = new AbortController();
    const canceled = session.get(key, { signal: controller.signal });
    const successful = session.clone().get(key);

    expect(floors).toEqual([undefined, undefined]);
    controller.abort();
    await expect(canceled).rejects.toMatchObject({ connectCode: Code.Canceled });

    releaseSuccessful();
    await expect(successful).resolves.toEqual({ value: key });
    expect(session.evaluatedSequence()).toBe(15n);
});

test('a pending first reduce frame does not block reads or prefetch later frames', async () => {
    let releaseFirst!: () => void;
    const firstReady = new Promise<void>((resolve) => {
        releaseFirst = resolve;
    });
    let secondPolled = false;
    let canceled = false;
    const getFloors: Array<bigint | undefined> = [];
    const client = mockClient({
        reduce: async function* () {
            try {
                await firstReady;
                yield create(ReduceResponseSchema, { detail: { sequenceNumber: 12n } });
                secondPolled = true;
                yield create(ReduceResponseSchema, { detail: { sequenceNumber: 14n } });
            } finally {
                canceled = true;
            }
        },
        get: async (request) => {
            getFloors.push((request as GetRequest).minSequenceNumber);
            return create(GetResponseSchema, { detail: { sequenceNumber: 10n }, value: key });
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    const stream = session.rangeReduce(key, key, create(ReduceParamsSchema))[Symbol.asyncIterator]();
    const first = stream.next();

    await expect(session.clone().get(key)).resolves.toEqual({ value: key });
    expect(getFloors).toEqual([undefined]);
    expect(session.evaluatedSequence()).toBe(10n);
    expect(secondPolled).toBe(false);

    releaseFirst();
    expect((await first).value?.detail?.sequenceNumber).toBe(12n);
    expect(session.evaluatedSequence()).toBe(12n);
    expect(secondPolled).toBe(false);

    await stream.return?.();
    expect(secondPolled).toBe(false);
    expect(canceled).toBe(true);
});

test('getBatch observes successful replay without using the query floor as its cursor', async () => {
    const requests: StreamGetRequest[] = [];
    const getFloors: Array<bigint | undefined> = [];
    const options = { signal: new AbortController().signal, timeoutMs: 1_234 };
    let seenOptions: unknown;
    const client = mockClient(
        {
            get: async (request) => {
                getFloors.push((request as GetRequest).minSequenceNumber);
                return create(GetResponseSchema, { detail: { sequenceNumber: 12n } });
            },
        },
        {
            get: async (request, callOptions) => {
                requests.push(request as StreamGetRequest);
                seenOptions = callOptions;
                return create(StreamGetResponseSchema, {
                    sequenceNumber: 3n,
                    entries: [{ key, value: key }],
                });
            },
        },
    );
    const session = ReadSession.monotonic(new PrefixedStoreClient(client), 10n);
    const clone = session.clone();

    const batch = await clone.getBatch(3n, options);

    expect(requests.map((request) => request.sequenceNumber)).toEqual([3n]);
    expect(seenOptions).toBe(options);
    expect(batch?.sequenceNumber).toBe(3n);
    expect(session.evaluatedSequence()).toBe(3n);
    expect(session.minSequenceNumber()).toBe(10n);

    await session.get(key);
    expect(getFloors).toEqual([10n]);
    expect(session.evaluatedSequence()).toBe(12n);
});

test.each(['monotonic', 'fixed'] as const)(
    '%s getBatch observations are shared and preserve policy',
    async (policy) => {
        const client = mockClient({}, {
            get: async () => create(StreamGetResponseSchema, {
                sequenceNumber: 8n,
                entries: [{ key, value: key }],
            }),
        });
        const store = new PrefixedStoreClient(client);
        const session = policy === 'monotonic'
            ? ReadSession.monotonic(store, 4n)
            : ReadSession.fixed(store, 4n);
        const clone = session.clone();

        await session.getBatch(8n);

        expect(clone.evaluatedSequence()).toBe(8n);
        expect(clone.minSequenceNumber()).toBe(policy === 'monotonic' ? 8n : 4n);
    },
);

test.each(['getBatch', 'subscribe'] as const)(
    '%s observes sequence zero on an unseeded monotonic session',
    async (method) => {
        const client = mockClient({}, {
            get: async () => create(StreamGetResponseSchema, {
                sequenceNumber: 0n,
                entries: [{ key, value: key }],
            }),
            subscribe: () => (async function* () {
                yield create(SubscribeResponseSchema, {
                    sequenceNumber: 0n,
                    entries: [{ key, value: key }],
                });
            })(),
        });
        const session = ReadSession.monotonic(new PrefixedStoreClient(client));

        expect(session.evaluatedSequence()).toBeUndefined();
        expect(session.minSequenceNumber()).toBeUndefined();

        if (method === 'getBatch') {
            await session.getBatch(0n);
        } else {
            const stream = session.subscribe({ selectors: [create(SelectorSchema)] })[
                Symbol.asyncIterator
            ]();
            await stream.next();
            await stream.return?.();
        }

        expect(session.evaluatedSequence()).toBe(0n);
        expect(session.minSequenceNumber()).toBe(0n);
    },
);

test('getBatch does not observe missing batches or terminal errors', async () => {
    let response = 0;
    const client = mockClient({}, {
        get: async () => {
            response += 1;
            throw response === 1
                ? new ConnectError('missing', Code.NotFound)
                : new ConnectError('failed', Code.Internal);
        },
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));

    await expect(session.getBatch(1n)).resolves.toBeNull();
    expect(session.evaluatedSequence()).toBeUndefined();
    await expect(session.getBatch(2n)).rejects.toMatchObject({ status: 500 });
    expect(session.evaluatedSequence()).toBeUndefined();
});

test('log reads do not wait for query initialization', async () => {
    let releaseQuery!: () => void;
    const queryBlocked = new Promise<void>((resolve) => {
        releaseQuery = resolve;
    });
    let queryStarted!: () => void;
    const started = new Promise<void>((resolve) => {
        queryStarted = resolve;
    });
    const client = mockClient(
        {
            get: async () => {
                queryStarted();
                await queryBlocked;
                return create(GetResponseSchema);
            },
        },
        {
            get: async () => create(StreamGetResponseSchema, {
                sequenceNumber: 5n,
                entries: [{ key, value: key }],
            }),
            subscribe: () => (async function* () {
                yield create(SubscribeResponseSchema, {
                    sequenceNumber: 6n,
                    entries: [{ key, value: key }],
                });
            })(),
        },
    );
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    const pendingQuery = session.get(key);
    await started;

    await expect(session.getBatch(5n)).resolves.toMatchObject({ sequenceNumber: 5n });
    const subscription = session.subscribe({ selectors: [create(SelectorSchema)] })[
        Symbol.asyncIterator
    ]();
    await expect(subscription.next()).resolves.toMatchObject({
        value: { sequenceNumber: 6n },
    });

    releaseQuery();
    await pendingQuery;
    await subscription.return?.();
});

test('subscribe observes emitted batches before yielding and ignores omitted frames', async () => {
    const prefix = new StoreKeyPrefix(new Uint8Array([1]));
    const physicalKey = new Uint8Array([1, 3]);
    const requests: SubscribeRequest[] = [];
    const getFloors: Array<bigint | undefined> = [];
    const client = mockClient(
        {
            get: async (request) => {
                getFloors.push((request as GetRequest).minSequenceNumber);
                return create(GetResponseSchema, { detail: { sequenceNumber: 9n } });
            },
        },
        {
            subscribe: (request) => {
                requests.push(request as SubscribeRequest);
                return (async function* () {
                    yield create(SubscribeResponseSchema, { sequenceNumber: 20n });
                    yield create(SubscribeResponseSchema, {
                        sequenceNumber: 21n,
                        entries: [{ key: new Uint8Array([2, 3]), value: key }],
                    });
                    yield create(SubscribeResponseSchema, {
                        sequenceNumber: 22n,
                        entries: [{ key: physicalKey, value: key }],
                    });
                })();
            },
        },
    );
    const store = new PrefixedStoreClient(client, prefix);
    const session = ReadSession.monotonic(store, 7n);
    const clone = session.clone();
    const stream = session.subscribe({
        selectors: [create(SelectorSchema)],
        sinceSequenceNumber: 2n,
    })[Symbol.asyncIterator]();

    const first = await stream.next();

    expect(first.value).toEqual({
        sequenceNumber: 22n,
        entries: [{ key, value: key }],
    });
    expect(requests[0].sinceSequenceNumber).toBe(2n);
    expect(clone.evaluatedSequence()).toBe(22n);
    expect(clone.minSequenceNumber()).toBe(22n);
    await clone.get(key);
    expect(getFloors).toEqual([22n]);
    await stream.return?.();
});

test('subscribe forwards cancellation options and cleans up when the consumer stops', async () => {
    const controller = new AbortController();
    const options = { signal: controller.signal, headers: { 'x-trace': 'abc' } };
    let seenOptions: CallOptions | undefined;
    let cleanedUp = false;
    const client = mockClient({}, {
        subscribe: (_request, callOptions) => {
            seenOptions = callOptions;
            return (async function* () {
                try {
                    yield create(SubscribeResponseSchema, {
                        sequenceNumber: 6n,
                        entries: [{ key, value: key }],
                    });
                    await new Promise<never>(() => {});
                } finally {
                    cleanedUp = true;
                }
            })();
        },
    });
    const session = ReadSession.fixed(new PrefixedStoreClient(client), 4n);
    const stream = session.subscribe({ selectors: [create(SelectorSchema)] }, options)[
        Symbol.asyncIterator
    ]();

    expect((await stream.next()).value?.sequenceNumber).toBe(6n);
    expect(session.evaluatedSequence()).toBe(6n);
    expect(session.minSequenceNumber()).toBe(4n);
    expect(seenOptions?.headers).toBe(options.headers);
    expect(seenOptions?.signal?.aborted).toBe(false);
    controller.abort();
    expect(seenOptions?.signal?.aborted).toBe(true);
    await stream.return?.();
    expect(cleanedUp).toBe(true);
});

test('subscribe preserves prior observations when the stream ends with an error', async () => {
    let cleanedUp = false;
    const client = mockClient({}, {
        subscribe: () => (async function* () {
            try {
                yield create(SubscribeResponseSchema, {
                    sequenceNumber: 6n,
                    entries: [{ key, value: key }],
                });
                throw new ConnectError('stream failed', Code.Internal);
            } finally {
                cleanedUp = true;
            }
        })(),
    }, { enabled: false });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    const stream = session.subscribe({ selectors: [create(SelectorSchema)] })[
        Symbol.asyncIterator
    ]();

    expect((await stream.next()).value?.sequenceNumber).toBe(6n);
    await expect(stream.next()).rejects.toMatchObject({ status: 500 });
    expect(cleanedUp).toBe(true);
    expect(session.evaluatedSequence()).toBe(6n);
});

test('getMany rejects empty or oversized key lists before sending', async () => {
    let calls = 0;
    const client = mockClient({
        getMany: () => {
            calls += 1;
            return (async function* () {})();
        },
    });
    const store = new PrefixedStoreClient(client);

    await expect(store.getMany([])).rejects.toThrow(RangeError);
    await expect(store.getMany(Array.from({ length: MAX_GET_MANY_KEYS + 1 }, () => key))).rejects.toThrow(RangeError);
    expect(calls).toBe(0);
});
