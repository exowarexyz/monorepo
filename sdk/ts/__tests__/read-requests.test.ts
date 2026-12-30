import { create, fromBinary, toBinary } from '@bufbuild/protobuf';
import { type CallOptions } from '@connectrpc/connect';
import { encodeEnvelope } from '@connectrpc/connect/protocol';
import { runInNewContext } from 'vm';
import { StoreClient, createTransport, type RetryConfig } from '../src/client';
import { FilterSchema } from '../src/gen/ts/common/v1/kv_pb';
import { SubscribeRequestSchema, SubscribeResponseSchema } from '../src/gen/ts/log/v1/stream_pb';
import {
    GetManyFrameSchema,
    GetManyRequestSchema,
    GetRequestSchema,
    GetResponseSchema,
    RangeFrameSchema,
    RangeManyFrameSchema,
    RangeManyRequestSchema,
    RangeRequestSchema,
    ReduceManyFrameSchema,
    ReduceManyRequestSchema,
    ReduceParamsSchema,
    ReduceRequestSchema,
    ReduceResponseSchema,
    Service as QueryService,
} from '../src/gen/ts/store/v1/query_pb';
import { PrefixedStoreClient, RangeMode, type RangeManyRange, type ReadSession } from '../src/store';

const KEY = [1, 2, 3];
const detail = { sequenceNumber: 7n };
const entry = { key: Uint8Array.from(KEY), value: new Uint8Array([7]) };

function streamed(frames: Uint8Array[], code?: string): Response {
    return new Response(new ReadableStream<Uint8Array>({
        start(controller) {
            for (const frame of frames) controller.enqueue(encodeEnvelope(0, frame));
            const terminal = code ? { error: { code, message: 'retryable failure' } } : {};
            controller.enqueue(encodeEnvelope(2, new TextEncoder().encode(JSON.stringify(terminal))));
            controller.close();
        },
    }), { headers: { 'content-type': 'application/connect+proto' } });
}

function mockOpenStream(frames: Uint8Array[]): { restore: () => void } {
    const spy = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => new Response(
        new ReadableStream<Uint8Array>({
            start(body) {
                for (const frame of frames) body.enqueue(encodeEnvelope(0, frame));
                init?.signal?.addEventListener('abort', () => body.error(init.signal?.reason));
            },
        }),
        { headers: { 'content-type': 'application/connect+proto' } },
    ));
    return { restore: () => spy.mockRestore() };
}

interface Read {
    name: string;
    call(store: PrefixedStoreClient, key: Uint8Array, options?: CallOptions): Promise<unknown> | AsyncIterable<unknown>;
    ok(): Response;
    keys(body: Uint8Array): Uint8Array[];
}

const getManyFrame = toBinary(GetManyFrameSchema, create(GetManyFrameSchema, { results: [entry], detail }));
const rangeFrame = toBinary(RangeFrameSchema, create(RangeFrameSchema, { results: [entry], detail }));
const rangeManyFrame = toBinary(
    RangeManyFrameSchema,
    create(RangeManyFrameSchema, { results: [{ rangeIndex: 0, entries: [entry] }], detail }),
);
const reduceParams = create(ReduceParamsSchema);
const reduceFrame = toBinary(ReduceResponseSchema, create(ReduceResponseSchema, { detail }));
const reduceManyFrame = toBinary(
    ReduceManyFrameSchema,
    create(ReduceManyFrameSchema, { results: [{ rangeIndex: 0, results: [] }], detail }),
);

const reads: Read[] = [
    {
        name: 'get',
        call: (store, key, options) => store.get(key, undefined, options),
        ok: () => new Response(
            toBinary(GetResponseSchema, create(GetResponseSchema, { value: entry.value, detail })),
            { headers: { 'content-type': 'application/proto' } },
        ),
        keys: (body) => [fromBinary(GetRequestSchema, body).key],
    },
    {
        name: 'getMany',
        call: (store, key, options) => store.getMany([key], undefined, undefined, undefined, options),
        ok: () => streamed([getManyFrame]),
        keys: (body) => fromBinary(GetManyRequestSchema, body.subarray(5)).keys,
    },
    {
        name: 'range',
        call: (store, key, options) => store.range(key, key, undefined, undefined, undefined, undefined, options),
        ok: () => streamed([rangeFrame]),
        keys: (body) => {
            const request = fromBinary(RangeRequestSchema, body.subarray(5));
            return [request.start, request.end];
        },
    },
    {
        name: 'rangeMany',
        call: (store, key, options) => store.rangeMany([{ start: key, end: key }], undefined, undefined, options),
        ok: () => streamed([rangeManyFrame]),
        keys: (body) => {
            const request = fromBinary(RangeManyRequestSchema, body.subarray(5));
            return [request.ranges[0].start, request.ranges[0].end];
        },
    },
    {
        name: 'rangeReduce',
        call: (store, key, options) => store.rangeReduce(key, key, reduceParams, undefined, options),
        ok: () => streamed([reduceFrame]),
        keys: (body) => {
            const request = fromBinary(ReduceRequestSchema, body.subarray(5));
            return [request.start, request.end];
        },
    },
    {
        name: 'rangeReduceMany',
        call: (store, key, options) => store.rangeReduceMany([reduceParams], [{ start: key, end: key, paramsIndex: 0 }], undefined, options),
        ok: () => streamed([reduceManyFrame]),
        keys: (body) => {
            const request = fromBinary(ReduceManyRequestSchema, body.subarray(5));
            return [request.ranges[0].start, request.ranges[0].end];
        },
    },
];

function store(retry: RetryConfig = { maxAttempts: 2, initialBackoffMs: 0, maxBackoffMs: 0 }): PrefixedStoreClient {
    return new PrefixedStoreClient(new StoreClient('http://read-requests.test', { token: '', retry }));
}

function mockFetch(respond: (attempt: number) => Response): { bodies: Uint8Array[]; restore: () => void } {
    const bodies: Uint8Array[] = [];
    const spy = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        bodies.push(new Uint8Array(init?.body as Uint8Array));
        return respond(bodies.length);
    });
    return { bodies, restore: () => spy.mockRestore() };
}

async function finish(result: Promise<unknown> | AsyncIterable<unknown>): Promise<unknown> {
    if (Symbol.asyncIterator in Object(result)) {
        const frames: unknown[] = [];
        for await (const frame of result as AsyncIterable<unknown>) frames.push(frame);
        return frames;
    }
    return result;
}

function expectKeySent(read: Read, bodies: Uint8Array[], attempts: number): void {
    expect(bodies).toHaveLength(attempts);
    for (const body of bodies) {
        for (const sent of read.keys(body)) {
            expect(Array.from(sent)).toEqual(KEY);
        }
    }
}

describe.each(reads)('$name', (read) => {
    test.each([
        ['Uint8Array', () => Uint8Array.from(KEY)],
        ['Buffer', () => Buffer.from(KEY)],
        ['cross-realm Uint8Array', () => runInNewContext(`new Uint8Array([${KEY.join(',')}])`) as Uint8Array],
    ])('sends the key it was called with when a %s buffer is reused', async (_kind, make) => {
        const scratch = make();
        const fetch = mockFetch(() => read.ok());
        try {
            const pending = read.call(store(), scratch);
            scratch.fill(9);
            await finish(pending);
            expectKeySent(read, fetch.bodies, 1);
        } finally {
            fetch.restore();
        }
    });

    test('resends the original key after an HTTP 503 when the buffer changes', async () => {
        const scratch = Uint8Array.from(KEY);
        const fetch = mockFetch((attempt) => {
            if (attempt > 1) return read.ok();
            scratch.fill(9);
            return new Response(null, { status: 503 });
        });
        try {
            await finish(read.call(store(), scratch));
            expectKeySent(read, fetch.bodies, 2);
        } finally {
            fetch.restore();
        }
    });

    test('rejects a string key without sending it', async () => {
        const fetch = mockFetch(() => read.ok());
        try {
            const key = 'abc' as unknown as Uint8Array;
            await expect(finish(read.call(store(), key))).rejects.toThrow('cannot encode field');
            expect(fetch.bodies).toHaveLength(0);
        } finally {
            fetch.restore();
        }
    });
});

test('rangeReduceMany does not copy or inspect ranges past the 4096-range limit', async () => {
    let readsCount = 0;
    const ranges = new Array<Readonly<{ start?: Uint8Array; end?: Uint8Array; paramsIndex: number }>>(4097);
    Object.defineProperty(ranges, 0, {
        enumerable: true,
        get() {
            readsCount++;
            return { start: Uint8Array.from(KEY), end: Uint8Array.from(KEY), paramsIndex: 0 };
        },
    });
    const stream = store().rangeReduceMany([reduceParams], ranges);
    expect(readsCount).toBe(0);
    await expect(finish(stream)).rejects.toThrow(RangeError);
    expect(readsCount).toBe(0);
});

test('rangeMany preserves limit and mode defined as class getters', async () => {
    class GetterRange implements RangeManyRange {
        readonly start = Uint8Array.from([1]);
        readonly end = Uint8Array.from([9]);
        get limit(): number { return 1; }
        get mode(): RangeMode { return RangeMode.REVERSE; }
    }
    const frame = toBinary(
        RangeManyFrameSchema,
        create(RangeManyFrameSchema, {
            results: [{ rangeIndex: 0, entries: [{ key: Uint8Array.from([8]), value: new Uint8Array([1]) }] }],
            detail,
        }),
    );
    const fetch = mockFetch(() => streamed([frame]));
    try {
        await store().rangeMany([new GetterRange()]);
        expect(fetch.bodies).toHaveLength(1);
        const req = fromBinary(RangeManyRequestSchema, fetch.bodies[0].subarray(5));
        expect(req.ranges[0].limit).toBe(1);
        expect(req.ranges[0].mode).toBe(RangeMode.REVERSE);
    } finally {
        fetch.restore();
    }
});

test.each<[string, Uint8Array, (session: ReadSession, key: Uint8Array, options: CallOptions) => Promise<unknown> | AsyncIterable<unknown>]>([
    ['getMany', getManyFrame, (session, key, options) => session.getMany([key], undefined, undefined, options)],
    ['range', rangeFrame, (session, key, options) => session.range(key, key, undefined, undefined, undefined, options)],
    ['rangeMany', rangeManyFrame, (session, key, options) => session.rangeMany([{ start: key, end: key }], undefined, options)],
    ['rangeReduce', reduceFrame, (session, key, options) => session.rangeReduce(key, key, reduceParams, options)],
    ['rangeReduceMany', reduceManyFrame, (session, key, options) => session.rangeReduceMany([reduceParams], [{ start: key, end: key, paramsIndex: 0 }], options)],
])('%s delivers nothing when the caller aborts in onHeader', async (_name, frame, call) => {
    const fetch = mockOpenStream([frame]);
    try {
        const controller = new AbortController();
        const session = store().createSession();
        const options = { signal: controller.signal, onHeader: () => controller.abort() };
        await expect(finish(call(session, Uint8Array.from(KEY), options))).rejects.toMatchObject({ status: 499 });
        expect(session.evaluatedSequence()).toBeUndefined();
    } finally {
        fetch.restore();
    }
});

test('a raw stream that fails before it is read rejects when it is read without unhandled rejection', async () => {
    const fetch = mockFetch(() => new Response(null, { status: 500 }));
    try {
        const client = new StoreClient('http://read-requests.test', {
            token: '',
            retry: { maxAttempts: 1, initialBackoffMs: 0, maxBackoffMs: 0 },
        });
        const frames = client.query.range(create(RangeRequestSchema, { batchSize: 1 }));
        await new Promise((resolve) => setTimeout(resolve, 10));
        await expect(finish(frames)).rejects.toThrow();
    } finally {
        fetch.restore();
    }
});

test('a client-streaming request is rejected without reading its iterable', async () => {
    const fetch = mockFetch(() => streamed([getManyFrame]));
    try {
        const method = { ...QueryService.method.getMany, methodKind: 'client_streaming' } as unknown as typeof QueryService.method.getMany;
        let read = 0;
        const requests = {
            async *[Symbol.asyncIterator]() {
                read++;
                yield create(GetManyRequestSchema);
            },
        };
        const transport = createTransport('http://read-requests.test', { token: '' });
        await expect(transport.stream(method, undefined, undefined, undefined, requests))
            .rejects.toThrow('does not support streaming request bodies');
        expect(read).toBe(0);
        expect(fetch.bodies).toHaveLength(0);
    } finally {
        fetch.restore();
    }
});

test('stream retries preserve original ReduceMany params and Subscribe valueFilters after mutation', async () => {
    const params = create(ReduceParamsSchema, { filter: { contradiction: false } });
    const reduceFetch = mockFetch((attempt) => {
        if (attempt === 1) {
            params.filter!.contradiction = true;
            return streamed([], 'unavailable');
        }
        return streamed([reduceManyFrame]);
    });
    try {
        await finish(store().rangeReduceMany([params], [{ start: Uint8Array.from(KEY), end: Uint8Array.from(KEY), paramsIndex: 0 }]));
        expect(reduceFetch.bodies).toHaveLength(2);
        expect(reduceFetch.bodies[1]).toEqual(reduceFetch.bodies[0]);
        expect(fromBinary(ReduceManyRequestSchema, reduceFetch.bodies[1].subarray(5)).params[0].filter?.contradiction).toBe(false);
    } finally {
        reduceFetch.restore();
    }

    const expected = Uint8Array.from([1, 2, 3]);
    const filter = create(FilterSchema, { kind: { case: 'exact', value: expected } });
    const batch = toBinary(SubscribeResponseSchema, create(SubscribeResponseSchema, { sequenceNumber: 7n, entries: [entry] }));
    const subFetch = mockFetch((attempt) => {
        if (attempt === 1) {
            expected.fill(9);
            return new Response(null, { status: 503 });
        }
        return streamed([batch]);
    });
    const caller = new AbortController();
    try {
        const client = new StoreClient('http://read-requests.test', {
            token: '',
            subscriptionRetry: { initialBackoffMs: 0, maxBackoffMs: 0 },
        });
        const iter = client.unprefixed().subscribe(
            { selectors: [{ prefix: Uint8Array.from(KEY) }], valueFilters: [filter], sinceSequenceNumber: 1n },
            { signal: caller.signal },
        )[Symbol.asyncIterator]();
        const first = await iter.next();
        expect(first.done).toBe(false);
        caller.abort();
        await iter.return?.();
        expect(subFetch.bodies).toHaveLength(2);
        expect(subFetch.bodies[1]).toEqual(subFetch.bodies[0]);
        const decoded = fromBinary(SubscribeRequestSchema, subFetch.bodies[1].subarray(5));
        expect(decoded.valueFilters[0].kind).toEqual({ case: 'exact', value: Uint8Array.from([1, 2, 3]) });
    } finally {
        caller.abort();
        subFetch.restore();
    }
});

test('a failed streaming fetch is canceled before the replacement stream stays open', async () => {
    // Query stream via generic retry interceptor.
    const querySignals: Array<AbortSignal | undefined> = [];
    const querySpy = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        querySignals.push(init?.signal ?? undefined);
        if (querySignals.length === 1) {
            return new Response(new ReadableStream<Uint8Array>({}), { status: 503 });
        }
        return new Response(
            new ReadableStream<Uint8Array>({
                start(controller) {
                    controller.enqueue(encodeEnvelope(0, rangeFrame));
                    init?.signal?.addEventListener('abort', () => controller.error(init.signal?.reason));
                },
            }),
            { headers: { 'content-type': 'application/connect+proto' } },
        );
    });
    const queryCaller = new AbortController();
    try {
        const client = new StoreClient('http://read-requests.test', {
            token: '',
            retry: { maxAttempts: 2, initialBackoffMs: 0, maxBackoffMs: 0 },
        });
        const iter = client.query.range({}, {
            signal: queryCaller.signal,
        })[Symbol.asyncIterator]();
        const first = await iter.next();
        expect(first.done).toBe(false);
        expect(querySignals).toHaveLength(2);
        expect(querySignals[0]?.aborted).toBe(true);
        expect(querySignals[1]?.aborted).toBe(false);
        queryCaller.abort();
        await iter.return?.();
    } finally {
        queryCaller.abort();
        querySpy.mockRestore();
    }

    // Subscription via resumeSubscription.
    const subSignals: Array<AbortSignal | undefined> = [];
    const batch = toBinary(SubscribeResponseSchema, create(SubscribeResponseSchema, { sequenceNumber: 7n, entries: [entry] }));
    const subSpy = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        subSignals.push(init?.signal ?? undefined);
        if (subSignals.length === 1) {
            return new Response(new ReadableStream<Uint8Array>({}), { status: 503 });
        }
        return new Response(
            new ReadableStream<Uint8Array>({
                start(controller) {
                    controller.enqueue(encodeEnvelope(0, batch));
                    init?.signal?.addEventListener('abort', () => controller.error(init.signal?.reason));
                },
            }),
            { headers: { 'content-type': 'application/connect+proto' } },
        );
    });
    const subCaller = new AbortController();
    try {
        const client = new StoreClient('http://read-requests.test', {
            token: '',
            subscriptionRetry: { initialBackoffMs: 0, maxBackoffMs: 0 },
        });
        const iter = client.unprefixed().subscribe(
            { selectors: [{ prefix: Uint8Array.from(KEY) }], sinceSequenceNumber: 1n },
            { signal: subCaller.signal },
        )[Symbol.asyncIterator]();
        const first = await iter.next();
        expect(first.done).toBe(false);
        expect(subSignals).toHaveLength(2);
        expect(subSignals[0]?.aborted).toBe(true);
        expect(subSignals[1]?.aborted).toBe(false);
        subCaller.abort();
        await iter.return?.();
    } finally {
        subCaller.abort();
        subSpy.mockRestore();
    }
});

test('a mid-stream decode error aborts the underlying fetch signal', async () => {
    const signals: Array<AbortSignal | undefined> = [];
    const spy = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        signals.push(init?.signal ?? undefined);
        return new Response(
            new ReadableStream<Uint8Array>({
                start(controller) {
                    controller.enqueue(encodeEnvelope(0, rangeFrame));
                    // Invalid wire tag (field 0) fails protobuf decoding while the body stays open.
                    controller.enqueue(encodeEnvelope(0, new Uint8Array([0x00])));
                },
            }),
            { headers: { 'content-type': 'application/connect+proto' } },
        );
    });
    try {
        await expect(store().range(Uint8Array.from(KEY), Uint8Array.from(KEY))).rejects.toThrow();
        expect(signals).toHaveLength(1);
        expect(signals[0]?.aborted).toBe(true);
    } finally {
        spy.mockRestore();
    }
});
