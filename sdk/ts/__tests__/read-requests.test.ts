import { create, fromBinary, toBinary } from '@bufbuild/protobuf';
import { Code, type CallOptions } from '@connectrpc/connect';
import { encodeEnvelope } from '@connectrpc/connect/protocol';
import { runInNewContext } from 'vm';
import { StoreClient, createTransport, type RetryConfig } from '../src/client';
import { FilterSchema, SelectorSchema } from '../src/gen/ts/common/v1/kv_pb';
import { PutRequestSchema, PutResponseSchema } from '../src/gen/ts/log/v1/ingest_pb';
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
import { PrefixedStoreClient, RangeMode, StoreKeyPrefix, type RangeManyRange, type ReadSession } from '../src/store';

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
    try {
        await finish(store().subscribe({ selectors: [{ prefix: Uint8Array.from(KEY) }], valueFilters: [filter] }));
        expect(subFetch.bodies).toHaveLength(2);
        expect(subFetch.bodies[1]).toEqual(subFetch.bodies[0]);
        const decoded = fromBinary(SubscribeRequestSchema, subFetch.bodies[1].subarray(5));
        expect(decoded.valueFilters[0].kind).toEqual({ case: 'exact', value: Uint8Array.from([1, 2, 3]) });
    } finally {
        subFetch.restore();
    }
});

test('a failed streaming fetch is canceled before the replacement subscription stays open', async () => {
    const signals: Array<AbortSignal | undefined> = [];
    const batch = toBinary(SubscribeResponseSchema, create(SubscribeResponseSchema, { sequenceNumber: 7n, entries: [entry] }));
    const spy = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        signals.push(init?.signal ?? undefined);
        if (signals.length === 1) {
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
    const caller = new AbortController();
    try {
        const iter = store().subscribe(
            { selectors: [{ prefix: Uint8Array.from(KEY) }] },
            { signal: caller.signal },
        )[Symbol.asyncIterator]();
        const first = await iter.next();
        expect(first.done).toBe(false);
        expect(signals).toHaveLength(2);
        expect(signals[0]?.aborted).toBe(true);
        expect(signals[1]?.aborted).toBe(false);
        await iter.return?.();
        expect(signals[1]?.aborted).toBe(true);
        expect(caller.signal.aborted).toBe(false);
    } finally {
        caller.abort();
        spy.mockRestore();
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

test('subscribe delivers nothing when aborted in onHeader on a buffered stream', async () => {
    const batch = toBinary(SubscribeResponseSchema, create(SubscribeResponseSchema, { sequenceNumber: 7n, entries: [entry] }));
    const fetch = mockFetch(() => streamed([batch]));
    const controller = new AbortController();
    const session = store().createSession();
    try {
        const delivered: unknown[] = [];
        await expect((async () => {
            for await (const item of session.subscribe(
                { selectors: [{ prefix: Uint8Array.from(KEY) }] },
                { signal: controller.signal, onHeader: () => controller.abort() },
            )) {
                delivered.push(item);
            }
        })()).rejects.toMatchObject({ status: 499 });
        expect(delivered).toHaveLength(0);
        expect(session.evaluatedSequence()).toBeUndefined();
    } finally {
        fetch.restore();
    }
});

test('put retries preserve original value bytes after mutation during admission backoff', async () => {
    const key = Uint8Array.from(KEY);
    const value = Uint8Array.from([4, 5, 6]);
    const admissionBody = '{"code":"resource_exhausted","message":"ingest admission exhausted","details":[{"type":"google.rpc.ErrorInfo","value":"ChpJTkdFU1RfQURNSVNTSU9OX0VYSEFVU1RFRBIKbG9nLmluZ2VzdA"},{"type":"google.rpc.RetryInfo","value":"CgUQgMLXLw"}]}';
    const fetch = mockFetch((attempt) => {
        if (attempt === 1) {
            value.fill(9);
            return new Response(admissionBody, {
                status: 429,
                headers: { 'content-type': 'application/json' },
            });
        }
        return new Response(toBinary(PutResponseSchema, create(PutResponseSchema, { sequenceNumber: 7n })), {
            headers: { 'content-type': 'application/proto' },
        });
    });
    try {
        const client = new StoreClient('http://read-requests.test', {
            token: '',
            retry: { maxAttempts: 2, initialBackoffMs: 1, maxBackoffMs: 100 },
        });
        await expect(client.unprefixed().put(key, value)).resolves.toBe(7n);
        expect(fetch.bodies).toHaveLength(2);
        expect(fetch.bodies[1]).toEqual(fetch.bodies[0]);
        expect(fromBinary(PutRequestSchema, fetch.bodies[1]).kvs[0].value).toEqual(Uint8Array.from([4, 5, 6]));
    } finally {
        fetch.restore();
    }
});

test('immediate post-call mutations do not affect lazy rangeReduceMany params or subscribe filters', async () => {
    const params = create(ReduceParamsSchema, { filter: { contradiction: false } });
    const reduceFetch = mockFetch(() => streamed([reduceManyFrame]));
    try {
        const stream = store().rangeReduceMany([params], [{ start: Uint8Array.from(KEY), end: Uint8Array.from(KEY), paramsIndex: 0 }]);
        params.filter!.contradiction = true;
        await finish(stream);
        expect(fromBinary(ReduceManyRequestSchema, reduceFetch.bodies[0].subarray(5)).params[0].filter?.contradiction).toBe(false);
    } finally {
        reduceFetch.restore();
    }

    const prefix = Uint8Array.from(KEY);
    const expected = Uint8Array.from([1, 2, 3]);
    const filter = create(FilterSchema, { kind: { case: 'exact', value: expected } });
    const batch = toBinary(SubscribeResponseSchema, create(SubscribeResponseSchema, { sequenceNumber: 7n, entries: [entry] }));
    const subFetch = mockFetch(() => streamed([batch]));
    try {
        const stream = store().subscribe({ selectors: [{ prefix }], valueFilters: [filter] });
        prefix.fill(9);
        expected.fill(9);
        await finish(stream);
        const decoded = fromBinary(SubscribeRequestSchema, subFetch.bodies[0].subarray(5));
        expect(decoded.selectors[0].prefix).toEqual(Uint8Array.from(KEY));
        expect(decoded.valueFilters[0].kind).toEqual({ case: 'exact', value: Uint8Array.from([1, 2, 3]) });
    } finally {
        subFetch.restore();
    }
});

test('rangeReduceMany rejects an initially oversized array even if truncated before iteration', async () => {
    let reads = 0;
    const ranges = new Array(4097);
    Object.defineProperty(ranges, 0, {
        enumerable: true,
        configurable: true,
        get() {
            reads++;
            return { start: Uint8Array.from(KEY), end: Uint8Array.from(KEY), paramsIndex: 0 };
        },
    });
    const stream = store().rangeReduceMany([create(ReduceParamsSchema)], ranges);
    ranges.length = 1;
    await expect(finish(stream)).rejects.toThrow(RangeError);
    expect(reads).toBe(0);
});

test('invalid non-Uint8Array streaming key preserves Code.Internal', async () => {
    const fetch = mockFetch(() => streamed([rangeFrame]));
    try {
        await expect(store().range('bad' as unknown as Uint8Array, Uint8Array.from(KEY)))
            .rejects.toMatchObject({ connectCode: Code.Internal, status: 500 });
        expect(fetch.bodies).toHaveLength(0);
    } finally {
        fetch.restore();
    }
});

test('direct client.query.reduceMany snapshots nested bytes across retries', async () => {
    const expected = Uint8Array.from(KEY);
    const params = create(ReduceParamsSchema, {
        filter: {
            checks: [{
                constraint: {
                    constraint: { case: 'fixedSizeBinaryEq', value: expected },
                },
            }],
        },
    });
    const fetch = mockFetch((attempt) => {
        if (attempt === 1) {
            expected.fill(9);
            return new Response(null, { status: 503 });
        }
        return streamed([reduceManyFrame]);
    });
    try {
        const client = new StoreClient('http://store.test', { retry: { maxAttempts: 2, initialBackoffMs: 1, maxBackoffMs: 10 } });
        await finish(client.query.reduceMany({
            params: [params],
            ranges: [{ start: Uint8Array.from(KEY), end: Uint8Array.from(KEY), paramsIndex: 0 }],
        }));
        expect(fetch.bodies).toHaveLength(2);
        expect(fetch.bodies[1]).toEqual(fetch.bodies[0]);
    } finally {
        fetch.restore();
    }
});

test('reduce params isolate Node Buffer and cross-realm Uint8Array before first next()', async () => {
    const nodeBuf = Buffer.from(KEY);
    const crossRealm = runInNewContext('new Uint8Array([4, 5, 6])') as Uint8Array;
    const params = create(ReduceParamsSchema, {
        filter: {
            checks: [
                { constraint: { constraint: { case: 'fixedSizeBinaryEq', value: nodeBuf } } },
                { constraint: { constraint: { case: 'fixedSizeBinaryEq', value: crossRealm } } },
            ],
        },
    });
    const fetch = mockFetch(() => streamed([reduceManyFrame]));
    try {
        const stream = store().rangeReduceMany([params], [{
            start: Uint8Array.from(KEY),
            end: Uint8Array.from(KEY),
            paramsIndex: 0,
        }]);
        nodeBuf.fill(9);
        crossRealm.fill(8);
        await finish(stream);
        const decoded = fromBinary(ReduceManyRequestSchema, fetch.bodies[0].subarray(5));
        expect(decoded.params[0].filter?.checks[0].constraint?.constraint)
            .toEqual({ case: 'fixedSizeBinaryEq', value: Uint8Array.from(KEY) });
        expect(decoded.params[0].filter?.checks[1].constraint?.constraint)
            .toEqual({ case: 'fixedSizeBinaryEq', value: Uint8Array.from([4, 5, 6]) });
    } finally {
        fetch.restore();
    }
});

test('reduce params preserve prototype getters and isolate getter-backed bytes', async () => {
    const raw = Buffer.from(KEY);
    class GetterConstraint {
        get constraint() {
            return { case: 'fixedSizeBinaryEq' as const, value: raw };
        }
    }
    class GetterCheck {
        get constraint() { return new GetterConstraint(); }
    }
    class GetterFilter {
        get checks() { return [new GetterCheck()]; }
    }
    class GetterReduceParams {
        get filter() { return new GetterFilter(); }
    }
    const fetch = mockFetch(() => streamed([reduceManyFrame]));
    try {
        const stream = store().rangeReduceMany(
            [new GetterReduceParams() as unknown as Parameters<ReturnType<typeof store>['rangeReduceMany']>[0][number]],
            [{ start: Uint8Array.from(KEY), end: Uint8Array.from(KEY), paramsIndex: 0 }],
        );
        raw.fill(7);
        await finish(stream);
        const decoded = fromBinary(ReduceManyRequestSchema, fetch.bodies[0].subarray(5));
        expect(decoded.params[0].filter?.checks[0].constraint?.constraint)
            .toEqual({ case: 'fixedSizeBinaryEq', value: Uint8Array.from(KEY) });
    } finally {
        fetch.restore();
    }
});

test('server-streaming requests preserve leading U+FEFF and unknown fields', async () => {
    const bomString = '\uFEFFx';
    const rawUnknown = Buffer.from([2, 0xaa, 0xbb]);
    const params = create(ReduceParamsSchema, {
        filter: {
            checks: [{
                constraint: {
                    constraint: { case: 'stringEq', value: bomString },
                },
            }],
        },
    });
    params.$unknown = [{ no: 99, wireType: 2, data: rawUnknown }];
    const fetch = mockFetch(() => streamed([reduceManyFrame]));
    try {
        const stream = store().rangeReduceMany([params], [{
            start: Uint8Array.from(KEY),
            end: Uint8Array.from(KEY),
            paramsIndex: 0,
        }]);
        rawUnknown.fill(9);
        await finish(stream);
        const wireBytes = fetch.bodies[0].subarray(5);

        // Check UTF-8 bytes directly because Protobuf-ES fromBinary strips leading U+FEFF.
        expect(Buffer.from(wireBytes).includes(Buffer.from(bomString, 'utf8'))).toBe(true);
        const decoded = fromBinary(ReduceManyRequestSchema, wireBytes);
        expect(decoded.params[0].$unknown).toEqual([{
            no: 99,
            wireType: 2,
            data: Uint8Array.from([2, 0xaa, 0xbb]),
        }]);
    } finally {
        fetch.restore();
    }
});

test('subscribe preserves selector payloadRegex getters and isolates regex filter mutation', async () => {
    class GetterSelector {
        prefix = Uint8Array.from(KEY);
        get payloadRegex() { return '^ok$'; }
    }
    const regexKind = { case: 'regex' as const, value: '^a$' };
    const subFrame = toBinary(SubscribeResponseSchema, create(SubscribeResponseSchema, { sequenceNumber: 1n, entries: [entry] }));
    const fetch = mockFetch(() => streamed([subFrame]));
    try {
        const stream = store().subscribe({
            selectors: [new GetterSelector()],
            valueFilters: [{ kind: regexKind }],
        });
        regexKind.value = '^mutated$';
        await finish(stream);
        const decoded = fromBinary(SubscribeRequestSchema, fetch.bodies[0].subarray(5));
        expect(decoded.selectors[0].payloadRegex).toBe('^ok$');
        expect(decoded.valueFilters[0].kind).toEqual({ case: 'regex', value: '^a$' });
    } finally {
        fetch.restore();
    }
});

test('getMany aborts the underlying fetch when onChunk throws', async () => {
    const signals: Array<AbortSignal | undefined> = [];
    const spy = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        signals.push(init?.signal ?? undefined);
        return new Response(
            new ReadableStream<Uint8Array>({
                start(controller) {
                    controller.enqueue(encodeEnvelope(0, getManyFrame));
                },
            }),
            { headers: { 'content-type': 'application/connect+proto' } },
        );
    });
    const caller = new AbortController();
    try {
        await expect(
            store().getMany(
                [Uint8Array.from(KEY)],
                undefined,
                () => { throw new Error('stop'); },
                undefined,
                { signal: caller.signal },
            ),
        ).rejects.toThrow('stop');
        expect(signals).toHaveLength(1);
        expect(signals[0]?.aborted).toBe(true);
        expect(caller.signal.aborted).toBe(false);
    } finally {
        spy.mockRestore();
    }
});

test('subscribe and getMany preserve class-instance CallOptions getters and methods', async () => {
    const seenAuth: Array<string | null> = [];
    const seenTimeout: Array<string | null> = [];
    const subFrame = toBinary(SubscribeResponseSchema, create(SubscribeResponseSchema, { sequenceNumber: 1n, entries: [entry] }));
    let responseFrame = subFrame;
    const spy = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        const headers = new Headers(init?.headers);
        seenAuth.push(headers.get('authorization'));
        seenTimeout.push(headers.get('connect-timeout-ms'));
        return streamed([responseFrame]);
    });
    class CustomOptions implements CallOptions {
        headerCalls = 0;
        get headers() { return { Authorization: 'Bearer scoped' }; }
        get timeoutMs() { return 1500; }
        onHeader(_headers: Headers) { this.headerCalls += 1; }
    }
    try {
        const subOpts = new CustomOptions();
        await finish(store().subscribe({ selectors: [{ prefix: Uint8Array.from(KEY) }] }, subOpts));
        expect(subOpts.headerCalls).toBe(1);

        responseFrame = getManyFrame;
        const getOpts = new CustomOptions();
        await store().getMany([Uint8Array.from(KEY)], undefined, () => {}, undefined, getOpts);
        expect(getOpts.headerCalls).toBe(1);

        expect(seenAuth).toEqual(['Bearer scoped', 'Bearer scoped']);
        expect(seenTimeout.every((v) => v !== null && Number(v) > 0 && Number(v) <= 1500)).toBe(true);
    } finally {
        spy.mockRestore();
    }
});

test('subscribe preserves unknown fields on decoded selectors and value filters', async () => {
    const selUnknown = Buffer.from([2, 0x11, 0x22]);
    const vfUnknown = Buffer.from([2, 0x33, 0x44]);
    const selector = create(SelectorSchema, { prefix: Uint8Array.from(KEY) });
    selector.$unknown = [{ no: 91, wireType: 2, data: selUnknown }];
    const vf = create(FilterSchema, { kind: { case: 'regex', value: '^a$' } });
    vf.$unknown = [{ no: 92, wireType: 2, data: vfUnknown }];
    const subFrame = toBinary(SubscribeResponseSchema, create(SubscribeResponseSchema, { sequenceNumber: 1n, entries: [entry] }));
    const fetch = mockFetch(() => streamed([subFrame]));
    try {
        const unprefixed = store().subscribe({ selectors: [selector], valueFilters: [vf] });
        const prefixed = new StoreClient('http://store.test', { retry: { maxAttempts: 1, initialBackoffMs: 1, maxBackoffMs: 1 } })
            .prefixed(new StoreKeyPrefix(Uint8Array.from([9])))
            .subscribe({ selectors: [selector], valueFilters: [vf] });
        selUnknown.fill(0);
        vfUnknown.fill(0);
        await finish(unprefixed);
        await finish(prefixed);
        for (const body of fetch.bodies) {
            const decoded = fromBinary(SubscribeRequestSchema, body.subarray(5));
            expect(decoded.selectors[0].$unknown).toEqual([{ no: 91, wireType: 2, data: Uint8Array.from([2, 0x11, 0x22]) }]);
            expect(decoded.valueFilters[0].$unknown).toEqual([{ no: 92, wireType: 2, data: Uint8Array.from([2, 0x33, 0x44]) }]);
        }
    } finally {
        fetch.restore();
    }
});

