import { create, fromBinary, toBinary } from '@bufbuild/protobuf';
import { Code, type CallOptions } from '@connectrpc/connect';
import { encodeEnvelope } from '@connectrpc/connect/protocol';
import { runInNewContext } from 'vm';
import { StoreClient, createTransport, type RetryConfig } from '../src/client';
import { SubscribeResponseSchema } from '../src/gen/ts/log/v1/stream_pb';
import {
    GetManyFrameSchema,
    GetManyRequestSchema,
    GetRequestSchema,
    GetResponseSchema,
    RangeFrameSchema,
    RangeRequestSchema,
    ReduceParamsSchema,
    ReduceRequestSchema,
    ReduceResponseSchema,
    Service as QueryService,
} from '../src/gen/ts/store/v1/query_pb';
import { PrefixedStoreClient, type ReadSession } from '../src/store';

const KEY = [1, 2, 3];
const detail = { sequenceNumber: 7n };
const entry = { key: Uint8Array.from(KEY), value: new Uint8Array([7]) };
const later = { key: Uint8Array.from([4, 5, 6]), value: new Uint8Array([8]) };

/** A streamed response of encoded `frames`, ending cleanly or with error `code`. */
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

/**
 * Mocks `fetch` with a streamed response of `frames` that does not end. Its body fails once the
 * request is aborted, as a fetched one does.
 */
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

/** One read method, driven the same way by every test. */
interface Read {
    name: string;
    /** Calls the method with `key` as every key or bound. */
    call(store: PrefixedStoreClient, key: Uint8Array, options?: CallOptions): Promise<unknown> | AsyncIterable<unknown>;
    /** A successful response. */
    ok(): Response;
    /** Every key or bound in a request body. A streamed body starts with a 5-byte header. */
    keys(body: Uint8Array): Uint8Array[];
}

const getManyFrame = toBinary(GetManyFrameSchema, create(GetManyFrameSchema, { results: [entry], detail }));
const getMany: Read = {
    name: 'getMany',
    call: (store, key, options) => store.getMany([key], undefined, undefined, undefined, options),
    ok: () => streamed([getManyFrame]),
    keys: (body) => fromBinary(GetManyRequestSchema, body.subarray(5)).keys,
};

const rangeFrame = toBinary(RangeFrameSchema, create(RangeFrameSchema, { results: [entry], detail }));
const range: Read = {
    name: 'range',
    call: (store, key, options) => store.range(key, key, undefined, undefined, undefined, undefined, options),
    ok: () => streamed([rangeFrame]),
    keys: (body) => {
        const request = fromBinary(RangeRequestSchema, body.subarray(5));
        return [request.start, request.end];
    },
};

const reduceParams = create(ReduceParamsSchema);
const reduceFrame = toBinary(ReduceResponseSchema, create(ReduceResponseSchema, { detail }));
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
    getMany,
    range,
    {
        name: 'rangeReduce',
        call: (store, key, options) => store.rangeReduce(key, key, reduceParams, undefined, options),
        ok: () => streamed([reduceFrame]),
        keys: (body) => {
            const request = fromBinary(ReduceRequestSchema, body.subarray(5));
            return [request.start, request.end];
        },
    },
];

function store(retry: RetryConfig = { maxAttempts: 2, initialBackoffMs: 0, maxBackoffMs: 0 }): PrefixedStoreClient {
    return new PrefixedStoreClient(new StoreClient('http://read-requests.test', { token: '', retry }));
}

/** Waits for a read's result, draining it if it is a stream. */
async function finish(result: Promise<unknown> | AsyncIterable<unknown>): Promise<unknown> {
    if (!(Symbol.asyncIterator in result)) return result;
    for await (const _frame of result) { /* drain */ }
}

/** Mocks `fetch` with `respond`, which gets the 1-based attempt number, and records each request body. */
function mockFetch(respond: (attempt: number) => Response): { bodies: Uint8Array[]; restore: () => void } {
    const bodies: Uint8Array[] = [];
    const spy = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        bodies.push(init?.body as Uint8Array);
        return respond(bodies.length);
    });
    return { bodies, restore: () => spy.mockRestore() };
}

/** Expects `count` requests whose every key or bound is `KEY`. */
function expectKeySent(read: Read, bodies: Uint8Array[], count: number): void {
    expect(bodies).toHaveLength(count);
    for (const body of bodies) {
        const keys = read.keys(body);
        expect(keys).not.toHaveLength(0);
        for (const key of keys) expect([...key]).toEqual(KEY);
    }
}

describe.each(reads)('$name', (read) => {
    test('sends the key it was called with when the buffer changes right after the call', async () => {
        const fetch = mockFetch(() => read.ok());
        try {
            const scratch = Uint8Array.from(KEY);
            const result = read.call(store(), scratch);
            scratch.fill(9);
            await finish(result);
            expectKeySent(read, fetch.bodies, 1);
        } finally {
            fetch.restore();
        }
    });

    test.each([
        // Its `slice` shares memory where a Uint8Array's copies.
        ['a Node Buffer', () => Buffer.from(KEY)],
        // `instanceof Uint8Array` is false for it.
        ['a Uint8Array from another realm', () => runInNewContext('new Uint8Array([1, 2, 3])') as Uint8Array],
    ])('resends the key it was called with when %s changes before a retry', async (_name, buffer) => {
        const scratch = buffer();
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
            // Copied as bytes, a string would be sent as an empty key.
            const key = 'abc' as unknown as Uint8Array;
            await expect(finish(read.call(store(), key))).rejects.toThrow('cannot encode field');
            expect(fetch.bodies).toHaveLength(0);
        } finally {
            fetch.restore();
        }
    });

    test('rejects as soon as the caller aborts during a retry backoff', async () => {
        jest.useFakeTimers();
        const fetch = mockFetch(() => new Response(null, { status: 503 }));
        try {
            const controller = new AbortController();
            const minute = { maxAttempts: 2, initialBackoffMs: 60_000, maxBackoffMs: 60_000 };
            let failure: unknown;
            finish(read.call(store(minute), Uint8Array.from(KEY), { signal: controller.signal }))
                .catch((err: unknown) => { failure = err; });
            await jest.advanceTimersByTimeAsync(0);
            expect(fetch.bodies).toHaveLength(1);
            controller.abort();
            // No time passes here, so the backoff timer has not fired.
            await jest.advanceTimersByTimeAsync(0);
            expect(failure).toMatchObject({ status: 499, connectCode: Code.Canceled });
            expect(jest.getTimerCount()).toBe(0);
        } finally {
            fetch.restore();
            jest.useRealTimers();
        }
    });
});

describe.each([
    {
        read: getMany,
        frame: getManyFrame,
        next: toBinary(GetManyFrameSchema, create(GetManyFrameSchema, { results: [later], detail })),
        both: [entry, later] as unknown,
        empty: [] as unknown,
    },
    {
        read: range,
        frame: rangeFrame,
        next: toBinary(RangeFrameSchema, create(RangeFrameSchema, { results: [later], detail })),
        both: { sequenceNumber: 7n, results: [entry, later] } as unknown,
        empty: { sequenceNumber: 0n, results: [] } as unknown,
    },
])('$read.name', ({ read, frame, next, both, empty }) => {
    test('retries an error that ends the stream before any frame, then returns every row once', async () => {
        const fetch = mockFetch((attempt) => attempt === 1 ? streamed([], 'unavailable') : streamed([frame, next]));
        try {
            await expect(finish(read.call(store(), Uint8Array.from(KEY)))).resolves.toEqual(both);
            expectKeySent(read, fetch.bodies, 2);
        } finally {
            fetch.restore();
        }
    });

    test('does not retry once a frame has arrived', async () => {
        const fetch = mockFetch(() => streamed([frame], 'unavailable'));
        try {
            await expect(finish(read.call(store(), Uint8Array.from(KEY)))).rejects.toThrow('retryable failure');
            expect(fetch.bodies).toHaveLength(1);
        } finally {
            fetch.restore();
        }
    });

    // Reduce rejects such a response.
    test('reads a response without a frame as an empty result', async () => {
        const fetch = mockFetch(() => streamed([]));
        try {
            await expect(finish(read.call(store(), Uint8Array.from(KEY)))).resolves.toEqual(empty);
        } finally {
            fetch.restore();
        }
    });
});

test.each<[string, Uint8Array, (session: ReadSession, key: Uint8Array, options: CallOptions) => Promise<unknown> | AsyncIterable<unknown>]>([
    ['getMany', getManyFrame, (session, key, options) => session.getMany([key], undefined, undefined, options)],
    ['range', rangeFrame, (session, key, options) => session.range(key, key, undefined, undefined, undefined, options)],
    ['rangeReduce', reduceFrame, (session, key, options) => session.rangeReduce(key, key, reduceParams, options)],
])('%s delivers nothing when the caller aborts in onHeader', async (_name, frame, call) => {
    // The first frame has arrived, and the retry code has read it by the time Connect calls `onHeader`.
    const fetch = mockOpenStream([frame]);
    try {
        const controller = new AbortController();
        const session = store().createSession();
        const options = { signal: controller.signal, onHeader: () => controller.abort() };
        await expect(finish(call(session, Uint8Array.from(KEY), options))).rejects.toMatchObject({ status: 499 });
        // The session would have recorded the frame's sequence number had the frame been delivered.
        expect(session.evaluatedSequence()).toBeUndefined();
    } finally {
        fetch.restore();
    }
});

test('subscribe does not wait for a first batch', async () => {
    // A quiet subscription sends its headers and then nothing.
    const fetch = mockOpenStream([]);
    const controller = new AbortController();
    try {
        const onHeader = jest.fn();
        const batches = finish(store().subscribe({ selectors: [{ prefix: Uint8Array.from(KEY) }] }, { signal: controller.signal, onHeader }));
        batches.catch(() => { /* aborted below */ });
        await new Promise((resolve) => setTimeout(resolve, 10));
        expect(onHeader).toHaveBeenCalledTimes(1);
    } finally {
        controller.abort();
        fetch.restore();
    }
});

test('a raw stream that fails before it is read rejects when it is read', async () => {
    const fetch = mockFetch(() => streamed([], 'unavailable'));
    const unhandled = jest.fn();
    process.on('unhandledRejection', unhandled);
    try {
        const client = new StoreClient('http://read-requests.test', { token: '', retry: { maxAttempts: 1, initialBackoffMs: 0, maxBackoffMs: 0 } });
        const frames = client.query.range(create(RangeRequestSchema, { batchSize: 1 }));
        // The call has failed by now. Node reports a rejection nothing handles once its tasks have run.
        await new Promise((resolve) => setTimeout(resolve, 10));
        expect(unhandled).not.toHaveBeenCalled();
        await expect(finish(frames)).rejects.toThrow('retryable failure');
    } finally {
        process.off('unhandledRejection', unhandled);
        fetch.restore();
    }
});

test('getMany rejects an unset key without sending it', async () => {
    const fetch = mockFetch(() => getMany.ok());
    try {
        const keys = [undefined as unknown as Uint8Array];
        await expect(store().getMany(keys)).rejects.toThrow('cannot encode field');
        expect(fetch.bodies).toHaveLength(0);
    } finally {
        fetch.restore();
    }
});

test('a stream of requests is rejected without being read', async () => {
    const fetch = mockFetch(() => getMany.ok());
    try {
        // No Store method takes a stream of requests, so one is made from GetMany.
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

test('subscribe resends its request after an HTTP 503', async () => {
    const batch = toBinary(SubscribeResponseSchema, create(SubscribeResponseSchema, { sequenceNumber: 7n, entries: [entry] }));
    const fetch = mockFetch((attempt) => attempt === 1 ? new Response(null, { status: 503 }) : streamed([batch]));
    try {
        await finish(store().subscribe({ selectors: [{ prefix: Uint8Array.from(KEY) }] }));
        expect(fetch.bodies).toHaveLength(2);
        expect(fetch.bodies[1]).toEqual(fetch.bodies[0]);
    } finally {
        fetch.restore();
    }
});
