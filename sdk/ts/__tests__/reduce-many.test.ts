import { create, fromBinary, toBinary, type MessageInitShape } from '@bufbuild/protobuf';
import { encodeEnvelope } from '@connectrpc/connect/protocol';
import { StoreClient } from '../src/client';
import {
    RangeReduceOp,
    ReduceManyFrameSchema,
    ReduceManyRequestSchema,
    ReduceManyResultSchema,
    ReduceParamsSchema,
    type ReduceManyFrame,
    type ReduceManyRequest,
} from '../src/gen/ts/store/v1/query_pb';
import { Code, createContextValues } from '@connectrpc/connect';
import { CALLER_RETRIES } from '../src/retry';
import { HttpError } from '../src/error';
import { MAX_REDUCE_MANY_PARAMS, MAX_REDUCE_MANY_RANGES } from '../src/limits';
import { PrefixedStoreClient, ReadSession, StoreKeyPrefix, type ReduceRangeSpec } from '../src/store';

const count = create(ReduceParamsSchema, { reducers: [{ op: RangeReduceOp.COUNT_ALL }] });
const countByKey = create(ReduceParamsSchema, {
    reducers: [{ op: RangeReduceOp.COUNT_ALL }],
    groupBy: [{ expr: { case: 'field', value: { field: { case: 'key', value: { byteOffset: 1 } } } } }],
});
const ranges: ReduceRangeSpec[] = [
    { start: new Uint8Array([1]), end: new Uint8Array([2]), params: 0 },
    { start: new Uint8Array([3]), params: 1 },
];

type ResultInit = MessageInitShape<typeof ReduceManyResultSchema>;

function scalar(range: number): ResultInit {
    return { range, results: [{ value: { value: { case: 'uint64Value' as const, value: 3n } } }] };
}

function grouped(range: number): ResultInit {
    return { range, groups: [{ groupValuesPresent: [false], results: [{}] }] };
}

function frame(results: ResultInit[], sequenceNumber = 9n): ReduceManyFrame {
    return create(ReduceManyFrameSchema, { results, detail: { sequenceNumber } });
}

function clientWithReduceMany(reduceMany: StoreClient['query']['reduceMany']): StoreClient {
    return { query: { reduceMany }, credential: 'absent' } as unknown as StoreClient;
}

async function drain(stream: AsyncIterable<ReduceManyFrame>): Promise<ReduceManyFrame[]> {
    const frames = [];
    for await (const frame of stream) frames.push(frame);
    return frames;
}

test('rangeReduceMany prefixes each params once, sends the session floor and observes the sequence', async () => {
    let received: ReduceManyRequest | undefined;
    const client = clientWithReduceMany(async function* (request) {
        received = fromBinary(ReduceManyRequestSchema, toBinary(ReduceManyRequestSchema, request as ReduceManyRequest));
        yield frame([scalar(0), grouped(1)]);
        yield frame([grouped(1)], 9n);
    });
    const session = ReadSession.monotonic(
        new PrefixedStoreClient(client, new StoreKeyPrefix(new Uint8Array([7, 7]))),
        5n,
    );
    const frames = await drain(session.rangeReduceMany([count, countByKey], ranges));
    expect(frames).toHaveLength(2);
    expect(session.evaluatedSequence()).toBe(9n);
    expect(received!.minSequenceNumber).toBe(5n);
    expect(received!.params).toHaveLength(2);
    expect(received!.params[1].groupBy[0].expr).toMatchObject({
        case: 'field',
        value: { field: { case: 'key', value: { byteOffset: 3 } } },
    });
    const [first, second] = received!.ranges;
    expect([Array.from(first.start), Array.from(first.end), first.params]).toEqual([[7, 7, 1], [7, 7, 2], 0]);
    expect([Array.from(second.start), second.params]).toEqual([[7, 7, 3], 1]);
    // An absent end becomes the prefix's largest key, so it stays inside the prefix.
    expect(Array.from(second.end.subarray(0, 2))).toEqual([7, 7]);
    expect(second.end.subarray(2).every((byte) => byte === 0xff)).toBe(true);
});

test.each([
    ['out of order', [grouped(1), scalar(0)], 'out of order'],
    ['a repeated scalar range', [scalar(0), scalar(0)], 'more than once'],
    ['a range outside the request', [scalar(0), grouped(2)], 'names range 2'],
    ['groups on a scalar range', [grouped(0)], 'invalid result shape'],
    ['scalar results on a grouped range', [scalar(0), scalar(1)], 'returned scalar results'],
    ['a missing range', [scalar(0)], 'after 1 of 2 ranges'],
])('rangeReduceMany rejects %s', async (_name, results, message) => {
    const client = clientWithReduceMany(async function* () {
        yield frame(results);
    });
    await expect(drain(new PrefixedStoreClient(client).rangeReduceMany([count, countByKey], ranges))).rejects.toThrow(
        message,
    );
});

test.each([
    ['a range naming missing params', [count], [{ params: 1 }], 'names params 1'],
    ['params no range uses', [count, count], [{ params: 0 }], 'no range uses params 1'],
    ['no params', [], [{ params: 0 }], 'between 1 and 4096 params'],
    ['too many params', new Array(MAX_REDUCE_MANY_PARAMS + 1).fill(count), [{ params: 0 }], 'got 4097'],
    ['no ranges', [count], [], 'between 1 and 65536 ranges'],
    ['too many ranges', [count], new Array(MAX_REDUCE_MANY_RANGES + 1).fill({ params: 0 }), 'got 65537'],
])('rangeReduceMany rejects %s before sending', async (_name, params, specs, message) => {
    const reduceMany = jest.fn();
    const client = clientWithReduceMany(reduceMany);
    const call = drain(new PrefixedStoreClient(client).rangeReduceMany(params, specs as ReduceRangeSpec[]));
    await expect(call).rejects.toThrow(RangeError);
    await expect(call).rejects.toThrow(message);
    expect(reduceMany).not.toHaveBeenCalled();
});

test('rangeReduceMany checks a frame before observing its sequence', async () => {
    const client = clientWithReduceMany(async function* () {
        yield frame([grouped(1)], 50n);
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client), 5n);
    await expect(drain(session.rangeReduceMany([count, countByKey], ranges))).rejects.toThrow('out of order');
    expect(session.evaluatedSequence()).not.toBe(50n);
});

function response(frames: ReduceManyFrame[], code?: string): Response {
    return new Response(new ReadableStream<Uint8Array>({
        start(controller) {
            for (const frame of frames) {
                controller.enqueue(encodeEnvelope(0, toBinary(ReduceManyFrameSchema, frame)));
            }
            const terminal = code ? { error: { code, message: 'retryable failure' } } : {};
            controller.enqueue(encodeEnvelope(2, new TextEncoder().encode(JSON.stringify(terminal))));
            controller.close();
        },
    }), { headers: { 'content-type': 'application/connect+proto' } });
}

test('rangeReduceMany retries before its first frame and never after it', async () => {
    const requests: Array<BodyInit | null | undefined> = [];
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        requests.push(init?.body);
        return requests.length === 1 ? response([], 'unavailable') : response([frame([scalar(0)])], 'unavailable');
    });
    try {
        const client = new StoreClient('http://reduce-many.test', {
            token: '',
            useBinaryFormat: true,
            retry: { maxAttempts: 3, initialBackoffMs: 0, maxBackoffMs: 0 },
        });
        const received: ReduceManyFrame[] = [];
        await expect((async () => {
            for await (const result of new PrefixedStoreClient(client).rangeReduceMany([count, countByKey], ranges)) {
                received.push(result);
            }
        })()).rejects.toThrow(expect.objectContaining({ connectCode: Code.Unavailable }));
        expect(received).toEqual([frame([scalar(0)])]);
        expect(requests).toHaveLength(2);
        expect(requests[1]).toEqual(requests[0]);
    } finally {
        fetch.mockRestore();
    }
});

function fetchResponses(responses: Response[]): { requests: unknown[]; restore: () => void } {
    const requests: unknown[] = [];
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        requests.push(init?.body);
        const next = responses.shift();
        if (next === undefined) throw new Error('unexpected request');
        return next;
    });
    return { requests, restore: () => fetch.mockRestore() };
}

function retryingClient(maxAttempts: number): StoreClient {
    return new StoreClient('http://reduce-many.test', {
        token: '',
        useBinaryFormat: true,
        retry: { maxAttempts, initialBackoffMs: 0, maxBackoffMs: 0 },
    });
}

test('rangeReduceManyResults retries the whole request after results, with the latest floor', async () => {
    const { requests, restore } = fetchResponses([
        response([frame([scalar(0)], 47n)], 'unavailable'),
        response([frame([scalar(0), scalar(1)], 48n)]),
    ]);
    try {
        const session = ReadSession.monotonic(new PrefixedStoreClient(retryingClient(3)), 5n);
        const results = await session.rangeReduceManyResults([count], [{ params: 0 }, { params: 0 }]);
        expect(results.map((range) => range.map((result) => result.value?.value.value))).toEqual([[3n], [3n]]);
        expect(requests).toHaveLength(2);
        const floors = requests.map((body) => {
            const bytes = body as Uint8Array;
            return fromBinary(ReduceManyRequestSchema, bytes.subarray(5)).minSequenceNumber;
        });
        expect(floors).toEqual([5n, 47n]);
        expect(session.evaluatedSequence()).toBe(48n);
    } finally {
        restore();
    }
});

test('rangeReduceManyResults shares one attempt budget with opening the stream', async () => {
    // Two attempts in all. The retry interceptor must not retry each open as well.
    const { requests, restore } = fetchResponses([response([], 'unavailable'), response([], 'unavailable')]);
    try {
        const call = new PrefixedStoreClient(retryingClient(2)).rangeReduceManyResults([count], [{ params: 0 }]);
        await expect(call).rejects.toBeInstanceOf(HttpError);
        await expect(call).rejects.toThrow(expect.objectContaining({ connectCode: Code.Unavailable }));
        expect(requests).toHaveLength(2);
    } finally {
        restore();
    }
});

test('rangeReduceManyResults rejects grouped params', async () => {
    const reduceMany = jest.fn();
    await expect(
        new PrefixedStoreClient(clientWithReduceMany(reduceMany)).rangeReduceManyResults([countByKey], [{ params: 0 }]),
    ).rejects.toThrow('grouped reductions');
    expect(reduceMany).not.toHaveBeenCalled();
});

test('rangeReduceManyResults leaves the caller\'s context values unchanged', async () => {
    const { restore } = fetchResponses([response([frame([scalar(0)])])]);
    try {
        const contextValues = createContextValues();
        await new PrefixedStoreClient(retryingClient(3)).rangeReduceManyResults([count], [{ params: 0 }], undefined, {
            contextValues,
        });
        // Otherwise every later call made with these values would skip retries.
        expect(contextValues.get(CALLER_RETRIES)).toBe(false);
    } finally {
        restore();
    }
});

test('rangeReduceManyResults does not rerun every range after results on an exhausted pool', async () => {
    const { requests, restore } = fetchResponses([response([frame([scalar(0)])], 'resource_exhausted')]);
    try {
        const call = new PrefixedStoreClient(retryingClient(3)).rangeReduceManyResults(
            [count],
            [{ params: 0 }, { params: 0 }],
        );
        await expect(call).rejects.toThrow(expect.objectContaining({ connectCode: Code.ResourceExhausted }));
        expect(requests).toHaveLength(1);
    } finally {
        restore();
    }
});

test('rangeReduceManyResults stops waiting to retry once aborted', async () => {
    const { restore } = fetchResponses([response([], 'unavailable')]);
    try {
        const client = new StoreClient('http://reduce-many.test', {
            token: '',
            useBinaryFormat: true,
            retry: { maxAttempts: 3, initialBackoffMs: 60_000, maxBackoffMs: 60_000 },
        });
        const controller = new AbortController();
        const started = performance.now();
        const call = new PrefixedStoreClient(client).rangeReduceManyResults([count], [{ params: 0 }], undefined, {
            signal: controller.signal,
        });
        setTimeout(() => controller.abort(), 20);
        await expect(call).rejects.toThrow(expect.objectContaining({ connectCode: Code.Canceled }));
        expect(performance.now() - started).toBeLessThan(5_000);
    } finally {
        restore();
    }
});

test('rangeReduceManyResults applies timeoutMs to the whole call', async () => {
    const requests: unknown[] = [];
    // Each attempt fails with a retryable error after 60 ms.
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        requests.push(init?.body);
        await new Promise<void>((resolve, reject) => {
            const timer = setTimeout(resolve, 60);
            init?.signal?.addEventListener('abort', () => {
                clearTimeout(timer);
                reject(init.signal?.reason);
            });
        });
        return response([], 'unavailable');
    });
    try {
        const started = performance.now();
        const call = new PrefixedStoreClient(retryingClient(5)).rangeReduceManyResults([count], [{ params: 0 }], undefined, {
            timeoutMs: 100,
        });
        await expect(call).rejects.toBeInstanceOf(HttpError);
        // Five attempts would take 300 ms if each had its own 100 ms.
        expect(performance.now() - started).toBeLessThan(250);
        expect(requests.length).toBeLessThanOrEqual(2);
    } finally {
        fetch.mockRestore();
    }
});
