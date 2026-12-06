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
import { Code } from '@connectrpc/connect';
import { MAX_REDUCE_MANY_RANGES } from '../src/limits';
import { PrefixedStoreClient, ReadSession, StoreKeyPrefix, type ReduceManyRange } from '../src/store';

const count = create(ReduceParamsSchema, { reducers: [{ op: RangeReduceOp.COUNT_ALL }] });
const countByKey = create(ReduceParamsSchema, {
    reducers: [{ op: RangeReduceOp.COUNT_ALL }],
    groupBy: [{ expr: { case: 'field', value: { field: { case: 'key', value: { byteOffset: 1 } } } } }],
});
const ranges: ReduceManyRange[] = [
    { start: new Uint8Array([1]), end: new Uint8Array([2]), paramsIndex: 0 },
    { start: new Uint8Array([3]), paramsIndex: 1 },
];

type ResultInit = MessageInitShape<typeof ReduceManyResultSchema>;

function scalar(range: number): ResultInit {
    return { rangeIndex: range, results: [{ value: { value: { case: 'uint64Value' as const, value: 3n } } }] };
}

/** A result with the right scalar results, and groups it must not have. */
function scalarWithGroups(range: number): ResultInit {
    return {
        rangeIndex: range,
        results: [{ value: { value: { case: 'uint64Value' as const, value: 3n } } }],
        groups: [{ groupValuesPresent: [false], results: [{}] }],
    };
}

function grouped(range: number): ResultInit {
    return { rangeIndex: range, groups: [{ groupValuesPresent: [false], results: [{}] }] };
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
    expect([Array.from(first.start), Array.from(first.end), first.paramsIndex]).toEqual([[7, 7, 1], [7, 7, 2], 0]);
    expect([Array.from(second.start), second.paramsIndex]).toEqual([[7, 7, 3], 1]);
    // An absent end becomes the prefix's largest key, so it stays inside the prefix.
    expect(Array.from(second.end.subarray(0, 2))).toEqual([7, 7]);
    expect(second.end.subarray(2).every((byte) => byte === 0xff)).toBe(true);
});

test.each([
    ['out of order', [grouped(1), scalar(0)], 'out of order'],
    ['a repeated scalar range', [scalar(0), scalar(0)], 'more than once'],
    ['a range outside the request', [scalar(0), grouped(2)], 'names range 2'],
    ['groups on a scalar range', [grouped(0)], 'invalid result shape'],
    ['groups beside the results of a scalar range', [scalarWithGroups(0)], 'invalid result shape'],
    ['a group without its key slot and value', [scalar(0), { rangeIndex: 1, groups: [{}] }], 'a group of an invalid shape'],
    ['scalar results on a grouped range', [scalar(0), scalar(1)], 'returned scalar results'],
    ['a missing range', [scalar(0)], 'after 1 of 2 ranges'],
    [
        'a present key slot without its value',
        [scalar(0), { rangeIndex: 1, groups: [{ groupValuesPresent: [true], results: [{}] }] }],
        'a group of an invalid shape',
    ],
    [
        'a key value without a present slot',
        [scalar(0), { rangeIndex: 1, groups: [{ groupValues: [{}], groupValuesPresent: [false], results: [{}] }] }],
        'a group of an invalid shape',
    ],
    ['a second report of no groups', [scalar(0), { rangeIndex: 1 }, { rangeIndex: 1 }], 'reported no groups'],
    ['groups after a report of no groups', [scalar(0), { rangeIndex: 1 }, grouped(1)], 'reported no groups'],
    ['a report of no groups after groups', [scalar(0), grouped(1), { rangeIndex: 1 }], 'reported no groups'],
])('rangeReduceMany rejects %s', async (_name, results, message) => {
    const client = clientWithReduceMany(async function* () {
        yield frame(results);
    });
    await expect(drain(new PrefixedStoreClient(client).rangeReduceMany([count, countByKey], ranges))).rejects.toThrow(
        message,
    );
});

test.each([
    ['a range naming missing params', [count], [{ paramsIndex: 1 }], 'names params 1'],
    ['no params', [], [{ paramsIndex: 0 }], 'names params 0, but only 0 were given'],
    ['no ranges', [count], [], 'between 1 and 4096 ranges'],
    ['too many ranges', [count], new Array(MAX_REDUCE_MANY_RANGES + 1).fill({ paramsIndex: 0 }), 'got 4097'],
    // A slot the caller never set must not be sent as an empty entry.
    ['a ranges list with an unset slot', [count], Object.assign(new Array(2), [{ paramsIndex: 0 }]), 'ranges[1] is missing'],
    ['a params list with an unset slot', Object.assign(new Array(2), [count]), [{ paramsIndex: 0 }], 'params[1] is missing'],
])('rangeReduceMany rejects %s before sending', async (_name, params, specs, message) => {
    const reduceMany = jest.fn();
    const client = clientWithReduceMany(reduceMany);
    const call = drain(new PrefixedStoreClient(client).rangeReduceMany(params, specs as ReduceManyRange[]));
    await expect(call).rejects.toThrow(RangeError);
    await expect(call).rejects.toThrow(message);
    expect(reduceMany).not.toHaveBeenCalled();
});

test('rangeReduceMany rejects a frame read at another sequence number', async () => {
    const client = clientWithReduceMany(async function* () {
        yield frame([scalar(0)], 8n);
        yield frame([grouped(1)], 9n);
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(client));
    await expect(drain(session.rangeReduceMany([count, countByKey], ranges))).rejects.toThrow(
        'is at sequence number 9, but an earlier frame was at 8',
    );
    expect(session.evaluatedSequence()).toBe(8n);
});

test('rangeReduceMany rejects a frame without a sequence number or below the requested minimum', async () => {
    const bare = clientWithReduceMany(async function* () {
        yield create(ReduceManyFrameSchema, { results: [scalar(0), grouped(1)] });
    });
    await expect(drain(new PrefixedStoreClient(bare).rangeReduceMany([count, countByKey], ranges))).rejects.toThrow(
        'carries no sequence number',
    );

    const stale = clientWithReduceMany(async function* () {
        yield frame([scalar(0), grouped(1)], 4n);
    });
    const session = ReadSession.monotonic(new PrefixedStoreClient(stale), 5n);
    await expect(drain(session.rangeReduceMany([count, countByKey], ranges))).rejects.toThrow(
        'below the requested minimum 5',
    );
    expect(session.evaluatedSequence()).toBeUndefined();
});

test('rangeReduceMany checks against the ranges it sent when the caller changes the array', async () => {
    const good = clientWithReduceMany(async function* () {
        yield frame([scalar(0)]);
        yield frame([grouped(1)]);
    });
    const sent = [...ranges];
    const frames = [];
    for await (const result of new PrefixedStoreClient(good).rangeReduceMany([count, countByKey], sent)) {
        frames.push(result);
        // The request is already sent. Shrinking the array must not reject the second range.
        sent.length = 1;
    }
    expect(frames).toHaveLength(2);

    // A range that really is missing is still caught.
    const short = clientWithReduceMany(async function* () {
        yield frame([scalar(0)]);
    });
    const shrunk = [...ranges];
    const call = (async () => {
        for await (const _ of new PrefixedStoreClient(short).rangeReduceMany([count, countByKey], shrunk)) {
            shrunk.length = 1;
        }
    })();
    await expect(call).rejects.toThrow('after 1 of 2 ranges');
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

test('rangeReduceMany resends the bounds it first sent when the caller reuses a buffer', async () => {
    const start = new Uint8Array([1]);
    const requests: Array<BodyInit | null | undefined> = [];
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        requests.push(init?.body);
        if (requests.length === 1) {
            // The caller writes its next bound into the same buffer before the retry.
            start[0] = 8;
            return response([], 'unavailable');
        }
        return response([frame([scalar(0)])]);
    });
    try {
        const client = new StoreClient('http://reduce-many.test', {
            token: '',
            useBinaryFormat: true,
            retry: { maxAttempts: 3, initialBackoffMs: 0, maxBackoffMs: 0 },
        });
        const sent = [{ start, end: new Uint8Array([9]), paramsIndex: 0 }];
        const frames = await drain(new PrefixedStoreClient(client).rangeReduceMany([count], sent));
        expect(frames).toEqual([frame([scalar(0)])]);
        expect(requests).toHaveLength(2);
        expect(requests[1]).toEqual(requests[0]);
    } finally {
        fetch.mockRestore();
    }
});
