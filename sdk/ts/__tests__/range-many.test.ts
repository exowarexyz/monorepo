import { create, toBinary } from '@bufbuild/protobuf';
import { encodeEnvelope } from '@connectrpc/connect/protocol';
import { StoreClient } from '../src/client';
import { RangeManyFrameSchema, type RangeManyFrame } from '../src/gen/ts/store/v1/query_pb';
import { PrefixedStoreClient, RangeMode, StoreKeyPrefix, type RangeManyRange } from '../src/store';

const key = new Uint8Array([3]);

function frame(range: number, sequenceNumber: bigint = 7n): RangeManyFrame {
    return create(RangeManyFrameSchema, { results: [{ rangeIndex: range, entries: [] }], detail: { sequenceNumber } });
}

/** A RangeMany response of `frames`, ending cleanly or with error `code`. `open` leaves the body unfinished. */
function response(frames: RangeManyFrame[], code?: string, open = false): Response {
    return new Response(new ReadableStream<Uint8Array>({
        start(controller) {
            for (const item of frames) {
                controller.enqueue(encodeEnvelope(0, toBinary(RangeManyFrameSchema, item)));
            }
            if (open) return;
            const terminal = code ? { error: { code, message: 'retryable failure' } } : {};
            controller.enqueue(encodeEnvelope(2, new TextEncoder().encode(JSON.stringify(terminal))));
            controller.close();
        },
    }), { headers: { 'content-type': 'application/connect+proto' } });
}

function store(): PrefixedStoreClient {
    return new PrefixedStoreClient(new StoreClient('http://range-many.test', {
        token: '',
        useBinaryFormat: true,
        retry: { maxAttempts: 2, initialBackoffMs: 0, maxBackoffMs: 0 },
    }));
}

test.each([
    ['an error that ends the stream before any frame', () => response([], 'unavailable')],
    ['an HTTP 503', () => new Response(null, { status: 503 })],
])('rangeMany resends its request after %s', async (_name, failure) => {
    const requests: Array<BodyInit | null | undefined> = [];
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        requests.push(init?.body);
        return requests.length === 1 ? failure() : response([frame(0)]);
    });
    try {
        const result = await store().rangeMany([{ start: key }]);
        expect(result).toEqual({ sequenceNumber: 7n, results: [[]] });
        expect(requests).toHaveLength(2);
        expect(requests[1]).toEqual(requests[0]);
    } finally {
        fetch.mockRestore();
    }
});

test('rangeMany does not resend its request once a frame has arrived', async () => {
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async () => response([frame(0)], 'unavailable'));
    try {
        await expect(store().rangeMany([{ start: key }])).rejects.toThrow('retryable failure');
        expect(fetch).toHaveBeenCalledTimes(1);
    } finally {
        fetch.mockRestore();
    }
});

test('rangeMany rejects a response that ends without a frame', async () => {
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async () => response([]));
    try {
        await expect(store().rangeMany([{ start: key }])).rejects.toThrow('RangeMany stream returned no frames');
    } finally {
        fetch.mockRestore();
    }
});

test('rangeMany cancels the request when it rejects a frame', async () => {
    let signal: AbortSignal | null | undefined;
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        signal = init?.signal;
        // Range 5 is outside a one-range request, and the server is still sending.
        return response([frame(5)], undefined, true);
    });
    try {
        await expect(store().rangeMany([{ start: key }])).rejects.toThrow('names range 5');
        expect(signal?.aborted).toBe(true);
    } finally {
        fetch.mockRestore();
    }
});

/** A frame at sequence number 7 whose results are `[range, keys]` pairs. */
function rows(...results: Array<[number, number[][]]>): RangeManyFrame {
    return create(RangeManyFrameSchema, {
        results: results.map(([range, keys]) => ({
            rangeIndex: range,
            entries: keys.map((k) => ({ key: new Uint8Array(k), value: new Uint8Array([1]) })),
        })),
        detail: { sequenceNumber: 7n },
    });
}

/** Reads `ranges`, with keys under `prefix`, from a response of `frames`. */
async function rangeManyWith(ranges: RangeManyRange[], frames: RangeManyFrame[], prefix?: StoreKeyPrefix) {
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async () => response(frames));
    try {
        const client = new StoreClient('http://range-many.test', {
            token: '',
            useBinaryFormat: true,
            retry: { maxAttempts: 1, initialBackoffMs: 0, maxBackoffMs: 0 },
        });
        return await new PrefixedStoreClient(client, prefix).rangeMany(ranges);
    } finally {
        fetch.mockRestore();
    }
}

const oneToNine: RangeManyRange = { start: new Uint8Array([1]), end: new Uint8Array([9]) };

test.each<[string, RangeManyRange[], RangeManyFrame[], string]>([
    ['more rows than its limit', [{ ...oneToNine, limit: 1 }], [rows([0, [[2]]], [0, [[3]]])], 'limit 1'],
    ['a second empty report', [oneToNine], [rows([0, []], [0, []])], 'range 0'],
    ['rows after an empty report', [oneToNine], [rows([0, []]), rows([0, [[2]]])], 'range 0'],
    ['an empty report after rows', [oneToNine], [rows([0, [[2]]], [0, []])], 'range 0'],
    ['a key below the start', [oneToNine], [rows([0, [[0]]])], 'outside range 0'],
    ['a key above the end', [oneToNine], [rows([0, [[9, 0]]])], 'outside range 0'],
    ['forward keys out of order', [oneToNine], [rows([0, [[3]]]), rows([0, [[2]]])], 'out of order'],
    ['a repeated key', [oneToNine], [rows([0, [[3], [3]]])], 'out of order'],
    ['reverse keys out of order', [{ ...oneToNine, mode: RangeMode.REVERSE }], [rows([0, [[2]]], [0, [[3]]])], 'out of order'],
])('rangeMany rejects %s', async (_name, ranges, frames, message) => {
    await expect(rangeManyWith(ranges, frames)).rejects.toThrow(message);
});

test('rangeMany checks bounds and order on logical keys under a prefix', async () => {
    const prefix = new StoreKeyPrefix(new Uint8Array([5]));
    const ranges: RangeManyRange[] = [oneToNine, { start: new Uint8Array([1]), mode: RangeMode.REVERSE }];
    const result = await rangeManyWith(ranges, [rows([0, [[5, 1], [5, 9]]], [1, [[5, 255, 255], [5, 1]]])], prefix);
    expect(result.results.map((range) => range.map(({ key }) => Array.from(key)))).toEqual([[[1], [9]], [[255, 255], [1]]]);
    await expect(rangeManyWith([oneToNine], [rows([0, [[5, 9, 1]]])], prefix)).rejects.toThrow('outside range 0');
});

test.each([
    ['Uint8Array', new Uint8Array([1])],
    ['Buffer', Buffer.from([1])],
])('rangeMany checks rows against the bounds it sent when the caller reuses a %s', async (_name, start) => {
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async () => {
        // The request is on its way, and the caller writes its next bound into the same buffer.
        start[0] = 8;
        return response([rows([0, [[2]]])]);
    });
    try {
        const client = new StoreClient('http://range-many.test', {
            token: '',
            useBinaryFormat: true,
            retry: { maxAttempts: 1, initialBackoffMs: 0, maxBackoffMs: 0 },
        });
        const result = await new PrefixedStoreClient(client).rangeMany([{ start, end: new Uint8Array([9]) }]);
        expect(result.results[0].map(({ key }) => Array.from(key))).toEqual([[2]]);
    } finally {
        fetch.mockRestore();
    }
});

test('rangeMany resends the bounds it first sent when the caller reuses a buffer', async () => {
    const start = new Uint8Array([1]);
    const requests: Array<BodyInit | null | undefined> = [];
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        requests.push(init?.body);
        if (requests.length === 1) {
            // The caller writes its next bound into the same buffer before the retry.
            start[0] = 8;
            return new Response(null, { status: 503 });
        }
        return response([rows([0, [[2]]])]);
    });
    try {
        const result = await store().rangeMany([{ start, end: new Uint8Array([9]) }]);
        expect(result.results[0].map(({ key }) => Array.from(key))).toEqual([[2]]);
        expect(requests[1]).toEqual(requests[0]);
    } finally {
        fetch.mockRestore();
    }
});
