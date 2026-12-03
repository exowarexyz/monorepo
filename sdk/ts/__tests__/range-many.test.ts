import { create, toBinary } from '@bufbuild/protobuf';
import { encodeEnvelope } from '@connectrpc/connect/protocol';
import { StoreClient } from '../src/client';
import { RangeManyFrameSchema, type RangeManyFrame } from '../src/gen/ts/store/v1/query_pb';
import { PrefixedStoreClient } from '../src/store';

const key = new Uint8Array([3]);

function frame(range: number, sequenceNumber: bigint = 7n): RangeManyFrame {
    return create(RangeManyFrameSchema, { results: [{ range, entries: [] }], detail: { sequenceNumber } });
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
