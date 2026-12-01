import { create, toBinary } from '@bufbuild/protobuf';
import { encodeEnvelope } from '@connectrpc/connect/protocol';
import { StoreClient } from '../src/client';
import { SubscribeResponseSchema } from '../src/gen/ts/log/v1/stream_pb';
import { RangeFrameSchema } from '../src/gen/ts/store/v1/query_pb';

const key = new Uint8Array([1]);
const value = new Uint8Array([2]);

function unavailable(): Response {
    return new Response(JSON.stringify({ code: 'unavailable', message: 'load shed' }), {
        status: 503,
        headers: { 'content-type': 'application/json' },
    });
}

function stream(frame: Uint8Array): Response {
    return new Response(new ReadableStream<Uint8Array>({
        start(controller) {
            controller.enqueue(encodeEnvelope(0, frame));
            controller.enqueue(encodeEnvelope(2, new TextEncoder().encode('{}')));
            controller.close();
        },
    }), { headers: { 'content-type': 'application/connect+proto' } });
}

const calls = {
    range: {
        open: (client: StoreClient) => client.query.range({ start: key, end: value, batchSize: 1 }),
        frame: toBinary(RangeFrameSchema, create(RangeFrameSchema, { results: [{ key, value }] })),
    },
    subscribe: {
        open: (client: StoreClient) => client.stream.subscribe({ selectors: [{ payloadRegex: '.*' }] }),
        frame: toBinary(SubscribeResponseSchema, create(SubscribeResponseSchema, {
            sequenceNumber: 7n,
            entries: [{ key, value }],
        })),
    },
};

// Connect consumes a stream's request iterator while sending it, so a retry has to replay the
// message instead of iterating again.
test.each(['range', 'subscribe'] as const)('%s retries a rejected open with the same request', async (kind) => {
    const requests: Array<BodyInit | null | undefined> = [];
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
        requests.push(init?.body);
        return requests.length === 1 ? unavailable() : stream(calls[kind].frame);
    });
    try {
        const client = new StoreClient('http://stream-retry.test', {
            token: '',
            retry: { maxAttempts: 2, initialBackoffMs: 0, maxBackoffMs: 0 },
        });
        const frames: unknown[] = [];
        for await (const frame of calls[kind].open(client)) {
            frames.push(frame);
        }
        expect(frames).toHaveLength(1);
        expect(requests).toHaveLength(2);
        expect(requests[1]).toEqual(requests[0]);
    } finally {
        fetch.mockRestore();
    }
});
