import { fromBinary, toBinary, type DescMethod } from '@bufbuild/protobuf';
import type { Duration } from '@bufbuild/protobuf/wkt';
import {
    createClient,
    type Client as ConnectClient,
    type Interceptor,
    type StreamResponse,
    Code,
    ConnectError,
} from '@connectrpc/connect';
import { createConnectTransport } from '@connectrpc/connect-web';
import { CookieJar, fetchWithCookieJar } from './cookies.js';
import { environmentApiKey, resolveCredential, type Credential } from './credential.js';
import { PrefixedStoreClient, type StoreKeyPrefix } from './store.js';
import { normalizePutLimits, type PutLimits } from './limits.js';
import { normalizeSubscriptionRetry, type SubscriptionRetryConfig } from './subscription.js';
import { Service as IngestService } from './gen/ts/log/v1/ingest_pb.js';
import { Service as PruneService } from './gen/ts/store/v1/prune_pb.js';
import { Service as QueryService } from './gen/ts/store/v1/query_pb.js';
import { Service as RetentionService } from './gen/ts/log/v1/retention_pb.js';
import { Service as StreamService } from './gen/ts/log/v1/stream_pb.js';
import { ErrorInfoSchema, RetryInfoSchema } from './gen/ts/google/rpc/error_details_pb.js';

export type RetryConfig = {
    maxAttempts: number;
    initialBackoffMs: number;
    maxBackoffMs: number;
};

const DEFAULT_RETRY_CONFIG: RetryConfig = {
    maxAttempts: 3,
    initialBackoffMs: 100,
    maxBackoffMs: 2000,
};

const RETRYABLE_CODES = new Set<Code>([
    Code.Aborted,
    Code.Unavailable,
    Code.ResourceExhausted,
]);

function methodKey(method: DescMethod): string {
    return `${method.parent.typeName}/${method.name}`;
}

// Methods are keyed by name, because a custom client passes its own generated descriptors to
// `createTransport`.
const PUT_KEY = methodKey(IngestService.method.put);
const SUBSCRIBE_KEY = methodKey(StreamService.method.subscribe);

// Every response to these reads has at least one frame, so an empty stream is an error.
const FRAME_REQUIRED = new Set([
    methodKey(QueryService.method.reduce),
    methodKey(QueryService.method.rangeMany),
    methodKey(QueryService.method.reduceMany),
]);

// Connect reports an error raised while opening a stream inside the HTTP 200 body, after `next`
// resolves, so these reads wait for their first frame before returning. Subscribe is left out
// because its first frame may not arrive for a long time.
const PREFETCHED_STREAMS = new Set([
    methodKey(QueryService.method.getMany),
    methodKey(QueryService.method.range),
    ...FRAME_REQUIRED,
]);

function cappedBackoff(attempt: number, config: RetryConfig): number {
    const exponent = Math.min(Math.max(attempt - 1, 0), 20);
    return Math.min(config.initialBackoffMs * (1 << exponent), config.maxBackoffMs);
}

function retryBackoffDelay(attempt: number, config: RetryConfig): number {
    return Math.round(cappedBackoff(attempt, config) * (0.5 + 0.5 * Math.random()));
}

function putRetryHint(err: unknown): number | undefined {
    if (!(err instanceof ConnectError) || err.code !== Code.ResourceExhausted) return undefined;

    // findDetails skips undecodable details, so reject duplicate hints before decoding.
    const types = err.details.map((detail) => {
        const type = 'desc' in detail ? detail.desc.typeName : detail.type;
        return type.replace(/^type\.googleapis\.com\//, '');
    });
    if (
        types.filter((type) => type === ErrorInfoSchema.typeName).length !== 1 ||
        types.filter((type) => type === RetryInfoSchema.typeName).length !== 1
    ) return undefined;

    const errors = err.findDetails(ErrorInfoSchema);
    const retries = err.findDetails(RetryInfoSchema);
    if (
        errors.length !== 1 ||
        errors[0].domain !== 'log.ingest' ||
        errors[0].reason !== 'INGEST_ADMISSION_EXHAUSTED' ||
        retries.length !== 1
    ) return undefined;

    return durationMs(retries[0].retryDelay);
}

// Returns undefined for a missing, zero or malformed duration.
function durationMs(duration: Duration | undefined): number | undefined {
    if (
        duration === undefined ||
        duration.seconds < 0n ||
        duration.seconds > 315_576_000_000n ||
        !Number.isInteger(duration.nanos) ||
        duration.nanos < 0 ||
        duration.nanos >= 1_000_000_000 ||
        (duration.seconds === 0n && duration.nanos === 0)
    ) return undefined;

    // Rounding up preserves the server's minimum even for submillisecond hints.
    return Number(duration.seconds * 1000n) + Math.ceil(duration.nanos / 1_000_000);
}

// Waits at least the server's hint, plus jitter of up to one backoff step, within maxBackoffMs.
function hintedDelay(hint: number, attempt: number, config: RetryConfig): number {
    const backoff = cappedBackoff(attempt, config);
    // A negative or NaN backoff gives NaN, which `retryDelay` treats as giving up.
    if (!(backoff >= 0)) return NaN;
    const minimum = Math.min(Math.max(hint, backoff), config.maxBackoffMs);
    const maximum = Math.min(config.maxBackoffMs, minimum + backoff);
    return minimum + (maximum - minimum) * Math.random();
}

// Returns how long to wait before retrying after `err`, or undefined to give up.
function retryDelay(err: unknown, attempt: number, isPut: boolean, config: RetryConfig): number | undefined {
    if (!(err instanceof ConnectError)) return undefined;
    let delay: number | undefined;
    if (isPut) {
        // Put retries only an admission rejection, which the server did not apply.
        const hint = putRetryHint(err);
        if (hint !== undefined && hint <= config.maxBackoffMs) delay = hintedDelay(hint, attempt, config);
    } else if (RETRYABLE_CODES.has(err.code)) {
        // A RetryInfo hint, such as the 1 s on CONSISTENCY_NOT_READY, sets the wait, as in the Rust SDK.
        const hint = durationMs(err.findDetails(RetryInfoSchema)[0]?.retryDelay);
        delay = hint === undefined ? retryBackoffDelay(attempt, config) : hintedDelay(hint, attempt, config);
    }
    return delay !== undefined && Number.isFinite(delay) && delay >= 0 ? delay : undefined;
}

function headerDeadline(header: Headers): number | undefined {
    const timeout = header.get('connect-timeout-ms');
    if (timeout === null || !/^\d+$/.test(timeout)) return undefined;
    const timeoutMs = Number(timeout);
    return Number.isFinite(timeoutMs) && timeoutMs >= 0 ? performance.now() + timeoutMs : undefined;
}

function cancellation(signal: AbortSignal, deadline: number | undefined): ConnectError | undefined {
    if (signal.aborted) return ConnectError.from(signal.reason, Code.Canceled);
    if (deadline !== undefined && performance.now() >= deadline) {
        return new ConnectError('the operation timed out', Code.DeadlineExceeded);
    }
    return undefined;
}

function checkCancellation(signal: AbortSignal, deadline: number | undefined): void {
    const err = cancellation(signal, deadline);
    if (err) throw err;
}

// Reads the first frame before the response is returned, so an error raised as the stream opens can
// still be retried. A retry then cannot repeat rows or groups the caller has seen.
async function withFirstFrame(
    response: StreamResponse,
    requireFrame: boolean,
    signal: AbortSignal,
): Promise<StreamResponse> {
    const iterator = response.message[Symbol.asyncIterator]();
    const first = await iterator.next();
    if (first.done && requireFrame) throw new ConnectError(`${response.method.name} stream returned no frames`, Code.Internal);
    return {
        ...response,
        message: (async function* () {
            // The caller may have aborted inside onHeader after the first frame was prefetched.
            if (signal.aborted) throw ConnectError.from(signal.reason, Code.Canceled);
            if (first.done) return;
            yield first.value;
            yield* { [Symbol.asyncIterator]: () => iterator };
        })(),
    };
}

function waitForRetry(delay: number, signal: AbortSignal, deadline: number | undefined): Promise<void> {
    return new Promise((resolve, reject) => {
        const retryAt = performance.now() + delay;
        let timer: ReturnType<typeof setTimeout>;
        const cleanup = () => {
            clearTimeout(timer);
            signal.removeEventListener('abort', abort);
        };
        const wake = () => {
            try {
                checkCancellation(signal, deadline);
                const remaining = retryAt - performance.now();
                if (remaining > 0) {
                    // Timers can fire early or overflow for long hints. Recheck before retrying.
                    const budget = deadline === undefined ? Infinity : deadline - performance.now();
                    timer = setTimeout(wake, Math.min(Math.ceil(Math.min(remaining, budget)), 2_147_483_647));
                    return;
                }
                cleanup();
                resolve();
            } catch (err) {
                cleanup();
                reject(err);
            }
        };
        const abort = () => {
            cleanup();
            reject(ConnectError.from(signal.reason, Code.Canceled));
        };
        signal.addEventListener('abort', abort, { once: true });
        wake();
    });
}

function makeRetryInterceptor(config: RetryConfig): Interceptor {
    const maxAttempts = Math.max(config.maxAttempts, 1);
    return (next) => async (req) => {
        const key = methodKey(req.method);
        // Subscriptions resume with their own cursor and outage budget.
        if (key === SUBSCRIBE_KEY) return next(req);
        const isPut = key === PUT_KEY;
        const prefetch = PREFETCHED_STREAMS.has(key);
        // Connect's own timer also aborts `req.signal` at this deadline. Reading the header lets each
        // retry send the time left, and covers a caller who sets `connect-timeout-ms` directly.
        const deadline = headerDeadline(req.header);
        // Leave client-streaming requests unread so the transport rejects them cleanly.
        if (req.stream && req.method.methodKind === 'server_streaming') {
            // Snapshot the input once so retries resend identical bytes even if the caller mutates
            // nested messages or byte buffers after the first attempt.
            const input = await req.message[Symbol.asyncIterator]().next();
            const snapshot = input.done
                ? undefined
                : fromBinary(req.method.input, toBinary(req.method.input, input.value));
            req = {
                ...req,
                message: {
                    async *[Symbol.asyncIterator]() {
                        if (snapshot !== undefined) yield snapshot;
                    },
                },
            };
        }
        // The most recent stream that opened, from any attempt.
        let opened: StreamResponse | undefined;
        try {
            for (let attempt = 1; ; attempt++) {
                checkCancellation(req.signal, deadline);
                if (deadline !== undefined) {
                    // Each attempt tells the server only the time left, so a retry doesn't resend the
                    // caller's original timeout.
                    req.header.set('connect-timeout-ms', String(Math.max(Math.ceil(deadline - performance.now()), 1)));
                }
                // Cancel each failed attempt's fetch independently so an unfinished error body
                // does not hold a connection open across the retry or replacement stream.
                const attemptController = new AbortController();
                const abortAttempt = () => attemptController.abort(req.signal.reason);
                if (req.signal.aborted) {
                    abortAttempt();
                } else {
                    req.signal.addEventListener('abort', abortAttempt, { once: true });
                }
                const detachAbort = () => req.signal.removeEventListener('abort', abortAttempt);
                const attemptReq = { ...req, signal: attemptController.signal };
                try {
                    const response = await next(attemptReq);
                    if (!response.stream) {
                        detachAbort();
                        return response;
                    }
                    if (prefetch) {
                        opened = response;
                    }
                    const result = prefetch
                        ? await withFirstFrame(response, FRAME_REQUIRED.has(key), req.signal)
                        : response;
                    const iterator = result.message[Symbol.asyncIterator]();
                    return {
                        ...result,
                        message: (async function* () {
                            try {
                                yield* { [Symbol.asyncIterator]: () => iterator };
                            } finally {
                                detachAbort();
                                attemptController.abort();
                            }
                        })(),
                    };
                } catch (err) {
                    detachAbort();
                    attemptController.abort();
                    const failure = cancellation(req.signal, deadline) ?? err;
                    const delay = failure === err && attempt < maxAttempts
                        ? retryDelay(err, attempt, isPut, config)
                        : undefined;
                    if (delay === undefined) throw failure;
                    await waitForRetry(delay, req.signal, deadline);
                }
            }
        } catch (failure) {
            // Connect starts a stream before the caller reads it, so a rejection here may have no
            // handler yet and crash Node. Once a stream has opened, every later failure, including
            // an abort or timeout during backoff, is reported when the caller reads it instead.
            if (opened) {
                return {
                    ...opened,
                    message: (async function* () {
                        throw failure;
                    })(),
                };
            }
            throw failure;
        }
    };
}

export type StoreClientOptions = {
    /** API key. In Node, omission uses `EXOWARE_API_KEY`; an empty string disables that fallback. */
    token?: string;
    /** Retry attempt and backoff limits for retryable RPC failures. */
    retry?: RetryConfig;
    /** How Store subscriptions resume after a disconnect. Unset fields keep their defaults. */
    subscriptionRetry?: Partial<SubscriptionRetryConfig>;
    /** Defaults to true (binary protobuf). Set false to use Connect JSON for services other than Put. */
    useBinaryFormat?: boolean;
    /** Default limits on Put entry counts, encoded request size, and value size. */
    putLimits?: PutLimits;
};

function normalizeStoreClientOptions(tokenOrOptions?: string | StoreClientOptions): StoreClientOptions {
    return typeof tokenOrOptions === 'string' ? { token: tokenOrOptions } : tokenOrOptions ?? {};
}

// Both transports from one factory share credential resolution, retry policy, and cookies.
function transportFactory(opts: StoreClientOptions): {
    create: (baseUrl: string, useBinaryFormat?: boolean) => ReturnType<typeof createConnectTransport>;
    credential: Credential;
} {
    const retryConfig = opts.retry ?? DEFAULT_RETRY_CONFIG;
    const { token, credential } = resolveCredential(opts.token, environmentApiKey());
    const interceptors: Interceptor[] = [];
    if (token !== undefined) {
        interceptors.push((next) => async (req) => {
            // Connect seeds req.header from CallOptions.headers before interceptors run, so a
            // caller-supplied credential is already here and takes precedence.
            if (!req.header.has('Authorization')) {
                req.header.set('Authorization', `Bearer ${token}`);
            }
            return next(req);
        });
    }
    interceptors.push(makeRetryInterceptor(retryConfig));
    const fetch = fetchWithCookieJar(new CookieJar());
    return {
        create: (baseUrl, useBinaryFormat = true) => {
            const transport = createConnectTransport({
                baseUrl: baseUrl.replace(/\/$/, ''),
                useBinaryFormat,
                interceptors,
                fetch,
            });
            // Connect starts a streamed call before the caller reads it. Marking pre-read
            // failures as handled avoids an unhandled rejection while still throwing on read.
            const stream: typeof transport.stream = (...args) => {
                const response = transport.stream(...args);
                response.catch(() => {});
                return response;
            };
            return { ...transport, stream };
        },
        credential,
    };
}

/**
 * Uses `EXOWARE_API_KEY` in Node when no `token` is provided. Throws `InvalidApiKeyError` if the
 * selected API key cannot be sent in an HTTP header.
 *
 * Requests use binary protobuf by default. Set `useBinaryFormat` to `false` for JSON. Put requires
 * protobuf, so keep binary enabled when creating an ingest client.
 */
export function createTransport(baseUrl: string, tokenOrOptions?: string | StoreClientOptions) {
    const opts = normalizeStoreClientOptions(tokenOrOptions);
    return transportFactory(opts).create(baseUrl, opts.useBinaryFormat);
}

export class StoreClient {
    public readonly baseUrl: string;
    public readonly ingest: ConnectClient<typeof IngestService>;
    public readonly prune: ConnectClient<typeof PruneService>;
    public readonly query: ConnectClient<typeof QueryService>;
    public readonly retention: ConnectClient<typeof RetentionService>;
    public readonly stream: ConnectClient<typeof StreamService>;
    public readonly retryConfig: RetryConfig;
    public readonly subscriptionRetry: Readonly<SubscriptionRetryConfig>;
    public readonly putLimits: Readonly<Required<PutLimits>>;
    /** Whether this client sends a credential, which is what makes a 401 explicable. */
    public readonly credential: Credential;

    constructor(baseUrl: string, tokenOrOptions?: string | StoreClientOptions) {
        const opts = normalizeStoreClientOptions(tokenOrOptions);
        this.baseUrl = baseUrl.replace(/\/$/, '');
        this.retryConfig = opts.retry ?? DEFAULT_RETRY_CONFIG;
        this.subscriptionRetry = normalizeSubscriptionRetry(opts.subscriptionRetry);
        this.putLimits = Object.freeze(normalizePutLimits(opts.putLimits));
        const { create, credential } = transportFactory(opts);
        const transport = create(this.baseUrl, opts.useBinaryFormat);
        this.credential = credential;
        this.ingest = createClient(IngestService, create(this.baseUrl, true));
        this.prune = createClient(PruneService, transport);
        this.query = createClient(QueryService, transport);
        this.retention = createClient(RetentionService, transport);
        this.stream = createClient(StreamService, transport);
    }

    /** The Store client that namespaces every key under `prefix`. */
    public prefixed(prefix: StoreKeyPrefix): PrefixedStoreClient {
        return new PrefixedStoreClient(this, prefix);
    }

    /** The Store client with no key prefix, so keys pass through untranslated. */
    public unprefixed(): PrefixedStoreClient {
        return new PrefixedStoreClient(this);
    }
}
