import { Code, ConnectError, createContextKey, createContextValues, type ContextValues } from '@connectrpc/connect';

export type RetryConfig = {
    maxAttempts: number;
    initialBackoffMs: number;
    maxBackoffMs: number;
};

export const RETRYABLE_CODES = new Set<Code>([
    Code.Aborted,
    Code.Unavailable,
    Code.ResourceExhausted,
]);

/**
 * Set on a call whose caller retries the whole request itself, so the client's retry
 * interceptor sends it once. One attempt budget then covers the call.
 */
export const CALLER_RETRIES = createContextKey(false, { description: 'caller retries this call' });

export function retryBackoffDelay(attempt: number, config: RetryConfig): number {
    const exponent = Math.min(Math.max(attempt - 1, 0), 20);
    const baseMs = config.initialBackoffMs * (1 << exponent);
    const cappedMs = Math.min(baseMs, config.maxBackoffMs);
    const jitter = cappedMs * (0.5 + 0.5 * Math.random());
    return Math.round(jitter);
}

/** `base` with `CALLER_RETRIES` set, leaving `base` itself unchanged. */
export function withCallerRetries(base?: ContextValues): ContextValues {
    const overlay = createContextValues().set(CALLER_RETRIES, true);
    const values: ContextValues = {
        get(key) {
            if (key.id in overlay) return overlay.get(key);
            return base ? base.get(key) : key.defaultValue;
        },
        set(key, value) {
            overlay.set(key, value);
            return values;
        },
        delete(key) {
            overlay.delete(key);
            return values;
        },
    };
    return values;
}

/** Wait `ms`, or reject with `Canceled` as soon as `signal` aborts. */
export function sleep(ms: number, signal?: AbortSignal): Promise<void> {
    return new Promise((resolve, reject) => {
        if (signal?.aborted) {
            reject(ConnectError.from(signal.reason, Code.Canceled));
            return;
        }
        const abort = () => {
            clearTimeout(timer);
            reject(ConnectError.from(signal?.reason, Code.Canceled));
        };
        const timer = setTimeout(() => {
            signal?.removeEventListener('abort', abort);
            resolve();
        }, ms);
        signal?.addEventListener('abort', abort, { once: true });
    });
}
