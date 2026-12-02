import { Code, createContextKey } from '@connectrpc/connect';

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
