export const MAX_PUT_ENTRIES = 2_000_000;
export const MAX_REQUEST_MESSAGE_BYTES = 256 * 1024 * 1024;
export const MAX_VALUE_LEN = 32 * 1024 * 1024;
export const MAX_KEY_LEN = 254;
/** Maximum number of keys in one `GetMany` request. Larger requests are rejected with `InvalidArgument`. */
export const MAX_GET_MANY_KEYS = 65_536;
/**
 * Most ranges one `RangeMany` request may read. The cap bounds the size of a request and the
 * cursors a server holds for it.
 */
export const MAX_RANGE_MANY_RANGES = 4096;
/** Most ranges one `ReduceMany` request may reduce. */
export const MAX_REDUCE_MANY_RANGES = 4096;

export interface PutLimits {
    maxEntries?: number;
    maxEncodedBytes?: number;
    maxValueLen?: number;
}

type PutEntry = { key: Uint8Array; value: Uint8Array };

export function normalizePutLimits(options: PutLimits = {}): Required<PutLimits> {
    const limits = {
        maxEntries: options.maxEntries ?? MAX_PUT_ENTRIES,
        maxEncodedBytes: options.maxEncodedBytes ?? MAX_REQUEST_MESSAGE_BYTES,
        maxValueLen: options.maxValueLen ?? MAX_VALUE_LEN,
    };
    for (const [name, value] of Object.entries(limits)) {
        if (!Number.isSafeInteger(value) || value < (name === 'maxValueLen' ? 0 : 1)) {
            throw new RangeError(`${name} must be a ${name === 'maxValueLen' ? 'nonnegative' : 'positive'} safe integer`);
        }
    }
    return limits;
}

function varintLen(value: number): number {
    let length = 1;
    while (value >= 128) {
        value = Math.floor(value / 128);
        length++;
    }
    return length;
}

export function putEntryEncodedLen(entry: PutEntry): number {
    const key = entry.key.byteLength;
    const value = entry.value.byteLength;
    const length = (key === 0 ? 0 : 1 + varintLen(key) + key)
        + (value === 0 ? 0 : 1 + varintLen(value) + value);
    return 1 + varintLen(length) + length;
}

export function putEncodedLen(entries: readonly PutEntry[]): number {
    let entryBytes = 0;
    for (const entry of entries) entryBytes += putEntryEncodedLen(entry);
    return entryBytes;
}

export function validatePutEntry(entry: PutEntry, index: number, maxValueLen: number): void {
    if (entry.key.byteLength > MAX_KEY_LEN) {
        throw new RangeError(`Put entry ${index} key length ${entry.key.byteLength} exceeds ${MAX_KEY_LEN}`);
    }
    if (entry.value.byteLength > maxValueLen) {
        throw new RangeError(`Put entry ${index} value length ${entry.value.byteLength} exceeds ${maxValueLen}`);
    }
}

export function validatePut(entries: readonly PutEntry[], options: PutLimits = {}): void {
    const limits = normalizePutLimits(options);
    if (entries.length === 0 || entries.length > limits.maxEntries) {
        throw new RangeError(`Put requires between 1 and ${limits.maxEntries} entries, got ${entries.length}`);
    }
    let entryBytes = 0;
    for (const [index, entry] of entries.entries()) {
        validatePutEntry(entry, index, limits.maxValueLen);
        entryBytes += putEntryEncodedLen(entry);
    }
    if (entryBytes > limits.maxEncodedBytes) {
        throw new RangeError(`Put encoded size ${entryBytes} exceeds ${limits.maxEncodedBytes}`);
    }
}
